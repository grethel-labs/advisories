"""The ``advisories`` command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from advisories import __version__, log, tls
from advisories.bundle import BundleError, export_bundle, import_bundle
from advisories.config import Config, ConfigError, load_config
from advisories.download import DownloadError
from advisories.engine import PackageQuery, Unanswerable, match_package
from advisories.importer import ArchiveError
from advisories.keys import SCOPES, KeyError_, KeyStore
from advisories.purl import InvalidPurl, UnmappedPurl, resolve_purl
from advisories.refresh import RefreshBusy, run_refresh
from advisories.report import Item, build_report, lister
from advisories.store import Mirror, MirrorError
from advisories.timeutil import age_seconds


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="advisories",
        description="Known vulnerabilities for lists of packages, from a local mirror of OSV data.",
    )
    parser.add_argument("--version", action="version", version=f"advisories {__version__}")
    parser.add_argument("--data-dir", type=Path, help="data directory (ADVISORIES_DATA_DIR)")
    parser.add_argument("--config", type=Path, help="TOML configuration file (ADVISORIES_CONFIG)")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    serve = commands.add_parser("serve", help="run the HTTP service and the scheduled refresh")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)

    refresh = commands.add_parser("refresh", help="bring the mirror up to date now")
    refresh.add_argument("--full", action="store_true", help="load every archive again")
    refresh.add_argument(
        "--ecosystem", action="append", metavar="NAME", help="only this ecosystem (repeatable)"
    )

    status = commands.add_parser("status", help="show what the mirror holds")
    status.add_argument("--json", action="store_true")

    key = commands.add_parser("key", help="manage API keys")
    key_commands = key.add_subparsers(dest="key_command", required=True, metavar="ACTION")
    add = key_commands.add_parser("add", help="create a key and print it once")
    add.add_argument("name")
    add.add_argument("--scope", choices=SCOPES, default="read")
    key_commands.add_parser("list", help="list keys (names and scopes, never the keys)")
    revoke = key_commands.add_parser("revoke", help="switch a key off")
    revoke.add_argument("name")
    revoke.add_argument("--force", action="store_true", help="also if it is the last admin key")
    revoke.add_argument(
        "--scope",
        choices=SCOPES,
        help="only a key of this scope; another one is refused and stays active",
    )
    revoke.add_argument(
        "--if-exists",
        action="store_true",
        help="not an error if the key is revoked already or does not exist",
    )

    bundle = commands.add_parser("bundle", help="move the data to a host without network")
    bundle_commands = bundle.add_subparsers(dest="bundle_command", required=True, metavar="ACTION")
    export = bundle_commands.add_parser("export", help="download the data into one file")
    export.add_argument("file", type=Path)
    import_ = bundle_commands.add_parser("import", help="load a bundle into the mirror")
    import_.add_argument("file", type=Path)
    import_.add_argument(
        "--manifest-sha256",
        metavar="HEX",
        help="refuse the bundle unless its manifest has this digest",
    )

    commands.add_parser(
        "connection",
        help="print, as JSON, the address and the certificate authority a client needs",
    )

    query = commands.add_parser("query", help="look one package up in the mirror")
    query.add_argument("package", nargs="*", metavar="ECOSYSTEM NAME [VERSION]")
    query.add_argument("--purl")
    query.add_argument("--json", action="store_true")
    return parser


def _config(arguments: argparse.Namespace) -> Config:
    overrides: dict[str, Any] = {"data_dir": arguments.data_dir}
    for name in ("host", "port"):
        overrides[name] = getattr(arguments, name, None)
    return load_config(file=arguments.config, **overrides)


def _serve(config: Config, arguments: argparse.Namespace) -> int:
    # Imported here so that the other commands do not load the web framework.
    from advisories.service import serve  # noqa: PLC0415

    serve(config)
    return 0


def _refresh(config: Config, arguments: argparse.Namespace) -> int:
    log.setup_logging(config.log_level, config.log_format)
    only = tuple(arguments.ecosystem) if arguments.ecosystem else None
    for name in only or ():
        if name not in config.ecosystems:
            print(f"{name!r} is not a configured ecosystem", file=sys.stderr)
            return 2
    try:
        outcome = run_refresh(config, full=arguments.full, only=only)
    except RefreshBusy as error:
        print(str(error), file=sys.stderr)
        return 3
    for name, result in outcome.results.items():
        print(f"{name}: {result}")
    return 1 if outcome.failed else 0


def _age(text: str | None) -> str:
    age = age_seconds(text)
    if age is None:
        return "never"
    if age < 5400:
        return f"{int(age // 60)} min ago"
    if age < 172800:
        return f"{int(age // 3600)} h ago"
    return f"{int(age // 86400)} d ago"


def _status(config: Config, arguments: argparse.Namespace) -> int:
    mirror = Mirror(config.mirror_path, readonly=True)
    try:
        with mirror.view() as view:
            sources, feeds = view.sources, view.feeds()
    finally:
        mirror.close()
    if arguments.json:
        document = {
            "ecosystems": [
                {
                    "name": source.name, "loaded": source.loaded, "updated": source.updated,
                    "full_load": source.full_load, "records": source.records,
                    "packages": source.groups, "attempted": source.attempted,
                    "error": source.error,
                }
                for source in sources.values()
            ],
            "feeds": [
                {
                    "name": feed.name, "updated": feed.updated, "data_date": feed.data_date,
                    "records": feed.records, "attempted": feed.attempted, "error": feed.error,
                }
                for feed in feeds.values()
            ],
        }  # fmt: skip
        print(json.dumps(document, indent=2))
        return 0
    print(f"{'ecosystem':<14} {'records':>8} {'packages':>9}  updated")
    for name in sorted(sources):
        source = sources[name]
        state = _age(source.updated) if source.loaded else "no data yet"
        if source.error:
            state += f"  (last attempt failed: {source.error})"
        print(f"{name:<14} {source.records:>8} {source.groups:>9}  {state}")
    for name in sorted(feeds):
        feed = feeds[name]
        state = f"{_age(feed.updated)}, data of {feed.data_date or 'unknown date'}"
        if feed.error:
            state += f"  (last attempt failed: {feed.error})"
        print(f"{name:<14} {feed.records:>8} {'':>9}  {state}")
    missing = [name for name in config.ecosystems if name not in sources]
    if missing:
        print(f"configured, not loaded: {', '.join(missing)}")
    return 0


def _key(config: Config, arguments: argparse.Namespace) -> int:
    keys = KeyStore(config.keys_path)
    try:
        if arguments.key_command == "add":
            token = keys.add(arguments.name, arguments.scope)
            print(token, flush=True)
            print(
                f"key {arguments.name!r} ({arguments.scope}) created; it is not stored and "
                "cannot be shown again",
                file=sys.stderr,
            )
        elif arguments.key_command == "list":
            print(f"{'name':<24} {'scope':<6} {'created':<21} state")
            for key in keys.list():
                state = f"revoked {key.revoked}" if key.revoked else "active"
                print(f"{key.name:<24} {key.scope:<6} {key.created:<21} {state}")
        else:
            done = keys.revoke(
                arguments.name,
                force=arguments.force,
                scope=arguments.scope,
                missing_ok=arguments.if_exists,
            )
            print(
                f"key {arguments.name!r} revoked"
                if done
                else f"key {arguments.name!r} is not active",
                file=sys.stderr,
            )
    finally:
        keys.close()
    return 0


def _bundle(config: Config, arguments: argparse.Namespace) -> int:
    log.setup_logging(config.log_level, config.log_format)
    try:
        if arguments.bundle_command == "export":
            manifest = export_bundle(config, arguments.file)
            print(f"wrote {arguments.file} with {len(manifest.members)} files")
            print(f"manifest sha256: {manifest.sha256}")
        else:
            results = import_bundle(
                config, arguments.file, expect_manifest_sha256=arguments.manifest_sha256
            )
            for name, result in results.items():
                print(f"{name}: {result}")
    except (BundleError, DownloadError, ArchiveError, RefreshBusy, ValueError, OSError) as error:
        print(f"bundle: {error}", file=sys.stderr)
        return 1
    return 0


def _query(config: Config, arguments: argparse.Namespace) -> int:
    mirror = Mirror(config.mirror_path, readonly=True)
    try:
        with mirror.view() as view:
            if arguments.purl:
                if arguments.package:
                    print("give a purl or ECOSYSTEM NAME [VERSION], not both", file=sys.stderr)
                    return 2
                resolved = resolve_purl(arguments.purl, lister(view))
                query = resolved.query
                item = Item(
                    resolved.ecosystem, resolved.name, resolved.version or "", arguments.purl, query
                )
            elif len(arguments.package) in (2, 3):
                version = arguments.package[2] if len(arguments.package) == 3 else None
                query = PackageQuery(arguments.package[0], arguments.package[1], version)
                item = Item(query.ecosystem, query.name, version or "", None, query)
            else:
                print(
                    "usage: advisories query ECOSYSTEM NAME [VERSION] | --purl PURL",
                    file=sys.stderr,
                )
                return 2
            if query.version is None:
                # Without a version every record of the package is listed.
                ids = [hit.vuln_id for hit in match_package(view, query)]
                print(json.dumps(ids, indent=2) if arguments.json else "\n".join(ids))
                return 0
            report = build_report(view, [item])
    except (InvalidPurl, UnmappedPurl, Unanswerable) as error:
        print(f"query: {error}", file=sys.stderr)
        return 1
    finally:
        mirror.close()
    if arguments.json:
        print(json.dumps(report.as_json(), indent=2, ensure_ascii=False))
        return 0
    coverage = report.coverage[0]
    if coverage["source"] == "none":
        print(f"{coverage['ecosystem']}: no data in the mirror, findings unknown", file=sys.stderr)
        return 1
    for finding in report.findings:
        severity = finding["severity"]
        score = f" {severity['score']}" if severity["score"] is not None else ""
        fixed = f"  fixed in {', '.join(finding['fixed'])}" if finding["fixed"] else ""
        kev = "  KEV" if finding["kev"]["listed"] else ""
        print(f"{finding['id']:<28} {severity['level']}{score}{kev}{fixed}")
    print(
        f"{len(report.findings)} finding(s) for {item.name} {item.version} in "
        f"{coverage['ecosystem']} (data of {coverage['updated']})",
        file=sys.stderr,
    )
    return 0


def connection(config: Config) -> dict[str, Any]:
    """What a client needs to reach the service: its address and, when the service made
    its own certificate, the authority to trust (PEM). The key is not part of it."""
    if config.tls_names:
        host = config.tls_names[0]
    elif config.host not in ("0.0.0.0", "::"):  # noqa: S104 - compared, not bound
        host = config.host
    else:
        host = "localhost"
    if config.tls_mode == "off":
        shown = f"[{host}]" if ":" in host else host
        return {"url": f"http://{shown}:{config.port}", "ca_pem": None, "tls": "off"}
    found: dict[str, Any] = {
        "url": tls.url(host, config.port),
        "ca_pem": None,
        "tls": config.tls_mode,
    }
    if config.tls_mode == "auto":
        files = tls.Files(config.tls_dir)
        tls.ensure(files, tls.names_for(config.tls_names))
        found["ca_pem"] = files.ca.read_text("ascii")
        found.update(tls.describe(files))
    return found


def _connection(config: Config, arguments: argparse.Namespace) -> int:
    print(json.dumps(connection(config), indent=2))
    return 0


_COMMANDS = {
    "serve": _serve,
    "refresh": _refresh,
    "status": _status,
    "key": _key,
    "bundle": _bundle,
    "query": _query,
    "connection": _connection,
}


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        config = _config(arguments)
        return _COMMANDS[arguments.command](config, arguments)
    except (ConfigError, KeyError_, MirrorError) as error:
        print(f"advisories: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
