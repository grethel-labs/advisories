"""Bundles: the mirrored data in one file, for hosts without network access.

A bundle is an uncompressed tar archive. Its first member, ``manifest.json``,
lists every other member with size and SHA-256. A bundle is read as untrusted
data: members are matched against a fixed set of names, never written under a
name taken from the archive, checked for size and digest before anything is
imported, and the archives inside go through the same importer as downloads.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

import httpx

from advisories import __version__, feeds, log
from advisories.config import Config
from advisories.download import Fetcher, make_client
from advisories.ecosystems import ARCH_LINUX
from advisories.importer import import_archive
from advisories.refresh import (
    MAX_EPSS_DOWNLOAD,
    MAX_KEV_BYTES,
    fetch_arch_archive,
    refresh_lock,
    source_url,
)
from advisories.store import Mirror
from advisories.timeutil import now_iso, to_ns
from advisories.versions import ORDERINGS

FORMAT = 1
MANIFEST = "manifest.json"
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_MEMBERS = 1024
_CHUNK = 1024 * 1024
_OSV_MEMBER = re.compile(r"osv/(?P<ecosystem>[A-Za-z0-9 .]{1,64})\.zip\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class BundleError(Exception):
    """The bundle cannot be used."""


@dataclass(frozen=True)
class Member:
    name: str
    size: int
    sha256: str
    ecosystem: str | None  # None for the two feeds


@dataclass(frozen=True)
class Manifest:
    created: str
    members: dict[str, Member]
    sha256: str  # of the manifest itself; state it when handing the bundle on


def _digest(stream: IO[bytes], size: int) -> str:
    digest = hashlib.sha256()
    left = size
    while left:
        chunk = stream.read(min(_CHUNK, left))
        if not chunk:
            raise BundleError("the bundle ends early")
        digest.update(chunk)
        left -= len(chunk)
    return digest.hexdigest()


def _file_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return _digest(stream, path.stat().st_size)


# --- export ---


def export_bundle(
    config: Config, target: Path, *, transport: httpx.BaseTransport | None = None
) -> Manifest:
    """Download the configured ecosystems and feeds and pack them into ``target``."""
    work = config.work_dir / "bundle"
    work.mkdir(parents=True, exist_ok=True)
    client = make_client(config.http_timeout, transport)
    fetcher = Fetcher(client, config.data_hosts())
    files: list[tuple[str, Path, str | None]] = []
    try:
        for ecosystem in config.ecosystems:
            path = work / f"{ecosystem}.zip"
            if ecosystem == ARCH_LINUX:
                # Not from OSV: the tracker, turned into the same kind of archive.
                fetch_arch_archive(fetcher, config, path)
            else:
                fetcher.fetch(
                    source_url(config, ecosystem, "all.zip"), path, config.max_download_bytes
                )
            files.append((f"osv/{ecosystem}.zip", path, ecosystem))
            log.event("bundle member fetched", member=f"osv/{ecosystem}.zip")
        for name, url, limit in (
            ("kev.json", config.kev_url, MAX_KEV_BYTES),
            ("epss.csv.gz", config.epss_url, MAX_EPSS_DOWNLOAD),
        ):
            content, _ = fetcher.read(url, limit)
            assert content is not None
            path = work / name
            path.write_bytes(content)
            files.append((name, path, None))
        entries = [
            {
                "name": name,
                "size": path.stat().st_size,
                "sha256": _file_digest(path),
                **({"ecosystem": ecosystem} if ecosystem else {}),
            }
            for name, path, ecosystem in files
        ]
        document = {
            "format": FORMAT,
            "created": now_iso(),
            "tool": f"advisories {__version__}",
            "files": entries,
        }
        manifest = json.dumps(document, indent=1).encode()
        target.parent.mkdir(parents=True, exist_ok=True)
        partial = target.with_name(target.name + ".part")
        with tarfile.open(partial, "w", format=tarfile.PAX_FORMAT) as archive:
            info = tarfile.TarInfo(MANIFEST)
            info.size, info.mtime, info.mode = len(manifest), int(time.time()), 0o644
            archive.addfile(info, io.BytesIO(manifest))
            for name, path, _ in files:
                info = tarfile.TarInfo(name)
                info.size, info.mtime, info.mode = path.stat().st_size, int(time.time()), 0o644
                with path.open("rb") as stream:
                    archive.addfile(info, stream)
        partial.replace(target)
    finally:
        client.close()
        for _, path, _ in files:
            path.unlink(missing_ok=True)
    return _parse_manifest(manifest, config.max_download_bytes)


# --- import ---


def _parse_manifest(content: bytes, max_member_bytes: int) -> Manifest:
    try:
        document = json.loads(content)
    except (ValueError, RecursionError) as error:
        raise BundleError("the manifest is not JSON") from error
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise BundleError(f"this is not a bundle of format {FORMAT}")
    created, files = document.get("created"), document.get("files")
    try:
        to_ns(created if isinstance(created, str) else "")
    except ValueError as error:
        raise BundleError("the manifest has no creation time") from error
    if not isinstance(files, list) or not 0 < len(files) <= MAX_MEMBERS:
        raise BundleError("the manifest lists no files")
    members: dict[str, Member] = {}
    for entry in files:
        if not isinstance(entry, dict):
            raise BundleError("the manifest has an entry that is not an object")
        name, size, sha256 = entry.get("name"), entry.get("size"), entry.get("sha256")
        if not isinstance(name, str) or name in members:
            raise BundleError("the manifest has an entry without a name of its own")
        if type(size) is not int or not 0 <= size <= max_member_bytes:
            raise BundleError(f"{name}: size missing or over the limit")
        if not isinstance(sha256, str) or not _SHA256.match(sha256):
            raise BundleError(f"{name}: no SHA-256 digest")
        ecosystem: str | None = None
        if name not in ("kev.json", "epss.csv.gz"):
            match = _OSV_MEMBER.match(name)
            if match is None or match.group("ecosystem") not in ORDERINGS:
                raise BundleError(f"{name!r} is not a file a bundle may hold")
            ecosystem = match.group("ecosystem")
        members[name] = Member(name, size, sha256, ecosystem)
    assert isinstance(created, str)
    return Manifest(created, members, hashlib.sha256(content).hexdigest())


def _members(archive: tarfile.TarFile, manifest: Manifest) -> Any:
    """The members after the manifest, each checked against the manifest's list."""
    seen: set[str] = set()
    for info in archive:
        if info.name == MANIFEST and not seen:
            continue
        member = manifest.members.get(info.name)
        if member is None or not info.isreg() or info.name in seen:
            raise BundleError(f"{info.name!r} does not belong in the bundle")
        if info.size != member.size:
            raise BundleError(f"{info.name}: size differs from the manifest")
        seen.add(info.name)
        stream = archive.extractfile(info)
        if stream is None:
            raise BundleError(f"{info.name}: not readable")
        yield member, stream
    missing = set(manifest.members) - seen
    if missing:
        raise BundleError(f"missing from the bundle: {', '.join(sorted(missing))}")


def read_manifest(path: Path, max_member_bytes: int) -> Manifest:
    try:
        with tarfile.open(path, "r:") as archive:
            first = archive.next()
            if first is None or first.name != MANIFEST or not first.isreg():
                raise BundleError("the bundle does not start with manifest.json")
            if first.size > MAX_MANIFEST_BYTES:
                raise BundleError("the manifest is too large")
            stream = archive.extractfile(first)
            assert stream is not None
            return _parse_manifest(stream.read(), max_member_bytes)
    except (tarfile.TarError, OSError, EOFError) as error:
        raise BundleError(f"not a readable bundle: {error}") from error


def verify_bundle(path: Path, manifest: Manifest) -> None:
    """Read the whole bundle once and compare every member with the manifest."""
    try:
        with tarfile.open(path, "r:") as archive:
            for member, stream in _members(archive, manifest):
                if _digest(stream, member.size) != member.sha256:
                    raise BundleError(f"{member.name}: SHA-256 differs from the manifest")
    except (tarfile.TarError, OSError, EOFError) as error:
        raise BundleError(f"not a readable bundle: {error}") from error


def import_bundle(
    config: Config, path: Path, *, expect_manifest_sha256: str | None = None
) -> dict[str, str]:
    """Load a bundle into the mirror. Nothing is imported unless every member
    matches the manifest. Returns what happened per member."""
    manifest = read_manifest(path, config.max_download_bytes)
    if expect_manifest_sha256 is not None and manifest.sha256 != expect_manifest_sha256.lower():
        raise BundleError("the manifest does not have the expected SHA-256")
    verify_bundle(path, manifest)
    results: dict[str, str] = {}
    with refresh_lock(config):
        mirror = Mirror(config.mirror_path)
        work = config.work_dir
        work.mkdir(parents=True, exist_ok=True)
        try:
            mirror.ensure_sources(config.ecosystems)
            with tarfile.open(path, "r:") as archive:
                for number, (member, stream) in enumerate(_members(archive, manifest)):
                    if member.ecosystem is not None and member.ecosystem not in config.ecosystems:
                        results[member.name] = "skipped: ecosystem is not configured"
                        continue
                    # The copy gets a name of our choosing, never one from the archive.
                    copy = work / f"bundle-member-{number}"
                    try:
                        _copy_checked(stream, copy, member)
                        results[member.name] = _import_member(
                            config, mirror, member, copy, manifest
                        )
                    finally:
                        copy.unlink(missing_ok=True)
            mirror.checkpoint()
        except (tarfile.TarError, EOFError) as error:
            raise BundleError(f"not a readable bundle: {error}") from error
        finally:
            mirror.close()
    log.event("bundle imported", created=manifest.created, results=results)
    return results


def _copy_checked(stream: IO[bytes], target: Path, member: Member) -> None:
    digest = hashlib.sha256()
    left = member.size
    with target.open("wb") as out:
        while left:
            chunk = stream.read(min(_CHUNK, left))
            if not chunk:
                raise BundleError(f"{member.name}: ends early")
            digest.update(chunk)
            out.write(chunk)
            left -= len(chunk)
    if digest.hexdigest() != member.sha256:
        raise BundleError(f"{member.name}: SHA-256 differs from the manifest")


def _import_member(
    config: Config, mirror: Mirror, member: Member, copy: Path, manifest: Manifest
) -> str:
    if member.ecosystem is not None:
        result = import_archive(
            mirror, member.ecosystem, copy, work_dir=config.work_dir,
            object_version=f"bundle:{member.sha256[:16]}", as_of=manifest.created,
        )  # fmt: skip
        return f"{result.records} records"
    if member.name == "kev.json":
        kev_rows, date = feeds.parse_kev(copy.read_bytes())
        mirror.replace_kev(kev_rows, date, None, as_of=manifest.created)
        return f"{len(kev_rows)} entries"
    epss_rows, date = feeds.parse_epss(feeds.gunzip(copy.read_bytes()))
    mirror.replace_epss(epss_rows, date, None, as_of=manifest.created)
    return f"{len(epss_rows)} entries"
