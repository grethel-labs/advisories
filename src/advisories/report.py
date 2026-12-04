"""``/v1/report``: one finding per package and vulnerability, with enrichment."""

from __future__ import annotations

import json
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from advisories.ecosystems import base_of, match_name, query_selects
from advisories.engine import (
    NotMirrored,
    PackageQuery,
    Unanswerable,
    match_package,
    source_for,
)
from advisories.index import build_group, entry_from_affected, match_group
from advisories.purl import EcosystemLister, InvalidPurl, UnmappedPurl, resolve_purl
from advisories.severity import severity_of
from advisories.store import RecordInfo, Source, View
from advisories.summary import summarize
from advisories.timeutil import now_iso
from advisories.upstream import Upstream, UpstreamError
from advisories.versions import ordering_for

MAX_TEXT = 1024
FEEDS = ("kev", "epss")
_UPSTREAM_WORKERS = 8


class InvalidRequest(ValueError):
    """The request body does not have the documented form."""


class TooManyPackages(InvalidRequest):
    """More packages than one request may hold; a client can send them in parts."""


@dataclass(frozen=True)
class Item:
    """One package of a report request."""

    ecosystem: str  # what coverage is counted under
    name: str
    version: str
    purl: str | None
    query: PackageQuery | None  # None: no OSV ecosystem corresponds to the package
    ref: str | None = None  # bom-ref of the component in a CycloneDX request

    def echo(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
        }


@dataclass
class Report:
    findings: list[dict[str, Any]] = field(default_factory=list)
    # The request item of every finding, in the same order.
    items: list[Item] = field(default_factory=list)
    coverage: list[dict[str, Any]] = field(default_factory=list)
    packages: list[Item] = field(default_factory=list)
    # State of the KEV catalog and the EPSS scores the findings were joined with.
    feeds: list[dict[str, Any]] = field(default_factory=list)
    generated: str = ""

    def as_json(self) -> dict[str, Any]:
        return {
            "findings": self.findings,
            "coverage": self.coverage,
            "feeds": self.feeds,
            "generated": self.generated,
        }

    def chunks(self, size: int = 500) -> Iterator[bytes]:
        """The JSON document of ``as_json`` in pieces, for answers too large to build at once."""
        yield b'{"findings": ['
        for start in range(0, len(self.findings), size):
            part = self.findings[start : start + size]
            text = ", ".join(json.dumps(finding, ensure_ascii=False) for finding in part)
            yield (", " + text if start else text).encode()
        rest = {"coverage": self.coverage, "feeds": self.feeds, "generated": self.generated}
        yield b"], " + json.dumps(rest, ensure_ascii=False).encode()[1:]


def lister(view: View) -> EcosystemLister:
    def existing(base: str) -> tuple[str, ...]:
        source = view.sources.get(base)
        return source.ecosystems if source is not None else ()

    return existing


def _text(entry: dict[str, Any], key: str, position: int) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value or len(value) > MAX_TEXT:
        raise InvalidRequest(
            f"packages[{position}].{key} must be a string of 1 to {MAX_TEXT} characters"
        )
    return value


def items_from_list(body: dict[str, Any], existing: EcosystemLister, limit: int) -> list[Item]:
    packages = body.get("packages")
    if not isinstance(packages, list):
        raise InvalidRequest('the body needs a "packages" list or must be a CycloneDX BOM')
    if len(packages) > limit:
        raise TooManyPackages(
            f"more than {limit} packages in one request: send them in several requests, "
            "or raise ADVISORIES_MAX_REPORT_PACKAGES"
        )
    items: list[Item] = []
    for position, entry in enumerate(packages):
        if not isinstance(entry, dict):
            raise InvalidRequest(f"packages[{position}] must be an object")
        if "purl" in entry:
            purl = _text(entry, "purl", position)
            version = _text(entry, "version", position) if "version" in entry else None
            try:
                resolved = resolve_purl(purl, existing, version=version)
            except InvalidPurl as error:
                raise InvalidRequest(f"packages[{position}].purl is not a package URL") from error
            except UnmappedPurl as error:
                items.append(Item(error.label, purl, version or "", purl, None))
                continue
            if resolved.version is None:
                raise InvalidRequest(
                    f'packages[{position}] has no version: put it in the purl or in "version"'
                )
            items.append(
                Item(resolved.ecosystem, resolved.name, resolved.version, purl, resolved.query)
            )
            continue
        ecosystem = _text(entry, "ecosystem", position)
        name = _text(entry, "name", position)
        version = _text(entry, "version", position)
        items.append(Item(ecosystem, name, version, None, PackageQuery(ecosystem, name, version)))
    return items


def _cve(vuln_id: str, aliases: list[str]) -> str | None:
    for candidate in (vuln_id, *aliases):
        if candidate.startswith("CVE-"):
            return candidate
    return None


def _has_data(view: View, query: PackageQuery) -> bool:
    """Whether the mirror holds any record for the release the query names."""
    source = view.sources[base_of(query.ecosystem)]
    if query.expanded is not None:
        return bool(query.expanded)
    return any(query_selects(query.ecosystem, ecosystem) for ecosystem in source.ecosystems)


def _newest(view: View, query: PackageQuery) -> str | None:
    """The newest publication day among the records a query is matched against."""
    source = view.sources[base_of(query.ecosystem)]
    days = view.newest(source)
    if not days:
        return None
    if query.expanded is not None:
        found = [days.get(ecosystem) for ecosystem in query.expanded]
    else:
        found = [day for name, day in days.items() if query_selects(query.ecosystem, name)]
    return max((day for day in found if day is not None), default=None)


def fixed_from_record(record: dict[str, Any], query: PackageQuery) -> list[str]:
    """Fixed versions a record names for a package (used for forwarded answers)."""
    base = base_of(query.ecosystem)
    ordering = ordering_for(base)
    name = match_name(base, query.name)
    entries = []
    plain: list[str] = []
    for affected in record.get("affected") or []:
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict) or not isinstance(package.get("name"), str):
            continue
        ecosystem = package.get("ecosystem")
        if not isinstance(ecosystem, str) or not query_selects(query.ecosystem, ecosystem):
            continue
        if match_name(base, package["name"]) != name:
            continue
        entry = entry_from_affected(str(record.get("id")), affected)
        entries.append(entry)
        plain.extend(value for events in entry.ranges for kind, value in events if kind == 2)
    if ordering is None or query.version is None:
        return list(dict.fromkeys(plain))
    out: list[str] = []
    for match in match_group(ordering, build_group(ordering, entries), query.version):
        out.extend(version for version in match.fixed if version not in out)
    return out


class _Builder:
    def __init__(self, view: View) -> None:
        self.view = view
        self.report = Report(generated=now_iso())
        feeds = view.feeds()
        self.epss_date = feeds["epss"].data_date if "epss" in feeds else None
        for name in FEEDS:
            held = feeds.get(name)
            if held is None or held.updated is None or not held.records:
                self.report.feeds.append({"name": name, "updated": None, "data_date": None})
            else:
                self.report.feeds.append(
                    {"name": name, "updated": held.updated, "data_date": held.data_date}
                )
        self._kev: dict[str, dict[str, Any]] = {}
        self._epss: dict[str, dict[str, Any] | None] = {}
        self._coverage: dict[str, dict[str, Any]] = {}
        # A record that affects many packages of one request (a kernel CVE and twenty
        # kernel flavours) is read and described once; its findings share the result.
        self._infos: dict[tuple[str, str], RecordInfo | None] = {}
        self._common: dict[tuple[str, str], tuple[Any, ...]] = {}
        self._echo: dict[int, dict[str, Any]] = {}

    def infos(self, source: Source, vuln_ids: list[str]) -> dict[str, RecordInfo]:
        missing = [vuln_id for vuln_id in vuln_ids if (source.name, vuln_id) not in self._infos]
        if missing:
            found = self.view.record_info(source, missing)
            for vuln_id in missing:
                self._infos[source.name, vuln_id] = found.get(vuln_id)
        out = {}
        for vuln_id in vuln_ids:
            info = self._infos[source.name, vuln_id]
            if info is not None:
                out[vuln_id] = info
        return out

    def cover(self, item: Item, source: str, updated: str | None) -> None:
        entry = self._coverage.get(item.ecosystem)
        if entry is None:
            entry = {
                "ecosystem": item.ecosystem,
                "source": source,
                "updated": updated,
                # read once per coverage entry, from what the last load recorded
                "newest": (
                    _newest(self.view, item.query)
                    if source == "mirror" and item.query is not None
                    else None
                ),
                "packages": 0,
            }
            self._coverage[item.ecosystem] = entry
            self.report.coverage.append(entry)
        entry["packages"] += 1

    def uncover(self, ecosystem: str) -> None:
        entry = self._coverage[ecosystem]
        entry["source"], entry["updated"], entry["newest"] = "none", None, None

    def _kev_of(self, cves: list[str]) -> dict[str, Any]:
        key = "\t".join(cves)
        if key not in self._kev:
            found = self.view.kev(cves)
            entry: dict[str, Any] = {
                "listed": False, "date_added": None, "due_date": None, "ransomware": False,
            }  # fmt: skip
            for cve in cves:
                if cve in found:
                    kev = found[cve]
                    entry = {
                        "listed": True,
                        "date_added": kev.date_added,
                        "due_date": kev.due_date,
                        "ransomware": kev.ransomware,
                    }
                    break
            self._kev[key] = entry
        return self._kev[key]

    def _epss_of(self, cves: list[str]) -> dict[str, Any] | None:
        key = "\t".join(cves)
        if key not in self._epss:
            found = self.view.epss(cves)
            best = max(found.values(), key=lambda epss: epss.score, default=None)
            self._epss[key] = (
                None
                if best is None
                else {"score": best.score, "percentile": best.percentile, "date": self.epss_date}
            )
        return self._epss[key]

    def add(
        self, item: Item, vuln_id: str, summary: dict[str, Any], modified: str | None,
        fixed: list[str],
    ) -> None:  # fmt: skip
        assert item.query is not None
        key = (item.query.ecosystem.partition(":")[0], vuln_id)
        common = self._common.get(key)
        if common is None:
            aliases = [alias for alias in summary.get("a") or [] if isinstance(alias, str)]
            cves = [candidate for candidate in (vuln_id, *aliases) if candidate.startswith("CVE-")]
            common = self._common[key] = (
                aliases,
                _cve(vuln_id, aliases),
                summary.get("s") or "",
                self._kev_of(cves),
                self._epss_of(cves),
                list(summary.get("r") or []),
                summary.get("p"),
            )
        echo = self._echo.get(id(item))
        if echo is None:
            echo = self._echo[id(item)] = item.echo()
        aliases, cve, text, kev, epss, references, published = common
        self.report.findings.append(
            {
                "package": echo,
                "id": vuln_id,
                "aliases": aliases,
                "cve": cve,
                "summary": text,
                "severity": severity_of(summary, item.query.ecosystem, item.query.name),
                "fixed": fixed,
                "kev": kev,
                "epss": epss,
                "references": references,
                "published": published,
                "modified": modified,
            }
        )
        self.report.items.append(item)


def build_report(view: View, items: list[Item], upstream: Upstream | None = None) -> Report:
    """Look every package up and describe what was found and what could not be answered."""
    builder = _Builder(view)
    seen: set[tuple[str, str, str, str | None]] = set()
    forwarded: list[Item] = []
    for item in items:
        key = (item.ecosystem, item.name, item.version, item.purl)
        if key in seen:
            continue
        seen.add(key)
        builder.report.packages.append(item)
        if item.query is None:
            builder.cover(item, "none", None)
            continue
        try:
            source = source_for(view, item.query.ecosystem)
        except NotMirrored:
            if upstream is None:
                builder.cover(item, "none", None)
            else:
                builder.cover(item, "upstream", builder.report.generated)
                forwarded.append(item)
            continue
        except Unanswerable:
            builder.cover(item, "none", None)
            continue
        if not _has_data(view, item.query):
            builder.cover(item, "none", None)
            continue
        builder.cover(item, "mirror", source.updated)
        hits = match_package(view, item.query)
        if not hits:
            continue
        infos = builder.infos(source, [hit.vuln_id for hit in hits])
        for hit in hits:
            info = infos.get(hit.vuln_id)
            if info is not None:
                builder.add(item, hit.vuln_id, info.summary, info.modified, list(hit.fixed))
    if forwarded and upstream is not None:
        _forward(builder, forwarded, upstream)
    return builder.report


def _forward(builder: _Builder, items: list[Item], upstream: Upstream) -> None:
    queries = []
    for item in items:
        assert item.query is not None
        package = {"ecosystem": item.query.ecosystem, "name": item.query.name}
        queries.append({"package": package, "version": item.query.version})
    try:
        ids = upstream.ids(queries)
        wanted = sorted({vuln_id for found in ids for vuln_id in found})
        with ThreadPoolExecutor(max_workers=_UPSTREAM_WORKERS) as pool:
            records = dict(zip(wanted, pool.map(upstream.record, wanted), strict=True))
    except UpstreamError:
        for ecosystem in {item.ecosystem for item in items}:
            builder.uncover(ecosystem)
        return
    for item, found in zip(items, ids, strict=True):
        assert item.query is not None
        for vuln_id in sorted(set(found)):
            record = records.get(vuln_id)
            if record is None:
                continue
            modified = record.get("modified")
            builder.add(
                item,
                vuln_id,
                summarize(record),
                modified if isinstance(modified, str) else None,
                fixed_from_record(record, item.query),
            )
