"""CycloneDX JSON: packages from a BOM, and a report as a BOM with vulnerabilities."""

from __future__ import annotations

import uuid
from typing import Any

from advisories import __version__
from advisories.purl import (
    EcosystemLister,
    InvalidPurl,
    OsHint,
    UnmappedPurl,
    resolve_purl,
    source_rpm,
)
from advisories.report import MAX_TEXT, Item, Report, TooManyPackages

MEDIA_TYPE = "application/vnd.cyclonedx+json"
SPEC_VERSION = "1.6"
_MAX_DEPTH = 32
_TRIVY = "aquasecurity:trivy:"
_SYFT = "syft:metadata:"
_METHODS = {"cvss_v4": "CVSSv4", "cvss_v2": "CVSSv2"}


def is_bom(body: dict[str, Any]) -> bool:
    return body.get("bomFormat") == "CycloneDX"


def _walk(components: Any, depth: int = 0) -> list[dict[str, Any]]:
    """All components of a BOM, nested ones included."""
    if not isinstance(components, list) or depth > _MAX_DEPTH:
        return []
    out: list[dict[str, Any]] = []
    for component in components:
        if isinstance(component, dict):
            out.append(component)
            out.extend(_walk(component.get("components"), depth + 1))
    return out


def _properties(component: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    properties = component.get("properties")
    for entry in properties if isinstance(properties, list) else []:
        if isinstance(entry, dict):
            name, value = entry.get("name"), entry.get("value")
            if isinstance(name, str) and isinstance(value, str) and len(value) <= MAX_TEXT:
                out.setdefault(name, value)
    return out


def _source_package(component: dict[str, Any]) -> tuple[str | None, str | None]:
    """Name and version of the source package, as Trivy and Syft record them."""
    properties = _properties(component)
    name = properties.get(_TRIVY + "SrcName") or None
    version = properties.get(_TRIVY + "SrcVersion") or None
    if version is not None:
        release, epoch = properties.get(_TRIVY + "SrcRelease"), properties.get(_TRIVY + "SrcEpoch")
        if release:
            version = f"{version}-{release}"
        if epoch and epoch != "0":
            version = f"{epoch}:{version}"
    if name is None:
        # Syft: Debian "source", Alpine "originPackage", rpm "sourceRpm".
        name = properties.get(_SYFT + "source") or properties.get(_SYFT + "originPackage") or None
        version = properties.get(_SYFT + "sourceVersion") or None
        from_rpm = source_rpm(properties.get(_SYFT + "sourceRpm", ""))
        if name is None and from_rpm is not None:
            name, version = from_rpm
    return name, version


def _short(value: Any) -> str:
    return value[:MAX_TEXT] if isinstance(value, str) else ""


def items_from_bom(bom: dict[str, Any], existing: EcosystemLister, limit: int) -> list[Item]:
    """The packages of a BOM. Components that are not packages are left out;
    packages that cannot be mapped to an OSV ecosystem are kept without a query."""
    components = _walk(bom.get("components"))
    if len(components) > limit:
        raise TooManyPackages(
            f"more than {limit} components in one request: split the BOM into several, each "
            "with its operating-system component, or raise ADVISORIES_MAX_REPORT_PACKAGES"
        )
    os_hint: OsHint | None = None
    for component in components:
        if component.get("type") == "operating-system":
            name, version = component.get("name"), component.get("version")
            if isinstance(name, str) and isinstance(version, str) and name and version:
                os_hint = OsHint(name[:MAX_TEXT], version[:MAX_TEXT])
                break
    items: list[Item] = []
    for component in components:
        if component.get("type") == "operating-system":
            continue
        purl, version = component.get("purl"), component.get("version")
        name = _short(component.get("name"))
        ref = component.get("bom-ref")
        ref = ref if isinstance(ref, str) and ref else None
        if not isinstance(purl, str) or not purl:
            # No package URL and no version: a file, a lock file or a similar holder.
            if isinstance(version, str) and version:
                items.append(Item("unmapped:no-purl", name, _short(version), None, None, ref))
            continue
        if len(purl) > MAX_TEXT:
            items.append(Item("unmapped:invalid-purl", name, _short(version), None, None, ref))
            continue
        source_name, source_version = _source_package(component)
        try:
            resolved = resolve_purl(
                purl,
                existing,
                source_name=source_name,
                source_version=source_version,
                os_hint=os_hint,
                version=version if isinstance(version, str) and version else None,
            )
        except InvalidPurl:
            items.append(Item("unmapped:invalid-purl", name, _short(version), purl, None, ref))
            continue
        except UnmappedPurl as error:
            items.append(Item(error.label, name, _short(version), purl, None, ref))
            continue
        if resolved.version is None:
            items.append(Item("unmapped:no-version", resolved.name, "", purl, None, ref))
            continue
        items.append(
            Item(resolved.ecosystem, resolved.name, resolved.version, purl, resolved.query, ref)
        )
    return items


def _rating(severity: dict[str, Any]) -> dict[str, Any] | None:
    source = severity["source"]
    if source == "none":
        return None
    rating: dict[str, Any] = {"severity": severity["level"]}
    vector = severity["vector"]
    if severity["score"] is not None and vector is not None:
        if source == "cvss_v3":
            method = "CVSSv3" if vector.startswith("CVSS:3.0") else "CVSSv31"
        else:
            method = _METHODS[source]
        rating.update(score=severity["score"], method=method, vector=vector)
    else:
        rating["method"] = "other"
    return rating


def _property(name: str, value: Any) -> dict[str, str]:
    if isinstance(value, bool):
        value = "true" if value else "false"
    return {"name": f"advisories:{name}", "value": str(value)}


def to_vdr(report: Report) -> dict[str, Any]:
    """The report as a CycloneDX BOM: the packages asked about and what affects them."""
    refs: dict[int, str] = {}
    used: set[str] = set()
    components = []
    for number, item in enumerate(report.packages):
        ref = item.ref or item.purl or f"{item.ecosystem}/{item.name}@{item.version}"
        if ref in used:
            ref = f"{ref}#{number}"
        used.add(ref)
        refs[id(item)] = ref
        component: dict[str, Any] = {"type": "library", "bom-ref": ref, "name": item.name}
        if item.version:
            component["version"] = item.version
        if item.purl:
            component["purl"] = item.purl
        component["properties"] = [_property("ecosystem", item.ecosystem)]
        components.append(component)
    vulnerabilities: dict[str, dict[str, Any]] = {}
    for finding, item in zip(report.findings, report.items, strict=True):
        entry = vulnerabilities.get(finding["id"])
        ref = refs[id(item)]
        if entry is not None:
            if all(affect["ref"] != ref for affect in entry["affects"]):
                entry["affects"].append({"ref": ref})
            continue
        entry = {"bom-ref": f"vulnerability/{finding['id']}", "id": finding["id"]}
        related = [alias for alias in finding["aliases"] if alias != finding["id"]]
        if related:
            entry["references"] = [
                {"id": alias, "source": {"name": alias.split("-", 1)[0]}} for alias in related
            ]
        rating = _rating(finding["severity"])
        if rating is not None:
            entry["ratings"] = [rating]
        if finding["summary"]:
            entry["description"] = finding["summary"]
        if finding["fixed"]:
            entry["recommendation"] = "Fixed in " + ", ".join(finding["fixed"])
        if finding["references"]:
            entry["advisories"] = [{"url": url} for url in finding["references"]]
        if finding["published"]:
            entry["published"] = finding["published"]
        if finding["modified"]:
            entry["updated"] = finding["modified"]
        entry["affects"] = [{"ref": ref}]
        properties = [_property("kev:listed", finding["kev"]["listed"])]
        if finding["kev"]["listed"]:
            properties.append(_property("kev:ransomware", finding["kev"]["ransomware"]))
            for key in ("date_added", "due_date"):
                if finding["kev"][key]:
                    properties.append(_property(f"kev:{key}", finding["kev"][key]))
        if finding["epss"] is not None:
            properties.append(_property("epss:score", finding["epss"]["score"]))
            properties.append(_property("epss:percentile", finding["epss"]["percentile"]))
            if finding["epss"]["date"]:
                properties.append(_property("epss:date", finding["epss"]["date"]))
        entry["properties"] = properties
        vulnerabilities[finding["id"]] = entry
    coverage = []
    for entry in report.coverage:
        value = f"source={entry['source']}; packages={entry['packages']}"
        if entry["updated"]:
            value += f"; updated={entry['updated']}"
        if entry["newest"]:
            value += f"; newest={entry['newest']}"
        coverage.append(_property(f"coverage:{entry['ecosystem']}", value))
    for feed in report.feeds:
        parts = [f"{key}={feed[key]}" for key in ("updated", "data_date") if feed[key]]
        coverage.append(_property(f"feed:{feed['name']}", "; ".join(parts) or "loaded=false"))
    return {
        "$schema": f"http://cyclonedx.org/schema/bom-{SPEC_VERSION}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated,
            "tools": {
                "components": [
                    {"type": "application", "name": "advisories", "version": __version__}
                ]
            },
            "properties": coverage,
        },
        "components": components,
        "vulnerabilities": list(vulnerabilities.values()),
    }
