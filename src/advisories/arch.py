"""The Arch Linux security tracker as a mirrored source of its own.

OSV carries no Arch Linux records. The tracker publishes every advisory group (AVG)
in one JSON list: the packages it names, its status, the version found affected,
the version that fixes it and its CVE ids. Each group that can affect an installed
package becomes an OSV-shaped record of the ecosystem "Arch Linux", and the records
are loaded like any OSV archive, so that reports, queries, coverage and bundles treat
the ecosystem like every other. Versions are ordered as pacman orders them
(advisories.versions.alpm).

What becomes a record, as ``arch-audit`` reads the tracker: a group that is not
"Not affected" and either names a fixed version (installed versions older than it
are affected) or has none and is "Vulnerable" (every version is affected). Groups of
status "Unknown" or "Testing" without a fixed version say nothing usable.

The document is checked strictly: a shape the tracker is not known to have refuses
the whole download, and the data held stays.
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from advisories.ecosystems import ARCH_LINUX
from advisories.feeds import FeedError

MAX_TRACKER_BYTES = 32 * 1024 * 1024  # the document was 0.9 MB on 2026-12-06
MAX_GROUPS = 100_000
_AVG = re.compile(r"AVG-[0-9]{1,7}\Z")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}\Z")
# pacman package names: lower-case letters, digits and @._+-, not starting with - or .
_PACKAGE = re.compile(r"[a-z0-9@_+][a-z0-9@._+-]{0,127}\Z")
# epoch:pkgver-pkgrel; pkgver has no dash, no colon and no white space.
_VERSION = re.compile(r"(?:[0-9]{1,9}:)?[A-Za-z0-9._+~]{1,100}-[0-9]{1,9}(?:\.[0-9]{1,9})?\Z")
STATUSES = frozenset({"Unknown", "Vulnerable", "Fixed", "Not affected", "Testing"})
SEVERITIES = frozenset({"Unknown", "Low", "Medium", "High", "Critical"})
_FIELDS = ("name", "packages", "status", "severity", "type", "affected", "fixed", "issues")


def _group(item: Any, position: int) -> dict[str, Any]:
    where = f"Arch Linux tracker: group {position + 1}"
    if not isinstance(item, dict) or any(key not in item for key in _FIELDS):
        raise FeedError(f"{where} lacks one of {', '.join(_FIELDS)}")
    name, packages, issues = item["name"], item["packages"], item["issues"]
    if not isinstance(name, str) or not _AVG.match(name):
        raise FeedError(f"{where}: {name!r} is not an AVG id")
    if not isinstance(packages, list) or not packages or len(packages) > 1000:
        raise FeedError(f"{name}: no list of packages")
    for package in packages:
        if not isinstance(package, str) or not _PACKAGE.match(package):
            raise FeedError(f"{name}: {package!r} is not a package name")
    if not isinstance(issues, list) or len(issues) > 5000:
        raise FeedError(f"{name}: no list of issues")
    for issue in issues:
        if not isinstance(issue, str) or not _CVE.match(issue):
            raise FeedError(f"{name}: {issue!r} is not a CVE id")
    if item["status"] not in STATUSES:
        raise FeedError(f"{name}: unknown status {item['status']!r}")
    if item["severity"] not in SEVERITIES:
        raise FeedError(f"{name}: unknown severity {item['severity']!r}")
    if not isinstance(item["type"], str) or len(item["type"]) > 200:
        raise FeedError(f"{name}: no type")
    for key in ("affected", "fixed"):
        value = item[key]
        if value is not None and (not isinstance(value, str) or not _VERSION.match(value)):
            raise FeedError(f"{name}: {key} {value!r} is not a pacman version")
    if item["affected"] is None:
        raise FeedError(f"{name}: no affected version")
    return item


def parse_tracker(content: bytes) -> list[dict[str, Any]]:
    """The groups of the tracker's ``issues/all.json``, each checked. Raises FeedError."""
    try:
        document = json.loads(content)
    except (ValueError, RecursionError) as error:
        raise FeedError("Arch Linux tracker: not JSON") from error
    if not isinstance(document, list) or not 0 < len(document) <= MAX_GROUPS:
        raise FeedError("Arch Linux tracker: not a list of groups")
    groups = [_group(item, n) for n, item in enumerate(document)]
    if len({g["name"] for g in groups}) != len(groups):
        raise FeedError("Arch Linux tracker: an AVG id appears twice")
    return groups


def record(group: dict[str, Any], modified: str) -> dict[str, Any] | None:
    """The OSV-shaped record of one group, or None when it affects no version."""
    status, fixed = group["status"], group["fixed"]
    if status == "Not affected" or (fixed is None and status != "Vulnerable"):
        return None
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed is not None:
        events.append({"fixed": fixed})
    name = group["name"]
    return {
        "schema_version": "1.6.0",
        "id": name,
        "modified": modified,
        "aliases": list(group["issues"]),
        "summary": f"{group['type']} in {', '.join(group['packages'])}"[:500],
        "database_specific": {
            "severity": group["severity"],
            "status": status,
            "affected": group["affected"],
        },
        "references": [{"type": "ADVISORY", "url": f"https://security.archlinux.org/{name}"}],
        "affected": [
            {
                "package": {"ecosystem": ARCH_LINUX, "name": package},
                "ranges": [{"type": "ECOSYSTEM", "events": events}],
            }
            for package in group["packages"]
        ],
    }


def write_archive(content: bytes, target: Path, modified: str) -> tuple[int, str]:
    """Turn the tracker's document into an archive of OSV records, as OSV publishes one
    per ecosystem (``all.zip``). Returns the number of records and the document's SHA-256."""
    groups = parse_tracker(content)
    count = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for group in groups:
            found = record(group, modified)
            if found is None:
                continue
            archive.writestr(f"{found['id']}.json", json.dumps(found, separators=(",", ":")))
            count += 1
    if not count:
        raise FeedError("Arch Linux tracker: no group affects any version")
    return count, hashlib.sha256(content).hexdigest()
