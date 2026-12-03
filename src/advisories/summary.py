"""The few fields of an OSV record that ``/v1/report`` needs.

They are extracted once, when a record is loaded, so that a report does not
have to decompress and parse whole records (some are several megabytes).
"""

from __future__ import annotations

from typing import Any

MAX_REFERENCES = 20
MAX_SUMMARY = 300
_CVSS_TYPES = ("CVSS_V2", "CVSS_V3", "CVSS_V4")
_REFERENCE_ORDER = {"ADVISORY": 0, "FIX": 1, "REPORT": 2, "WEB": 3, "ARTICLE": 3}


def _strings(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _severities(value: Any) -> list[list[str]]:
    out = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, dict) and isinstance(item.get("score"), str):
            kind = item.get("type")
            out.append([kind if isinstance(kind, str) else "", item["score"]])
    return out


def _text(record: dict[str, Any]) -> str:
    summary = record.get("summary")
    if isinstance(summary, str) and summary.strip():
        text = summary.strip()
    else:
        details = record.get("details")
        text = details.strip().split("\n\n", 1)[0] if isinstance(details, str) else ""
        text = " ".join(text.split())
    if len(text) > MAX_SUMMARY:
        text = text[: MAX_SUMMARY - 1].rstrip() + "…"
    return text


def _references(record: dict[str, Any]) -> list[str]:
    found: list[tuple[int, int, str]] = []
    seen: set[str] = set()
    references = record.get("references")
    for position, reference in enumerate(references if isinstance(references, list) else []):
        if not isinstance(reference, dict):
            continue
        url = reference.get("url")
        if isinstance(url, str) and url not in seen:
            seen.add(url)
            found.append((_REFERENCE_ORDER.get(str(reference.get("type")), 4), position, url))
    return [url for _, _, url in sorted(found)[:MAX_REFERENCES]]


def _rating(affected: dict[str, Any]) -> str | None:
    """A distribution's own rating of an affected package, if it gives one."""
    specific = affected.get("ecosystem_specific")
    if not isinstance(specific, dict):
        return None
    for key in ("severity", "urgency", "ubuntu_priority"):
        value = specific.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def package_key(ecosystem: str, name: str) -> str:
    return f"{ecosystem}\t{name}"


def summarize(record: dict[str, Any]) -> dict[str, Any]:
    """Compact form of a record; see ``advisories.report`` for the reader."""
    aliases: list[str] = []
    for alias in (*_strings(record.get("aliases")), *_strings(record.get("upstream"))):
        if alias not in aliases:
            aliases.append(alias)
    severities = _severities(record.get("severity"))
    summary: dict[str, Any] = {"a": aliases, "s": _text(record), "r": _references(record)}
    published = record.get("published")
    if isinstance(published, str):
        summary["p"] = published
    if severities:
        summary["sv"] = severities
    database = record.get("database_specific")
    if isinstance(database, dict) and isinstance(database.get("severity"), str):
        summary["db"] = database["severity"]
    has_cvss = any(kind in _CVSS_TYPES for kind, _ in severities)
    per_package: dict[str, dict[str, Any]] = {}
    affected_list = record.get("affected")
    for affected in affected_list if isinstance(affected_list, list) else []:
        if not isinstance(affected, dict) or not isinstance(affected.get("package"), dict):
            continue
        ecosystem, name = affected["package"].get("ecosystem"), affected["package"].get("name")
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            continue
        own: dict[str, Any] = {}
        own_severities = _severities(affected.get("severity"))
        if own_severities:
            own["sv"] = own_severities
        rating = None if has_cvss else _rating(affected)
        if rating:
            own["l"] = rating
        if own:
            per_package[package_key(ecosystem, name)] = own
    if per_package:
        summary["es"] = per_package
    return summary
