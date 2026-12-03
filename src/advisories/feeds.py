"""The two enrichment feeds: CISA KEV (JSON) and FIRST EPSS (gzip-compressed CSV)."""

from __future__ import annotations

import json
import re
import zlib

_CVE = re.compile(r"CVE-\d{4}-\d{4,}\Z")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
MAX_EPSS_BYTES = 512 * 1024 * 1024


class FeedError(ValueError):
    """The document is not what the feed is known to look like."""


def _date(value: object) -> str | None:
    match = _DATE.match(value) if isinstance(value, str) else None
    return match.group(0) if match else None


def parse_kev(
    content: bytes,
) -> tuple[list[tuple[str, str | None, str | None, int]], str | None]:
    """Rows of (CVE, date added, due date, used by ransomware) and the release date."""
    try:
        document = json.loads(content)
    except (ValueError, RecursionError) as error:
        raise FeedError("KEV: not JSON") from error
    entries = document.get("vulnerabilities") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise FeedError('KEV: no "vulnerabilities" list')
    rows: dict[str, tuple[str, str | None, str | None, int]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cve = entry.get("cveID")
        if not isinstance(cve, str) or not _CVE.match(cve):
            continue
        ransomware = str(entry.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        rows[cve] = (
            cve,
            _date(entry.get("dateAdded")),
            _date(entry.get("dueDate")),
            int(ransomware),
        )
    if not rows:
        raise FeedError("KEV: no usable entry")
    return list(rows.values()), _date(document.get("dateReleased"))


def gunzip(content: bytes, limit: int = MAX_EPSS_BYTES) -> bytes:
    """Decompress gzip data, refusing output over ``limit`` bytes."""
    decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)
    try:
        data = decompressor.decompress(content, limit + 1)
    except zlib.error as error:
        raise FeedError("not gzip data") from error
    if len(data) > limit:
        raise FeedError(f"decompressed data is larger than {limit} bytes")
    if not decompressor.eof:
        raise FeedError("gzip data ends early")
    return data


def parse_epss(text: bytes) -> tuple[list[tuple[str, float, float]], str | None]:
    """Rows of (CVE, score, percentile) and the date of the scores."""
    rows: dict[str, tuple[str, float, float]] = {}
    date: str | None = None
    header_seen = False
    for raw in text.split(b"\n"):
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        if line.startswith("#"):
            for part in line.lstrip("#").split(","):
                key, _, value = part.partition(":")
                if key.strip() == "score_date":
                    date = _date(value.strip())
            continue
        fields = line.split(",")
        if not header_seen:
            header_seen = True
            if [field.strip().lower() for field in fields[:3]] != ["cve", "epss", "percentile"]:
                raise FeedError("EPSS: unexpected columns")
            continue
        if len(fields) < 3 or not _CVE.match(fields[0]):
            continue
        try:
            score, percentile = float(fields[1]), float(fields[2])
        except ValueError:
            continue
        if 0.0 <= score <= 1.0 and 0.0 <= percentile <= 1.0:
            rows[fields[0]] = (fields[0], score, percentile)
    if not rows:
        raise FeedError("EPSS: no usable row")
    return list(rows.values()), date
