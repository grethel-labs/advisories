"""Timestamps: RFC 3339 in UTC, as OSV writes them."""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, timedelta

_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|z|[+-]\d{2}:\d{2})?\Z"
)


def now() -> datetime:
    return datetime.now(UTC)


def to_iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return to_iso(now())


def from_iso(text: str) -> datetime:
    return datetime.fromtimestamp(to_ns(text) / 1e9, UTC)


def to_ns(text: str) -> int:
    """Nanoseconds since the epoch; OSV timestamps carry up to nine fractional digits."""
    match = _RFC3339.match(text.strip())
    if match is None:
        raise ValueError(f"not an RFC 3339 timestamp: {text!r}")
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    moment = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    seconds = int(moment.timestamp())
    zone = match.group(8)
    if zone and zone not in "Zz":
        sign = 1 if zone[0] == "+" else -1
        seconds -= sign * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    fraction = (match.group(7) or "").ljust(9, "0")
    return seconds * 1_000_000_000 + int(fraction)


def age_seconds(text: str | None) -> float | None:
    if not text:
        return None
    return max(0.0, (now() - from_iso(text)).total_seconds())


def day_of(text: object, *, latest: str | None = None) -> str | None:
    """The calendar day (``YYYY-MM-DD``, UTC) of an RFC 3339 timestamp.

    None if the text is no timestamp, or if its day is after ``latest``.
    """
    if not isinstance(text, str):
        return None
    try:
        day = from_iso(text).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return None
    return None if latest is not None and day > latest else day


def tomorrow() -> str:
    return (now().date() + timedelta(days=1)).isoformat()


def is_day(text: object) -> bool:
    if not isinstance(text, str) or len(text) != 10:
        return False
    try:
        return date.fromisoformat(text).isoformat() == text
    except ValueError:
        return False
