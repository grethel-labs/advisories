"""The match index: which versions of a package a record affects.

All affected entries of one package in one ecosystem (for example ``openssl``
in ``Debian:12``) form a group. Building a group sorts every version string
that occurs in it once, with the ecosystem's ordering, so that a query only
has to find the position of its own version (a binary search) and can then
decide every entry with integer comparisons.

The decision itself follows the osv.dev API server
(go/internal/database/datastore/vulnerability_matching.go): a version matches
an entry if it equals one of the enumerated ``versions``, or if the last event
at or below it in one of the ranges is ``introduced`` (or a ``last_affected``
at exactly that version).
"""

from __future__ import annotations

import json
import re
import zlib
from bisect import bisect_left
from dataclasses import dataclass, field
from functools import cmp_to_key, lru_cache
from typing import Any

from advisories.versions import InvalidVersion, Ordering

INTRODUCED, LAST_AFFECTED, FIXED, LIMIT = 0, 1, 2, 3
EVENT_TYPES = {
    "introduced": INTRODUCED,
    "last_affected": LAST_AFFECTED,
    "fixed": FIXED,
    "limit": LIMIT,
}
ZERO = "0"

type Event = tuple[int, str]


@dataclass
class Entry:
    """One ``affected[]`` element of a record, reduced to what matching needs."""

    vuln_id: str
    ranges: list[list[Event]] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Match:
    vuln_id: str
    fixed: tuple[str, ...]


class Incomparable(Exception):
    """Two versions could not be compared."""


@lru_cache(maxsize=1 << 17)
def _parse(ordering: Ordering, version: str) -> Any:
    return ordering.parse(version)


def _compare(ordering: Ordering, a: str, b: str) -> int:
    """Compare two version strings; ``0`` sorts below everything, as on osv.dev."""
    if ZERO in (a, b):
        return (a != ZERO) - (b != ZERO)
    try:
        return ordering.compare(_parse(ordering, a), _parse(ordering, b))
    except InvalidVersion as error:
        raise Incomparable from error


def events_of(range_: dict[str, Any]) -> list[Event]:
    """The events of an OSV range that carry a version, in their original order."""
    events: list[Event] = []
    for event in range_.get("events") or []:
        for kind, value in event.items():
            if kind in EVENT_TYPES and isinstance(value, str) and value:
                events.append((EVENT_TYPES[kind], value))
    return events


def entry_from_affected(vuln_id: str, affected: dict[str, Any]) -> Entry:
    ranges = []
    for range_ in affected.get("ranges") or []:
        if range_.get("type") in ("ECOSYSTEM", "SEMVER"):
            events = events_of(range_)
            if events:
                ranges.append(events)
    versions = [v for v in affected.get("versions") or [] if isinstance(v, str)]
    return Entry(vuln_id, ranges, versions)


# --- building ---------------------------------------------------------------


def _rank(ordering: Ordering, strings: set[str]) -> tuple[list[list[str]], list[str]]:
    """Sort version strings into ranks of equal versions; return (ranks, unparseable)."""
    parsed: list[tuple[str, Any]] = []
    unparseable: list[str] = []
    for text in sorted(strings):
        if text == ZERO:
            continue
        try:
            parsed.append((text, _parse(ordering, text)))
        except InvalidVersion:
            unparseable.append(text)

    def by_version(a: tuple[str, Any], b: tuple[str, Any]) -> int:
        return ordering.compare(a[1], b[1])

    try:
        if ordering.native:
            parsed.sort(key=lambda item: item[1])
        else:
            parsed.sort(key=cmp_to_key(by_version))
        ranks: list[list[str]] = [[ZERO]]
        previous: Any = None
        for text, value in parsed:
            if previous is not None and ordering.compare(previous, value) == 0:
                ranks[-1].append(text)
            else:
                ranks.append([text])
            previous = value
    except InvalidVersion:
        # The ordering refused a pair. Nothing is ranked; every comparison of
        # this group is then made pairwise at query time.
        return [[ZERO]], sorted(strings - {ZERO})
    return ranks, unparseable


def _runs(indexes: list[int]) -> list[int]:
    """Sorted indexes as flat ``[start, length, start, length, ...]``."""
    out: list[int] = []
    for index in sorted(set(indexes)):
        if out and out[-2] + out[-1] == index:
            out[-1] += 1
        else:
            out += [index, 1]
    return out


def build_group(ordering: Ordering, entries: list[Entry]) -> bytes:
    """Encode the entries of one (ecosystem, package) pair."""
    strings: set[str] = set()
    for entry in entries:
        strings.update(entry.versions)
        for events in entry.ranges:
            strings.update(value for _, value in events)
    ranks, unparseable = _rank(ordering, strings)
    position: dict[str, int] = {}
    for index, same in enumerate(ranks):
        for text in same:
            position[text] = index
    extra = {text: len(ranks) + index for index, text in enumerate(unparseable)}
    encoded = []
    for entry in entries:
        ranges: list[Any] = []
        for events in entry.ranges:
            if all(value in position for _, value in events):
                ranges.append(sorted({position[value] * 4 + kind for kind, value in events}))
            else:
                # osv.dev sorts a range with an unreadable version as plain text.
                ranges.append({"s": sorted({(value, kind) for kind, value in events})})
        listed = [position[v] if v in position else extra[v] for v in entry.versions]
        encoded.append([entry.vuln_id, ranges, _runs(listed)])
    document = {"r": ranks, "x": unparseable, "e": encoded}
    return zlib.compress(json.dumps(document, separators=(",", ":")).encode(), 6)


def decode_group(blob: bytes) -> list[Entry]:
    """The entries of a group, for rebuilding it after a record changed.

    A rank of several equal spellings (``1.0`` and ``1.0.0``) is restored with
    all its spellings, which is equivalent for matching.
    """
    document = json.loads(zlib.decompress(blob))
    ranks: list[list[str]] = document["r"]
    unparseable: list[str] = document["x"]
    entries = []
    for vuln_id, ranges, runs in document["e"]:
        restored: list[list[Event]] = []
        for encoded in ranges:
            if isinstance(encoded, dict):
                restored.append([(kind, value) for value, kind in encoded["s"]])
            else:
                restored.append([(code & 3, ranks[code >> 2][0]) for code in encoded])
        versions: list[str] = []
        for start, length in zip(runs[::2], runs[1::2], strict=True):
            for index in range(start, start + length):
                if index < len(ranks):
                    versions.extend(ranks[index])
                else:
                    versions.append(unparseable[index - len(ranks)])
        entries.append(Entry(vuln_id, restored, versions))
    return entries


# --- matching ---------------------------------------------------------------

_TAG_PART = re.compile(r"[0-9]+|rc[0-9]*|alpha[0-9]*|beta[0-9]*|preview[0-9]*", re.IGNORECASE)
_SEPARATORS = re.compile(r"[-_.]+")
_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def _normalize_tag(version: str) -> str:
    """osv.dev's fuzzy form of a version: its numbers and pre-release words."""
    text = "0" + version if version.startswith(".") else version
    parts = []
    for match in _TAG_PART.finditer(text):
        word = match.group(0)
        start = match.start()
        # A word such as "rc" does not count inside another word ("arc").
        if word[0] in _LETTERS and start > 0 and text[start - 1] in _LETTERS:
            continue
        parts.append(word)
    return "-".join(parts) if parts else text


def _canonical(version: str) -> str:
    return _SEPARATORS.sub(".", version.lower()).strip(".")


def _in_runs(runs: list[int], index: int) -> bool:
    for offset in range(0, len(runs), 2):
        start = runs[offset]
        if start > index:
            return False
        if index < start + runs[offset + 1]:
            return True
    return False


def _irregular_range_matches(ordering: Ordering, version: str, events: list[list[Any]]) -> bool:
    """The osv.dev scan for a range that was sorted as text."""
    for value, kind in reversed(events):
        try:
            order = _compare(ordering, version, value)
        except Incomparable:
            continue
        if order < 0:
            continue
        if kind == INTRODUCED:
            return True
        return order == 0 and kind == LAST_AFFECTED
    return False


def _locate(ordering: Ordering, version: str, ranks: list[list[str]]) -> tuple[int, bool]:
    """Number of ranks at or below ``version``, and whether the last of them equals it."""
    if version == ZERO:
        return 1, True
    low, high = 1, len(ranks)
    while low < high:
        middle = (low + high) // 2
        if _compare(ordering, ranks[middle][0], version) <= 0:
            low = middle + 1
        else:
            high = middle
    equal = low > 1 and _compare(ordering, ranks[low - 1][0], version) == 0
    return low, equal


def _fixed_after(ranges: list[Any], ranks: list[list[str]], count: int) -> list[str]:
    """Per range, the first fixed version above the queried one."""
    fixed = []
    for encoded in ranges:
        if isinstance(encoded, dict):
            continue
        for code in encoded[bisect_left(encoded, count * 4) :]:
            if code & 3 == FIXED:
                fixed.append(ranks[code >> 2][0])
                break
    return fixed


def match_group(
    ordering: Ordering, blob: bytes, version: str | None, *, version_list_only: bool = False
) -> list[Match]:
    """The entries of a group that affect ``version`` (all of them when it is None)."""
    document = json.loads(zlib.decompress(blob))
    entries: list[list[Any]] = document["e"]
    if not version:
        return [Match(entry[0], ()) for entry in entries]
    ranks: list[list[str]] = document["r"]
    unparseable: list[str] = document["x"]
    try:
        if version != ZERO:
            _parse(ordering, version)
    except InvalidVersion:
        return _match_as_text(version, entries, ranks, unparseable)
    try:
        count, equal = _locate(ordering, version, ranks)
    except Incomparable:
        return []
    equal_rank = count - 1 if equal else -1
    # Listed versions that could not be ranked are compared one by one.
    equal_extra = set()
    for offset, text in enumerate(unparseable):
        try:
            if _compare(ordering, version, text) == 0:
                equal_extra.add(len(ranks) + offset)
        except Incomparable:
            continue
    threshold = count * 4
    matches = []
    for vuln_id, ranges, runs in entries:
        hit = equal_rank >= 0 and _in_runs(runs, equal_rank)
        if not hit and equal_extra:
            hit = any(_in_runs(runs, index) for index in equal_extra)
        if not hit and not version_list_only:
            for encoded in ranges:
                if isinstance(encoded, dict):
                    if _irregular_range_matches(ordering, version, encoded["s"]):
                        hit = True
                        break
                    continue
                at = bisect_left(encoded, threshold) - 1
                if at < 0:
                    continue
                code = encoded[at]
                kind = code & 3
                if kind == INTRODUCED or (
                    kind == LAST_AFFECTED and equal and code >> 2 == count - 1
                ):
                    hit = True
                    break
        if hit:
            matches.append(Match(vuln_id, tuple(_fixed_after(ranges, ranks, count))))
    return matches


def _match_as_text(
    version: str, entries: list[list[Any]], ranks: list[list[str]], unparseable: list[str]
) -> list[Match]:
    """osv.dev's fallback for a version the ecosystem cannot read: compare as text."""
    tag, canonical = _normalize_tag(version), _canonical(version)
    wanted = set()
    for index, same in enumerate([*ranks, *([text] for text in unparseable)]):
        for text in same:
            if text == version or _normalize_tag(text) == tag or _canonical(text) == canonical:
                wanted.add(index)
    matches = []
    for vuln_id, _ranges, runs in entries:
        if any(_in_runs(runs, index) for index in wanted):
            matches.append(Match(vuln_id, ()))
    return matches
