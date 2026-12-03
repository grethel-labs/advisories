"""One severity statement per finding, from what an OSV record offers.

Order of preference: CVSS v4, v3, v2 vectors (scored here), then the rating of
the database that published the record, then the rating of the distribution.
Severity given for the affected package wins over severity given for the
record as a whole.
"""

from __future__ import annotations

from collections.abc import Callable
from functools import lru_cache
from typing import Any

from advisories import cvss
from advisories.ecosystems import query_selects


def _remembered(scorer: Callable[[str], float]) -> Callable[[str], float | None]:
    """The scorer with a memory: the same vectors come back in every report."""

    @lru_cache(maxsize=50_000)
    def score(vector: str) -> float | None:
        try:
            return scorer(vector)
        except cvss.InvalidVector:
            return None

    return score


_SCORERS: tuple[tuple[str, str, int, Callable[[str], float | None]], ...] = (
    ("CVSS_V4", "cvss_v4", 4, _remembered(cvss.score_v4)),
    ("CVSS_V3", "cvss_v3", 3, _remembered(cvss.score_v3)),
    ("CVSS_V2", "cvss_v2", 2, _remembered(cvss.score_v2)),
)
_WORDS = {
    "critical": "critical",
    "high": "high",
    "important": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "negligible": "low",
    "unimportant": "low",
}
UNKNOWN: dict[str, Any] = {"level": "unknown", "score": None, "vector": None, "source": "none"}


def _from_vectors(severities: list[list[str]]) -> dict[str, Any] | None:
    for kind, source, version, scorer in _SCORERS:
        best: tuple[float, str] | None = None
        for entry_kind, vector in severities:
            if entry_kind != kind:
                continue
            score = scorer(vector)
            if score is None:
                continue
            if best is None or score > best[0]:
                best = (score, vector)
        if best is not None:
            level = cvss.level_of(best[0], version=version) if best[0] > 0 else "low"
            return {"level": level, "score": best[0], "vector": best[1], "source": source}
    return None


def _word(value: Any, source: str) -> dict[str, Any] | None:
    level = _WORDS.get(value.strip().lower()) if isinstance(value, str) else None
    if level is None:
        return None
    return {"level": level, "score": None, "vector": None, "source": source}


def severity_of(summary: dict[str, Any], ecosystem: str, name: str) -> dict[str, Any]:
    """The severity of a record for a package; ``summary`` comes from ``summarize``."""
    own: dict[str, Any] = {}
    for key, value in (summary.get("es") or {}).items():
        affected_ecosystem, _, affected_name = key.partition("\t")
        if affected_name == name and query_selects(ecosystem, affected_ecosystem):
            own = value
            if affected_ecosystem == ecosystem:
                break
    top: list[list[str]] = summary.get("sv") or []
    found = _from_vectors(own.get("sv") or []) or _from_vectors(top)
    if found is None:
        found = _word(summary.get("db"), "database")
    if found is None:
        found = _word(own.get("l"), "ecosystem")
    if found is None:
        # Ubuntu states its priority as a severity entry of its own type.
        for kind, value in top:
            if kind not in ("CVSS_V2", "CVSS_V3", "CVSS_V4"):
                found = _word(value, "ecosystem")
                if found is not None:
                    break
    if found is None:
        # Red Hat style advisories (also Rocky Linux, AlmaLinux) open their title with the rating.
        head, separator, _ = str(summary.get("s") or "").partition(": ")
        if separator and head in ("Low", "Moderate", "Important", "Critical"):
            found = _word(head, "ecosystem")
    return dict(found) if found is not None else dict(UNKNOWN)
