"""CVSS base scores from vector strings (v2, v3.0/v3.1, v4.0).

OSV records carry the vector, not the score. The v4.0 scoring follows the
reference calculator of FIRST (cvss_score.js); its MacroVector table is bundled
as data.
"""

from __future__ import annotations

import json
import math
from decimal import ROUND_HALF_UP, Decimal
from functools import cache
from importlib import resources
from itertools import product


class InvalidVector(ValueError):
    """The string is not a CVSS vector this module can score."""


def _metrics(vector: str, prefixes: tuple[str, ...]) -> dict[str, str]:
    parts = vector.strip().split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        if not parts[0].upper().startswith(prefixes):
            raise InvalidVector(vector)
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        key, separator, value = part.partition(":")
        if not separator or not key or not value or key in metrics:
            raise InvalidVector(vector)
        metrics[key] = value
    return metrics


def _pick(metrics: dict[str, str], key: str, weights: dict[str, float], vector: str) -> float:
    try:
        return weights[metrics[key]]
    except KeyError as error:
        raise InvalidVector(vector) from error


# --- v2 ---


def score_v2(vector: str) -> float:
    metrics = _metrics(vector, ("CVSS:2",))
    access_vector = _pick(metrics, "AV", {"L": 0.395, "A": 0.646, "N": 1.0}, vector)
    complexity = _pick(metrics, "AC", {"H": 0.35, "M": 0.61, "L": 0.71}, vector)
    authentication = _pick(metrics, "Au", {"M": 0.45, "S": 0.56, "N": 0.704}, vector)
    impacts = {"N": 0.0, "P": 0.275, "C": 0.660}
    conf, integ, avail = (_pick(metrics, key, impacts, vector) for key in ("C", "I", "A"))
    impact = 10.41 * (1 - (1 - conf) * (1 - integ) * (1 - avail))
    exploitability = 20 * access_vector * complexity * authentication
    factor = 0 if impact == 0 else 1.176
    raw = (0.6 * impact + 0.4 * exploitability - 1.5) * factor
    return float(Decimal(str(round(raw, 6))).quantize(Decimal("0.1"), ROUND_HALF_UP))


# --- v3 ---


def _roundup(value: float) -> float:
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def score_v3(vector: str) -> float:
    metrics = _metrics(vector, ("CVSS:3",))
    changed = _pick(metrics, "S", {"U": 0.0, "C": 1.0}, vector) == 1.0
    access_vector = _pick(metrics, "AV", {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, vector)
    complexity = _pick(metrics, "AC", {"L": 0.77, "H": 0.44}, vector)
    privileges = _pick(
        metrics, "PR", {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27},
        vector,
    )  # fmt: skip
    interaction = _pick(metrics, "UI", {"N": 0.85, "R": 0.62}, vector)
    impacts = {"H": 0.56, "L": 0.22, "N": 0.0}
    conf, integ, avail = (_pick(metrics, key, impacts, vector) for key in ("C", "I", "A"))
    iss = 1 - (1 - conf) * (1 - integ) * (1 - avail)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * access_vector * complexity * privileges * interaction
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(total, 10))


# --- v4 ---

_V4_BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
_V4_VALUES: dict[str, str] = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN",
    "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN", "E": "XAPU", "CR": "XHML", "IR": "XHML",
    "AR": "XHML", "MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
    "MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
}  # fmt: skip
_V4_LEVELS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
    "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
    "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
    "AC": {"L": 0.0, "H": 0.1},
    "AT": {"N": 0.0, "P": 0.1},
    "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
    "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
    "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
    "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
    "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
    "AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}
# Highest-severity vectors of every MacroVector level (max_composed.js).
_V4_MAX: dict[str, dict[int, list[str]]] = {
    "eq1": {
        0: ["AV:N/PR:N/UI:N/"],
        1: ["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
        2: ["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
    },
    "eq2": {0: ["AC:L/AT:N/"], 1: ["AC:H/AT:N/", "AC:L/AT:P/"]},
    "eq4": {0: ["SC:H/SI:S/SA:S/"], 1: ["SC:H/SI:H/SA:H/"], 2: ["SC:L/SI:L/SA:L/"]},
    "eq5": {0: ["E:A/"], 1: ["E:P/"], 2: ["E:U/"]},
}
_V4_MAX_EQ3_EQ6: dict[tuple[int, int], list[str]] = {
    (0, 0): ["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
    (0, 1): ["VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"],
    (1, 0): ["VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"],
    (1, 1): [
        "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
        "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
        "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
        "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
        "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
    ],
    (2, 1): ["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"],
}
# Depth of every MacroVector level in steps of 0.1 (max_severity.js).
_V4_DEPTH_EQ1 = {0: 1, 1: 4, 2: 5}
_V4_DEPTH_EQ2 = {0: 1, 1: 2}
_V4_DEPTH_EQ3_EQ6 = {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10}
_V4_DEPTH_EQ4 = {0: 6, 1: 5, 2: 4}


@cache
def _v4_lookup() -> dict[str, float]:
    text = resources.files("advisories.data").joinpath("cvss4_lookup.json").read_text("utf-8")
    table: dict[str, float] = json.loads(text)
    return table


def _v4_effective(metrics: dict[str, str]) -> dict[str, str]:
    """Metric values after defaults and "modified" metrics are applied."""
    out: dict[str, str] = {}
    for key in (*_V4_BASE, "E", "CR", "IR", "AR"):
        value = metrics.get(key, "X")
        if value == "X":
            value = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}.get(key, value)
        modified = metrics.get("M" + key, "X")
        out[key] = modified if modified != "X" else value
    return out


def _v4_macro(m: dict[str, str]) -> tuple[int, int, int, int, int, int]:
    none = sum(m[key] == "N" for key in ("AV", "PR", "UI"))
    if none == 3:
        eq1 = 0
    elif none > 0 and m["AV"] != "P":
        eq1 = 1
    else:
        eq1 = 2
    eq2 = 0 if m["AC"] == "L" and m["AT"] == "N" else 1
    if m["VC"] == "H" and m["VI"] == "H":
        eq3 = 0
    elif "H" in (m["VC"], m["VI"], m["VA"]):
        eq3 = 1
    else:
        eq3 = 2
    if "S" in (m["SI"], m["SA"]):
        eq4 = 0
    elif "H" in (m["SC"], m["SI"], m["SA"]):
        eq4 = 1
    else:
        eq4 = 2
    eq5 = {"A": 0, "P": 1, "U": 2}[m["E"]]
    high = (m["CR"], m["VC"]) == ("H", "H") or (m["IR"], m["VI"]) == ("H", "H")
    eq6 = 0 if high or (m["AR"], m["VA"]) == ("H", "H") else 1
    return eq1, eq2, eq3, eq4, eq5, eq6


def _v4_distances(m: dict[str, str], maximum: str) -> dict[str, float] | None:
    top = dict(part.split(":") for part in maximum.strip("/").split("/"))
    distances = {key: _V4_LEVELS[key][m[key]] - _V4_LEVELS[key][top[key]] for key in _V4_LEVELS}
    return None if any(value < 0 for value in distances.values()) else distances


def score_v4(vector: str) -> float:
    metrics = _metrics(vector, ("CVSS:4",))
    for key, letter in metrics.items():
        if key not in _V4_VALUES or letter not in _V4_VALUES[key]:
            raise InvalidVector(vector)
    if any(key not in metrics for key in _V4_BASE):
        raise InvalidVector(vector)
    m = _v4_effective(metrics)
    if all(m[key] == "N" for key in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    lookup = _v4_lookup()
    eq1, eq2, eq3, eq4, eq5, eq6 = macro = _v4_macro(m)

    def at(*levels: int) -> float | None:
        return lookup.get("".join(str(level) for level in levels))

    value = at(*macro)
    if value is None:
        raise InvalidVector(vector)
    lower_eq1 = at(eq1 + 1, eq2, eq3, eq4, eq5, eq6)
    lower_eq2 = at(eq1, eq2 + 1, eq3, eq4, eq5, eq6)
    if eq6 == 1 and eq3 in (0, 1):
        lower_eq3_eq6 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    elif eq3 == 1 and eq6 == 0:
        lower_eq3_eq6 = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
    elif eq3 == 0 and eq6 == 0:
        left = at(eq1, eq2, eq3, eq4, eq5, eq6 + 1)
        right = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
        candidates = [score for score in (left, right) if score is not None]
        lower_eq3_eq6 = max(candidates) if candidates else None
    else:
        lower_eq3_eq6 = at(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1)
    lower_eq4 = at(eq1, eq2, eq3, eq4 + 1, eq5, eq6)
    lower_eq5 = at(eq1, eq2, eq3, eq4, eq5 + 1, eq6)

    distances: dict[str, float] | None = None
    for parts in product(
        _V4_MAX["eq1"][eq1],
        _V4_MAX["eq2"][eq2],
        _V4_MAX_EQ3_EQ6[(eq3, eq6)],
        _V4_MAX["eq4"][eq4],
        _V4_MAX["eq5"][eq5],
    ):
        distances = _v4_distances(m, "".join(parts))
        if distances is not None:
            break
    if distances is None:
        raise InvalidVector(vector)
    current = (
        distances["AV"] + distances["PR"] + distances["UI"],
        distances["AC"] + distances["AT"],
        sum(distances[key] for key in ("VC", "VI", "VA", "CR", "IR", "AR")),
        distances["SC"] + distances["SI"] + distances["SA"],
    )
    depths = (
        _V4_DEPTH_EQ1[eq1] * 0.1,
        _V4_DEPTH_EQ2[eq2] * 0.1,
        _V4_DEPTH_EQ3_EQ6[(eq3, eq6)] * 0.1,
        _V4_DEPTH_EQ4[eq4] * 0.1,
    )
    lowers = (lower_eq1, lower_eq2, lower_eq3_eq6, lower_eq4)
    existing = 0
    total = 0.0
    for lower, distance, depth in zip(lowers, current, depths, strict=True):
        if lower is not None:
            existing += 1
            total += (value - lower) * (distance / depth)
    if lower_eq5 is not None:
        existing += 1  # the exploit maturity level has no depth of its own
    mean = total / existing if existing else 0.0
    result = min(max(value - mean, 0.0), 10.0)
    return float(Decimal(str(round(result, 6))).quantize(Decimal("0.1"), ROUND_HALF_UP))


def level_of(score: float, *, version: int) -> str:
    """The qualitative rating of a score. CVSS v2 has no "critical"."""
    if version == 2:
        return "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"
