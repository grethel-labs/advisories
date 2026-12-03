from __future__ import annotations

from typing import Any

import pytest

from advisories.cvss import InvalidVector, level_of, score_v2, score_v3, score_v4
from advisories.severity import severity_of


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", 5.5),
        ("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
        # temporal and environmental metrics are ignored for the base score
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8),
    ],
)
def test_v3(vector: str, score: float) -> None:
    assert score_v3(vector) == score


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5),
        ("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3),
        ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
        ("AV:L/AC:L/Au:N/C:C/I:C/A:C", 7.2),
        ("AV:N/AC:L/Au:N/C:N/I:N/A:N", 0.0),
        ("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:N/A:N", 5.0),
    ],
)
def test_v2(vector: str, score: float) -> None:
    assert score_v2(vector) == score


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 8.7),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
        ("CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.4),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.3),
        ("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 6.3),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ],
)
def test_v4(vector: str, score: float) -> None:
    assert score_v4(vector) == score


def test_v4_threat_metric_lowers_the_score() -> None:
    base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert score_v4(base + "/E:A") == score_v4(base)
    assert score_v4(base + "/E:U") < score_v4(base + "/E:P") < score_v4(base)


@pytest.mark.parametrize(
    "vector",
    [
        "",
        "CVSS:3.1/AV:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/XX:1",
        "AV:N/AC:L/Au:N/C:P/I:P",
        "garbage",
    ],
)
def test_invalid_vectors(vector: str) -> None:
    for scorer in (score_v2, score_v3, score_v4):
        with pytest.raises(InvalidVector):
            scorer(vector)


def test_levels() -> None:
    assert [level_of(score, version=3) for score in (0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == [
        "low", "low", "medium", "medium", "high", "high", "critical",
    ]  # fmt: skip
    assert level_of(10.0, version=2) == "high"


def test_severity_prefers_the_newest_cvss_and_the_highest_vector() -> None:
    summary: dict[str, Any] = {
        "sv": [
            ["CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"],
            ["CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"],
            ["CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P"],
        ],
        "db": "LOW",
    }
    assert severity_of(summary, "PyPI", "x")["score"] == 9.8
    summary["sv"].append(
        ["CVSS_V4", "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"]
    )
    assert severity_of(summary, "PyPI", "x")["source"] == "cvss_v4"


def test_severity_of_the_affected_package_wins() -> None:
    summary = {
        "sv": [["CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]],
        "es": {
            "Debian:12\tzlib": {
                "sv": [["CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"]]
            },
            "Debian:13\tzlib": {
                "sv": [["CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"]]
            },
        },
    }
    assert severity_of(summary, "Debian:12", "zlib")["score"] == 5.3
    assert severity_of(summary, "Debian:13", "zlib")["score"] == 5.9
    assert severity_of(summary, "Debian:11", "zlib")["score"] == 9.8
    assert severity_of(summary, "Debian:12", "other")["score"] == 9.8


def test_unusable_vector_falls_through() -> None:
    summary = {"sv": [["CVSS_V3", "CVSS:3.1/broken"]], "db": "MODERATE"}
    assert severity_of(summary, "npm", "x") == {
        "level": "medium", "score": None, "vector": None, "source": "database",
    }  # fmt: skip
    assert severity_of({}, "npm", "x")["source"] == "none"
