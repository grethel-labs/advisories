"""Parsing of the KEV catalog and the EPSS scores."""

from __future__ import annotations

import gzip
import json

import pytest

from advisories.feeds import FeedError, gunzip, parse_epss, parse_kev

KEV = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.11.30",
    "dateReleased": "2026-11-30T15:02:11.4711Z",
    "count": 3,
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2",
            "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-20"],
        },
        {
            "cveID": "CVE-2024-3094", "dateAdded": "2024-04-01", "dueDate": "2024-04-22",
            "knownRansomwareCampaignUse": "Unknown",
        },
        {"cveID": "not-a-cve", "dateAdded": "2024-01-01"},
        {"cveID": "CVE-2020-0001", "dateAdded": "soon", "dueDate": None},
        "garbage",
    ],
}  # fmt: skip


def test_kev() -> None:
    rows, date = parse_kev(json.dumps(KEV).encode())
    assert rows == [
        ("CVE-2021-44228", "2021-12-10", "2021-12-24", 1),
        ("CVE-2024-3094", "2024-04-01", "2024-04-22", 0),
        ("CVE-2020-0001", None, None, 0),
    ]
    assert date == "2026-11-30"


@pytest.mark.parametrize(
    "content", [b"", b"<html>", b"[]", b'{"vulnerabilities": 5}', b'{"vulnerabilities": []}']
)
def test_kev_that_is_not_the_catalog(content: bytes) -> None:
    with pytest.raises(FeedError):
        parse_kev(content)


EPSS = b"""#model_version:v2025.03.14,score_date:2026-12-02T12:55:00Z
cve,epss,percentile
CVE-2021-44228,0.94358,0.99957
CVE-2024-3094,0.85432,0.99321
CVE-1999-0001,0.01234,0.5
not-a-cve,0.5,0.5
CVE-2024-0002,high,0.5
CVE-2024-0003,1.5,0.5
CVE-2024-0004,0.1
"""


def test_epss() -> None:
    rows, date = parse_epss(EPSS)
    assert rows == [
        ("CVE-2021-44228", 0.94358, 0.99957),
        ("CVE-2024-3094", 0.85432, 0.99321),
        ("CVE-1999-0001", 0.01234, 0.5),
    ]
    assert date == "2026-12-02"


def test_epss_without_comment_line() -> None:
    rows, date = parse_epss(b"cve,epss,percentile\r\nCVE-2024-3094,0.5,0.9\r\n")
    assert rows == [("CVE-2024-3094", 0.5, 0.9)]
    assert date is None


@pytest.mark.parametrize("content", [b"", b"a,b,c\n1,2,3\n", b"cve,epss,percentile\n", b"<html>"])
def test_epss_that_is_not_the_score_file(content: bytes) -> None:
    with pytest.raises(FeedError):
        parse_epss(content)


def test_gunzip() -> None:
    assert gunzip(gzip.compress(EPSS)) == EPSS
    with pytest.raises(FeedError, match="not gzip"):
        gunzip(b"plain text")
    with pytest.raises(FeedError, match="ends early"):
        gunzip(gzip.compress(EPSS)[:-20])


def test_gunzip_refuses_a_bomb() -> None:
    bomb = gzip.compress(b"\0" * 50_000_000)
    assert len(bomb) < 100_000
    with pytest.raises(FeedError, match="larger than"):
        gunzip(bomb, limit=1_000_000)
