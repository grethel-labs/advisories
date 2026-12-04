"""What OpsTend reads from the service: its slot contract `vulnerability-data`
(docs/reference/interfaces.md of OpsTend, and the client in
src/opstend/security/advisories.py). OpsTend reads the answers tolerantly; these
tests hold the service to the fields and statuses that contract names.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest

from advisories.store import Mirror
from conftest import Api, ApiFactory

WIDGET = {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"}
ADMIN_ECOSYSTEM = ["packages", "full_load", "attempted", "error", "object_version", "ecosystems"]


def test_reads_the_status(api: Api) -> None:
    status = api.client.get("/v1/status", headers=api.admin).json()
    assert isinstance(status["ready"], bool)
    for entry in status["ecosystems"]:
        assert isinstance(entry["name"], str)
        assert isinstance(entry["loaded"], bool)
        assert entry["updated"] is None or re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z", entry["updated"]
        )
    assert api.client.get("/readyz").status_code == 200


def test_reads_a_report_for_a_host(api: Api) -> None:
    # OpsTend proves that a service works with a package version that has findings.
    body = {"packages": [{"ecosystem": "Debian:12", "name": "util-linux", "version": "2.38.1-5"}]}
    answer = api.client.post("/v1/report", headers=api.admin, json=body).json()
    assert answer["findings"]
    for finding in answer["findings"]:
        assert set(finding["package"]) >= {"ecosystem", "name", "version"}
        assert finding["cve"] or finding["id"]
        assert isinstance(finding["summary"], str)
        assert finding["severity"]["level"] in ("critical", "high", "medium", "low", "unknown")
        assert isinstance(finding["fixed"], list)
        assert isinstance(finding["kev"]["listed"], bool)
        assert finding["epss"] is None or 0 <= finding["epss"]["score"] <= 1
    (coverage,) = answer["coverage"]
    assert coverage["ecosystem"] == "Debian:12"
    assert coverage["source"] == "mirror"
    assert coverage["packages"] == 1
    assert re.fullmatch(r"\d{4}-\d\d-\d\d", coverage["newest"])


def test_reads_a_report_for_an_image(api: Api) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "widget", "version": "1.2.0",
             "purl": "pkg:npm/%40scope/widget@1.2.0"},
            {"type": "library", "name": "tool", "version": "1.0", "purl": "pkg:generic/tool@1.0"},
        ],
    }  # fmt: skip
    answer = api.client.post("/v1/report", headers=api.admin, json=bom).json()
    assert answer["findings"]
    assert answer["coverage"][0]["source"] == "mirror"
    # what cannot be looked up is counted under unmapped:<purl type>, as unknown
    assert answer["coverage"][1] == {
        "ecosystem": "unmapped:generic", "source": "none", "updated": None, "newest": None,
        "packages": 1,
    }  # fmt: skip


@pytest.mark.parametrize(
    ("settings", "request_", "status"),
    [
        ({}, {"headers": {"Authorization": "Bearer wrong"}}, 401),
        (
            {"max_report_packages": 1},
            {"json": {"packages": [WIDGET, {**WIDGET, "version": "1.0.0"}]}},
            413,
        ),
        ({"rate_limit_per_minute": 1}, {}, 429),
    ],
)
def test_reads_the_errors(
    make_api: ApiFactory, settings: dict[str, Any], request_: dict[str, Any], status: int
) -> None:
    api = make_api(**settings)
    arguments = {"headers": api.read, "json": {"packages": [WIDGET]}, **request_}
    if status == 429:
        api.client.post("/v1/report", **arguments)
    response = api.client.post("/v1/report", **arguments)
    assert response.status_code == status
    error = response.json()["error"]
    assert isinstance(error["code"], str)
    assert isinstance(error["message"], str)
    if status == 429:
        assert int(response.headers["retry-after"]) > 0


def test_waits_while_the_service_loads(make_api: ApiFactory, tmp_path: Path) -> None:
    mirror = Mirror(tmp_path / "empty.db")
    mirror.ensure_sources(["npm"])
    try:
        api = make_api(mirror, ecosystems=("npm",))
        assert api.client.get("/readyz").status_code == 503
        status = api.client.get("/v1/status", headers=api.admin).json()
        assert status["ready"] is False
        assert status["ecosystems"] == [
            {"name": "npm", "loaded": False, "updated": None, "age_seconds": None, "records": 0,
             **{key: status["ecosystems"][0][key] for key in ADMIN_ECOSYSTEM}}
        ]  # fmt: skip
    finally:
        mirror.close()
