"""The three OSV endpoints, compared with recorded answers of api.osv.dev."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from advisories import api as api_module
from advisories.upstream import Upstream
from conftest import Api, ApiFactory
from helpers import build_mirror, osvdev

JINJA = {"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "3.1.4"}
ZLIB = {"package": {"name": "zlib", "ecosystem": "Debian:12"}, "version": "1:1.2.13.dfsg-1"}
LEFT_PAD = {"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.3.0"}


def by_id(answer: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(answer["vulns"], key=lambda record: record["id"])


@pytest.mark.parametrize(
    ("query", "recorded"),
    [
        (JINJA, "query_pypi"),
        ({"package": {"purl": "pkg:pypi/jinja2@3.1.4"}}, "query_pypi"),
        ({"package": {"purl": "pkg:pypi/Jinja2"}, "version": "3.1.4"}, "query_pypi"),
        (ZLIB, "query_debian"),
        ({"package": {"purl": "pkg:deb/debian/zlib@1.2.13.dfsg-1?distro=bookworm&epoch=1"}},
         "query_debian"),
    ],
)  # fmt: skip
def test_query_gives_the_recorded_answer(api: Api, query: dict[str, Any], recorded: str) -> None:
    response = api.client.post("/v1/query", json=query, headers=api.read)
    assert response.status_code == 200
    assert response.headers["x-advisories-source"] == "mirror"
    expected = osvdev(recorded)
    assert set(response.json()) == set(expected)
    assert by_id(response.json()) == by_id(expected)


def test_records_are_returned_byte_for_byte(api: Api) -> None:
    response = api.client.post("/v1/query", json=JINJA, headers=api.read)
    with api.mirror.view() as view:
        stored = view.record("GHSA-q2x7-8rv6-6q7h")
    assert stored is not None
    assert stored in response.content


def test_no_match_is_an_empty_object(api: Api) -> None:
    response = api.client.post("/v1/query", json=LEFT_PAD, headers=api.read)
    assert response.status_code == 200
    assert response.json() == osvdev("query_empty") == {}


@pytest.mark.parametrize(
    ("query", "recorded"),
    [
        ({"package": {"name": "x", "ecosystem": "Nope"}, "version": "1"}, "query_bad_ecosystem"),
        ({"version": "1"}, "query_no_package"),
        ({"package": {"purl": "pkg:pypi/jinja2@3.1.4", "name": "jinja2"}}, "query_purl_and_name"),
        ({"package": {"purl": "pkg:pypi/jinja2@3.1.4"}, "version": "3.1.4"},
         "query_purl_two_versions"),
    ],
)  # fmt: skip
def test_query_errors_match_the_recorded_ones(
    api: Api, query: dict[str, Any], recorded: str
) -> None:
    response = api.client.post("/v1/query", json=query, headers=api.read)
    expected = osvdev(recorded)
    assert response.status_code == 400
    body = response.json()
    assert {"code": body["code"], "message": body["message"]} == expected
    assert body["error"] == {"code": "invalid_query", "message": expected["message"]}


@pytest.mark.parametrize(
    "body",
    [
        [],
        "text",
        {"package": "jinja2"},
        {"package": {"name": 5, "ecosystem": "PyPI"}},
        {"package": {"name": "jinja2"}},
        {"package": {"ecosystem": "PyPI"}},
        {"package": {"purl": "not a purl"}},
        {"package": {"purl": "pkg:generic/thing@1"}},
        {"package": {"name": "a" * 2000, "ecosystem": "PyPI"}},
        {**JINJA, "page_token": "***"},
        {**JINJA, "page_token": 7},
    ],
)
def test_malformed_queries_are_refused(api: Api, body: Any) -> None:
    response = api.client.post("/v1/query", json=body, headers=api.read)
    assert response.status_code == 400
    assert response.json()["code"] == 3


def test_body_that_is_not_json(api: Api) -> None:
    response = api.client.post("/v1/query", content=b"{not json", headers=api.read)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "invalid_body"


def test_batch_gives_the_recorded_answer(api: Api) -> None:
    response = api.client.post(
        "/v1/querybatch", json={"queries": [JINJA, ZLIB, LEFT_PAD]}, headers=api.read
    )
    assert response.status_code == 200
    assert response.headers["x-advisories-source"] == "mirror"
    assert response.json()["results"] == osvdev("batch")["results"][:3]


def test_batch_error_names_the_query(api: Api) -> None:
    bad = {"package": {"name": "x", "ecosystem": "Nope"}, "version": "1"}
    response = api.client.post("/v1/querybatch", json={"queries": [JINJA, bad]}, headers=api.read)
    assert response.status_code == 400
    assert response.json()["code"] == osvdev("batch_bad")["code"]
    assert response.json()["message"] == "error in query at index 1: invalid ecosystem"


def test_batch_size_limit(make_api: ApiFactory) -> None:
    api = make_api(max_batch_queries=2)
    response = api.client.post(
        "/v1/querybatch", json={"queries": [JINJA, JINJA, JINJA]}, headers=api.read
    )
    assert response.status_code == 400
    assert "too many queries" in response.json()["message"]
    assert api.client.post("/v1/querybatch", json={}, headers=api.read).status_code == 400


def test_vuln_gives_the_recorded_answer(api: Api) -> None:
    response = api.client.get("/v1/vulns/GHSA-q2x7-8rv6-6q7h", headers=api.read)
    assert response.status_code == 200
    assert response.json() == osvdev("vuln")


def test_vuln_with_a_colon_in_its_id(api: Api) -> None:
    response = api.client.get("/v1/vulns/RHSA-2099:0003", headers=api.read)
    assert response.status_code == 200
    assert response.json()["id"] == "RHSA-2099:0003"


def test_withdrawn_records_are_served_but_do_not_match(api: Api) -> None:
    response = api.client.get("/v1/vulns/GHSA-0000-test-0009", headers=api.read)
    assert response.json()["withdrawn"]
    query = {"package": {"name": "@scope/widget", "ecosystem": "npm"}, "version": "3.0.0"}
    assert api.client.post("/v1/query", json=query, headers=api.read).json() == {}


def test_missing_vuln(api: Api) -> None:
    response = api.client.get("/v1/vulns/NOPE-0000", headers=api.read)
    expected = osvdev("vuln_missing")
    assert response.status_code == 404
    assert response.json()["code"] == expected["code"]
    assert response.json()["message"] == expected["message"]


def test_query_pages(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_module, "QUERY_PAGE", 4)
    first = api.client.post("/v1/query", json=JINJA, headers=api.read).json()
    assert len(first["vulns"]) == 4
    second = api.client.post(
        "/v1/query", json={**JINJA, "page_token": first["next_page_token"]}, headers=api.read
    ).json()
    assert "next_page_token" not in second
    assert by_id({"vulns": first["vulns"] + second["vulns"]}) == by_id(osvdev("query_pypi"))


def test_query_pages_by_size(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_module, "PAGE_BYTES", 3000)
    seen: list[str] = []
    token = None
    for _ in range(10):
        body = {**JINJA, "page_token": token} if token else JINJA
        answer = api.client.post("/v1/query", json=body, headers=api.read).json()
        seen.extend(record["id"] for record in answer["vulns"])
        token = answer.get("next_page_token")
        if token is None:
            break
    assert seen == [record["id"] for record in by_id(osvdev("query_pypi"))]


def test_batch_pages(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api_module, "BATCH_PAGE", 5)
    first = api.client.post("/v1/querybatch", json={"queries": [JINJA]}, headers=api.read)
    result = first.json()["results"][0]
    assert len(result["vulns"]) == 5
    following = {**JINJA, "page_token": result["next_page_token"]}
    second = api.client.post("/v1/querybatch", json={"queries": [following]}, headers=api.read)
    assert len(second.json()["results"][0]["vulns"]) == 1
    assert "next_page_token" not in second.json()["results"][0]


def test_ecosystem_that_is_not_mirrored(api: Api) -> None:
    query = {"package": {"name": "phoenix", "ecosystem": "Hex"}, "version": "1.0.0"}
    response = api.client.post("/v1/query", json=query, headers=api.read)
    assert response.status_code == 501
    assert response.json()["code"] == 12
    assert response.json()["error"]["code"] == "not_mirrored"
    commit = {"commit": "6879efc2c1596d11a6a6ad296f80063b558d5e0f"}
    assert api.client.post("/v1/query", json=commit, headers=api.read).status_code == 501
    batch = api.client.post("/v1/querybatch", json={"queries": [commit]}, headers=api.read)
    assert batch.status_code == 501


def test_ecosystem_without_data_yet(tmp_path: Path, make_api: ApiFactory) -> None:
    mirror = build_mirror(tmp_path, without=("npm",))
    mirror.ensure_sources(["npm"])
    api = make_api(mirror, ecosystems=("npm", "PyPI"))
    response = api.client.post("/v1/query", json=LEFT_PAD, headers=api.read)
    assert response.status_code == 503
    assert response.json()["code"] == 14
    assert response.headers["retry-after"] == "60"
    assert api.client.get("/readyz").status_code == 503
    mirror.close()


# --- forwarding ---


def upstream_api(make_api: ApiFactory) -> tuple[Api, list[httpx.Request]]:
    seen: list[httpx.Request] = []
    record = {"id": "EEF-1", "modified": "2026-11-01T00:00:00Z", "summary": "From upstream"}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/v1/query":
            return httpx.Response(200, json={"vulns": [record]})
        if request.url.path == "/v1/querybatch":
            count = len(json.loads(request.content)["queries"])
            entry = {"id": "EEF-1", "modified": record["modified"]}
            return httpx.Response(200, json={"results": [{"vulns": [entry]}] * count})
        if request.url.path == "/v1/vulns/EEF-1":
            return httpx.Response(200, json=record)
        return httpx.Response(404, json={"code": 5, "message": "Vulnerability not found"})

    upstream = Upstream("https://osv.invalid", transport=httpx.MockTransport(handler))
    return make_api(upstream=upstream), seen


def test_forwarded_query(make_api: ApiFactory) -> None:
    api, seen = upstream_api(make_api)
    query = {"package": {"name": "phoenix", "ecosystem": "Hex"}, "version": "1.0.0"}
    response = api.client.post("/v1/query", json=query, headers=api.read)
    assert response.status_code == 200
    assert response.headers["x-advisories-source"] == "upstream"
    assert response.json()["vulns"][0]["id"] == "EEF-1"
    assert json.loads(seen[0].content) == query
    assert "authorization" not in seen[0].headers
    mirrored = api.client.post("/v1/query", json=JINJA, headers=api.read)
    assert mirrored.headers["x-advisories-source"] == "mirror"
    assert len(seen) == 1


def test_forwarded_commit_query(make_api: ApiFactory) -> None:
    api, seen = upstream_api(make_api)
    commit = {"commit": "6879efc2c1596d11a6a6ad296f80063b558d5e0f"}
    response = api.client.post("/v1/query", json=commit, headers=api.read)
    assert response.headers["x-advisories-source"] == "upstream"
    assert json.loads(seen[0].content) == commit


def test_batch_with_both_paths(make_api: ApiFactory) -> None:
    api, seen = upstream_api(make_api)
    hex_query = {"package": {"purl": "pkg:hex/phoenix@1.0.0"}}
    response = api.client.post(
        "/v1/querybatch", json={"queries": [hex_query, JINJA, hex_query]}, headers=api.read
    )
    assert response.status_code == 200
    assert response.headers["x-advisories-source"] == "mirror,upstream"
    results = response.json()["results"]
    assert (
        results[0] == results[2] == {"vulns": [{"id": "EEF-1", "modified": "2026-11-01T00:00:00Z"}]}
    )
    assert results[1] == osvdev("batch")["results"][0]
    sent = json.loads(seen[0].content)["queries"]
    assert sent == [{"package": {"name": "phoenix", "ecosystem": "Hex"}, "version": "1.0.0"}] * 2


def test_forwarded_vuln(make_api: ApiFactory) -> None:
    api, _ = upstream_api(make_api)
    response = api.client.get("/v1/vulns/EEF-1", headers=api.read)
    assert response.headers["x-advisories-source"] == "upstream"
    assert response.json()["summary"] == "From upstream"
    assert api.client.get("/v1/vulns/EEF-2", headers=api.read).status_code == 404
    assert api.client.get("/v1/vulns/..%2F..%2Fadmin", headers=api.read).status_code == 404


def test_upstream_failure_is_reported(make_api: ApiFactory) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    upstream = Upstream("https://osv.invalid", transport=httpx.MockTransport(handler))
    api = make_api(upstream=upstream)
    query = {"package": {"name": "phoenix", "ecosystem": "Hex"}, "version": "1.0.0"}
    response = api.client.post("/v1/query", json=query, headers=api.read)
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "upstream_failed"


@pytest.mark.parametrize(
    ("stored", "printed"),
    [
        ("2026-11-25T21:30:45.671850682Z", "2026-11-25T21:30:45.671850Z"),
        ("2026-11-25T21:30:45.671000999Z", "2026-11-25T21:30:45.671Z"),
        ("2026-11-25T21:30:45.000000999Z", "2026-11-25T21:30:45Z"),
        ("2026-11-25T21:30:45.5Z", "2026-11-25T21:30:45.500Z"),
        ("2026-11-25T21:30:45.123456Z", "2026-11-25T21:30:45.123456Z"),
        ("2026-11-25T21:30:45Z", "2026-11-25T21:30:45Z"),
    ],
)
def test_batch_times_are_printed_like_api_osv_dev(stored: str, printed: str) -> None:
    # Seen in answers of api.osv.dev on 2026-12-03: microseconds, in groups of three digits.
    assert api_module._batch_time(stored) == printed
