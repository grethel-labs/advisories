"""Questions about source repositories: OSV's records of a git repository at a tag, and
GitHub's repository advisories, asked of the sources and kept for a while."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from advisories.repositories import Repositories
from conftest import ApiFactory

GIT_QUERY = {
    "package": {"ecosystem": "GIT", "name": "https://github.com/louislam/uptime-kuma"},
    "version": "1.23.0",
}
RECORD = {"id": "GHSA-abcd-efgh-ijkl", "modified": "2026-11-01T00:00:00Z"}
ADVISORY = {"ghsa_id": "GHSA-abcd-efgh-ijkl", "summary": "XSS", "severity": "high"}


class Sources:
    """api.osv.dev and api.github.com as the service asks them."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []
        self.down = False
        self.limited = False
        self.etag = '"one"'

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("no route to host")
        self.seen.append(request)
        if request.url.host == "osv.invalid" and request.url.path == "/v1/query":
            return httpx.Response(200, json={"vulns": [RECORD]})
        if request.url.host == "github.invalid":
            if self.limited:
                reset = str(int(time.time()) + 120)
                return httpx.Response(
                    403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset},
                    json={"message": "API rate limit exceeded"},
                )  # fmt: skip
            if request.url.path == "/repos/louislam/uptime-kuma/security-advisories":
                if request.headers.get("if-none-match") == self.etag:
                    return httpx.Response(304)
                return httpx.Response(200, headers={"etag": self.etag}, json=[ADVISORY, "junk"])
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(500)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def build(make_api: ApiFactory, **settings: Any) -> tuple[Any, Sources, Clock]:
    sources, clock = Sources(), Clock()
    repositories = Repositories(
        "https://osv.invalid", "https://github.invalid", keep_seconds=3600,
        transport=httpx.MockTransport(sources), clock=clock,
    )  # fmt: skip
    return make_api(repositories=repositories, **settings), sources, clock


def test_a_git_query_is_answered_from_osv_and_kept(make_api: ApiFactory) -> None:
    api, sources, clock = build(make_api)
    first = api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert first.status_code == 200
    assert first.json() == {"vulns": [RECORD]}
    assert first.headers["x-advisories-source"] == "upstream"
    assert json.loads(sources.seen[0].content) == GIT_QUERY
    assert "authorization" not in sources.seen[0].headers
    # Kept: asked once, also when the source is gone for a while.
    sources.down = True
    again = api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert again.json() == {"vulns": [RECORD]}
    clock.now += 7200
    stale = api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert stale.status_code == 200
    assert len(sources.seen) == 1
    # After the time to keep it, the source is asked again.
    sources.down = False
    api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert len(sources.seen) == 2


def test_a_git_query_without_a_kept_answer_says_the_source_failed(make_api: ApiFactory) -> None:
    api, sources, _ = build(make_api)
    sources.down = True
    response = api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "upstream_failed"


def test_without_repositories_a_git_query_is_not_mirrored(make_api: ApiFactory) -> None:
    api = make_api()
    response = api.client.post("/v1/query", json=GIT_QUERY, headers=api.read)
    assert response.status_code == 501
    assert response.json()["error"]["code"] == "not_mirrored"
    path = "/v1/repositories/github/louislam/uptime-kuma/advisories"
    assert api.client.get(path, headers=api.read).status_code == 501


def test_github_advisories_of_a_repository_are_passed_on_and_kept(make_api: ApiFactory) -> None:
    api, sources, clock = build(make_api)
    path = "/v1/repositories/github/louislam/uptime-kuma/advisories"
    assert api.client.get(path).status_code == 401
    answer = api.client.get(path, headers=api.read)
    assert answer.status_code == 200
    assert answer.json() == {"repository": "louislam/uptime-kuma", "advisories": [ADVISORY]}
    asked = sources.seen[0]
    assert asked.url.params["state"] == "published"
    assert asked.headers["accept"] == "application/vnd.github+json"
    api.client.get(path, headers=api.read)
    assert len(sources.seen) == 1
    # Later: a conditional request; "not modified" keeps what is known.
    clock.now += 7200
    again = api.client.get(path, headers=api.read)
    assert again.json()["advisories"] == [ADVISORY]
    assert sources.seen[1].headers["if-none-match"] == '"one"'


def test_a_repository_github_does_not_know_has_no_advisories(make_api: ApiFactory) -> None:
    api, _, _ = build(make_api)
    answer = api.client.get("/v1/repositories/github/nobody/nothing/advisories", headers=api.read)
    assert answer.status_code == 200
    assert answer.json()["advisories"] == []


def test_names_are_checked_before_anything_is_asked(make_api: ApiFactory) -> None:
    api, sources, _ = build(make_api)
    for owner, name in (("-bad", "repo"), ("owner", ".."), ("a" * 40, "repo"), ("o", "r%2Fx")):
        response = api.client.get(f"/v1/repositories/github/{owner}/{name}/advisories",
                                  headers=api.read)  # fmt: skip
        assert response.status_code in (400, 404), (owner, name)
    assert sources.seen == []


def test_githubs_limit_is_said_with_when_to_ask_again(make_api: ApiFactory) -> None:
    api, sources, clock = build(make_api)
    path = "/v1/repositories/github/louislam/uptime-kuma/advisories"
    sources.limited = True
    refused = api.client.get(path, headers=api.read)
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "upstream_limited"
    assert 1 <= int(refused.headers["retry-after"]) <= 3600
    # With an earlier answer kept, that answer is given.
    sources.limited = False
    api.client.get(path, headers=api.read)
    clock.now += 7200
    sources.limited = True
    kept = api.client.get(path, headers=api.read)
    assert kept.status_code == 200
    assert kept.json()["advisories"] == [ADVISORY]


def test_status_says_whether_repositories_are_answered(make_api: ApiFactory) -> None:
    api, _, _ = build(make_api)
    assert api.client.get("/v1/status", headers=api.read).json()["repositories"] is True
    plain = make_api()
    assert plain.client.get("/v1/status", headers=plain.read).json()["repositories"] is False
