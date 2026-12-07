"""Keys, scopes, limits, status, metrics and logs of the HTTP interface."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from advisories import __version__
from advisories.api import create_app
from advisories.limits import RateLimiter
from conftest import Api, ApiFactory
from helpers import build_mirror

PROTECTED = [
    ("POST", "/v1/query"),
    ("POST", "/v1/querybatch"),
    ("GET", "/v1/vulns/GHSA-q2x7-8rv6-6q7h"),
    ("POST", "/v1/report"),
    ("GET", "/v1/status"),
    ("POST", "/v1/refresh"),
    ("GET", "/metrics"),
    ("GET", "/openapi.json"),
]
OPENAPI = Path(__file__).parent.parent / "docs" / "openapi.json"


@pytest.mark.parametrize(("method", "path"), PROTECTED)
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer adv_wrong"},
        {"Authorization": "Bearer "},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"X-Api-Key": "adv_wrong"},
    ],
)
def test_every_endpoint_needs_a_key(
    api: Api, method: str, path: str, headers: dict[str, str]
) -> None:
    response = api.client.request(method, path, headers=headers, json={})
    assert response.status_code == 401
    assert response.json() == {
        "error": {
            "code": "unauthorized",
            "message": "a valid API key is required: send it as `Authorization: Bearer <key>`; "
            "`advisories key add NAME` makes one",
        }
    }
    assert response.headers["www-authenticate"] == "Bearer"


def test_health_endpoints_need_no_key(api: Api) -> None:
    assert api.client.get("/healthz").json() == {"status": "ok"}
    ready = api.client.get("/readyz")
    assert (ready.status_code, ready.json()) == (200, {"status": "ready"})


def test_not_ready_while_an_ecosystem_is_missing(make_api: ApiFactory) -> None:
    api = make_api(ecosystems=("PyPI", "Julia"))
    ready = api.client.get("/readyz")
    assert (ready.status_code, ready.json()) == (503, {"status": "loading"})
    assert api.client.get("/healthz").status_code == 200
    assert api.client.get("/v1/status", headers=api.read).json()["ready"] is False


def test_revoked_key_stops_working(api: Api) -> None:
    assert api.client.get("/v1/status", headers=api.read).status_code == 200
    api.keys.revoke("reader")
    assert api.client.get("/v1/status", headers=api.read).status_code == 401
    assert api.client.get("/v1/status", headers=api.admin).status_code == 200


def test_refresh_needs_the_admin_scope(api: Api) -> None:
    refused = api.client.post("/v1/refresh", headers=api.read)
    assert refused.status_code == 403
    assert refused.json()["error"]["code"] == "forbidden"
    assert api.refresher.calls == []
    started = api.client.post("/v1/refresh", headers=api.admin)
    assert (started.status_code, started.json()) == (202, {"started": True})
    api.client.post("/v1/refresh", headers=api.admin, json={"full": True})
    assert api.refresher.calls == [False, True]
    api.refresher.busy = True
    busy = api.client.post("/v1/refresh", headers=api.admin)
    assert busy.status_code == 409
    assert busy.json()["error"]["code"] == "refresh_running"


def test_status_shows_more_to_admin_keys(api: Api) -> None:
    plain = api.client.get("/v1/status", headers=api.read).json()
    assert plain["version"] == __version__
    assert plain["ready"] is True
    assert plain["upstream"] is False
    assert plain["refresh"] == {"running": False, "interval_seconds": 21600, "progress": None}
    debian = next(entry for entry in plain["ecosystems"] if entry["name"] == "Debian")
    assert set(debian) == {"name", "loaded", "updated", "age_seconds", "records"}
    assert debian["records"] == 5
    assert debian["age_seconds"] >= 0
    assert {feed["name"]: feed["records"] for feed in plain["feeds"]} == {"epss": 3, "kev": 2}
    assert "data_hosts" not in plain
    full = api.client.get("/v1/status", headers=api.admin).json()
    assert full["data_hosts"] == [
        "storage.googleapis.com", "www.cisa.gov", "epss.empiricalsecurity.com",
        "api.osv.dev", "api.github.com",
    ]  # fmt: skip
    assert full["keys"] == 2
    assert full["mirror_bytes"] > 0
    assert full["limits"]["max_batch_queries"] == 1000
    assert full["limits"]["max_concurrent_reports"] == 2
    debian = next(entry for entry in full["ecosystems"] if entry["name"] == "Debian")
    assert debian["error"] is None
    assert debian["ecosystems"] >= 2


def test_body_size_limit(make_api: ApiFactory) -> None:
    api = make_api(max_body_bytes=200)
    small = {"packages": [{"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}]}
    assert api.client.post("/v1/report", json=small, headers=api.read).status_code == 200
    large = {"packages": [{"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}] * 10}
    for path in ("/v1/report", "/v1/query", "/v1/querybatch"):
        response = api.client.post(path, json=large, headers=api.read)
        assert response.status_code == 413
        assert response.json()["error"]["code"] == "body_too_large"

    def chunks() -> Any:
        for _ in range(50):
            yield b" " * 10

    streamed = api.client.post("/v1/report", content=chunks(), headers=api.read)
    assert streamed.status_code == 413


def test_reports_built_at_once_are_bounded(
    make_api: ApiFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading

    from fastapi.testclient import TestClient

    from advisories import api as api_module

    api = make_api(max_concurrent_reports=1)
    monkeypatch.setattr(api_module, "REPORT_WAIT_SECONDS", 0.2)
    started, finish = threading.Event(), threading.Event()
    original = api_module.Service.report

    def slow(self: Any, *args: Any) -> Any:
        started.set()
        assert finish.wait(10)
        return original(self, *args)

    monkeypatch.setattr(api_module.Service, "report", slow)
    body = {"packages": [{"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}]}
    codes: list[int] = []
    with TestClient(api.client.app) as client:
        first = threading.Thread(
            target=lambda: codes.append(
                client.post("/v1/report", json=body, headers=api.read).status_code
            )
        )
        first.start()
        assert started.wait(10)
        busy = client.post("/v1/report", json=body, headers=api.read)
        finish.set()
        first.join(10)
        after = client.post("/v1/report", json=body, headers=api.read)
    assert busy.status_code == 503
    assert busy.headers["retry-after"] == "30"
    assert busy.json()["error"]["code"] == "busy"
    assert "ADVISORIES_MAX_CONCURRENT_REPORTS" in busy.json()["error"]["message"]
    assert (codes, after.status_code) == ([200], 200)
    # the refusal is counted like the other refusals
    metrics = api.client.get("/metrics", headers=api.read).text
    assert 'advisories_rejected_requests_total{reason="busy"} 1.0' in metrics


def test_compressed_bodies_are_refused(api: Api) -> None:
    response = api.client.post(
        "/v1/report", content=b"\x1f\x8b", headers={**api.read, "Content-Encoding": "gzip"}
    )
    assert response.status_code == 415


def test_rate_limit_per_key(make_api: ApiFactory) -> None:
    api = make_api(rate_limit_per_minute=3)
    codes = [api.client.get("/v1/status", headers=api.read).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    limited = api.client.get("/v1/status", headers=api.read)
    assert limited.json()["error"]["code"] == "rate_limited"
    assert 1 <= int(limited.headers["retry-after"]) <= 20
    # another key has its own allowance, and health checks are not counted
    assert api.client.get("/v1/status", headers=api.admin).status_code == 200
    assert api.client.get("/healthz").status_code == 200


def test_rate_limiter_refills() -> None:
    now = [0.0]
    limiter = RateLimiter(60, clock=lambda: now[0])
    assert [limiter.check("a") for _ in range(60)] == [0] * 60
    assert limiter.check("a") == 1
    assert limiter.check("b") == 0
    now[0] = 2.0
    assert [limiter.check("a") for _ in range(3)] == [0, 0, 1]
    assert RateLimiter(0).check("a") == 0


def test_unknown_paths_and_methods(api: Api) -> None:
    missing = api.client.get("/v2/anything", headers=api.read)
    assert (missing.status_code, missing.json()["error"]["code"]) == (404, "not_found")
    wrong = api.client.get("/v1/query", headers=api.read)
    assert (wrong.status_code, wrong.json()["error"]["code"]) == (405, "method_not_allowed")
    assert api.client.get("/docs").status_code == 404


def test_metrics(api: Api) -> None:
    api.client.post(
        "/v1/report",
        headers=api.read,
        json={
            "packages": [
                {"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"},
                {"ecosystem": "Hex", "name": "phoenix", "version": "1.0.0"},
            ]
        },
    )
    api.client.get("/v1/status")
    response = api.client.get("/metrics", headers=api.read)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    text = response.text
    assert 'advisories_source_records{ecosystem="Debian"} 5.0' in text
    assert 'advisories_source_last_attempt_failed{ecosystem="Debian"} 0.0' in text
    assert 'advisories_feed_records{feed="kev"} 2.0' in text
    assert "advisories_refresh_running 0.0" in text
    assert f'advisories_build_info{{version="{__version__}"}} 1.0' in text
    assert 'advisories_packages_total{endpoint="report",source="mirror"} 1.0' in text
    assert 'advisories_packages_total{endpoint="report",source="none"} 1.0' in text
    assert (
        'advisories_http_requests_total{method="POST",route="/v1/report",status="200"} 1.0' in text
    )
    assert 'advisories_rejected_requests_total{reason="unauthorized"} 1.0' in text
    assert 'advisories_http_request_duration_seconds_count{route="/v1/report"} 1.0' in text
    stamp = next(
        line for line in text.splitlines()
        if line.startswith('advisories_source_last_success_timestamp_seconds{ecosystem="npm"}')
    )  # fmt: skip
    assert float(stamp.split()[-1]) > 1.7e9
    open_metrics = api.client.get(
        "/metrics", headers={**api.read, "Accept": "application/openmetrics-text"}
    )
    assert open_metrics.headers["content-type"].startswith("application/openmetrics-text")
    assert open_metrics.text.rstrip().endswith("# EOF")


def test_unmatched_paths_do_not_become_metric_labels(api: Api) -> None:
    api.client.get("/some/secret/path")
    text = api.client.get("/metrics", headers=api.read).text
    assert "secret" not in text
    assert 'route="unmatched"' in text


def test_logs_carry_counts_but_no_packages_and_no_keys(
    api: Api, caplog: pytest.LogCaptureFixture
) -> None:
    body = {"packages": [{"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"}]}
    with caplog.at_level(logging.INFO, logger="advisories"):
        api.client.post("/v1/report", json=body, headers=api.read)
        api.client.post(
            "/v1/query",
            json={"package": {"name": "jinja2", "ecosystem": "PyPI"}, "version": "3.1.4"},
            headers=api.read,
        )
    events = {record.getMessage(): record.__dict__ for record in caplog.records}
    assert events["report"]["packages"] == 1
    assert events["report"]["findings"] == 1
    assert events["report"]["key"] == "reader"
    assert events["request"]["route"] == "/v1/query"
    logged = json.dumps([record.__dict__ for record in caplog.records], default=str)
    assert "widget" not in logged
    assert "jinja2" not in logged
    assert api.read_key not in logged
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="advisories"):
        api.client.post("/v1/report", json=body, headers=api.read)
    assert any("widget" in str(record.__dict__) for record in caplog.records)


def test_openapi_document_is_the_committed_one(api: Api) -> None:
    served = api.client.get("/openapi.json", headers=api.read).json()
    assert served["info"]["version"] == __version__
    for path in ("/v1/query", "/v1/querybatch", "/v1/vulns/{vuln_id}", "/v1/report", "/v1/status",
                 "/v1/refresh", "/healthz", "/readyz", "/metrics"):  # fmt: skip
        assert path in served["paths"]
    committed = json.loads(OPENAPI.read_text("utf-8"))
    assert served == committed, "run `uv run python scripts/export_openapi.py`"


def test_application_without_refresher(tmp_path: Path) -> None:
    from advisories.config import load_config
    from advisories.keys import KeyStore

    mirror = build_mirror(tmp_path, without=("Ubuntu", "SUSE", "Red Hat", "npm"))
    keys = KeyStore(tmp_path / "keys.db")
    token = keys.add("only", "admin")
    app = create_app(load_config(env={}, data_dir=tmp_path), mirror, keys)
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        response = client.post("/v1/refresh", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 409
    keys.close()
    mirror.close()
