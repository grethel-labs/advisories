"""The surface of release 1.0 is still offered (docs/compatibility.md).

`tests/fixtures/compatibility/1.0.json` lists what 1.0 offers: routes, field names,
error codes, settings, commands and metrics. These tests take each list from the
running code and fail when something of 1.0 is missing. Additions pass. What OpsTend
reads from the service is checked in tests/test_opstend_contract.py.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import fields
from pathlib import Path
from typing import Any

from fastapi.routing import APIRoute
from starlette.routing import Route

from advisories.cli import _parser
from advisories.config import Config
from advisories.progress import Progress
from conftest import Api, ApiFactory
from helpers import FIXTURES

ROOT = Path(__file__).parent.parent
SURFACE: dict[str, Any] = json.loads((FIXTURES / "compatibility" / "1.0.json").read_text("utf-8"))
WIDGET = {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"}  # KEV and EPSS


def _missing(wanted: list[str], offered: Any) -> list[str]:
    return [item for item in wanted if item not in offered]


def _routes(api: Api) -> dict[str, str]:
    """ "METHOD path" of every route of the application -> its path."""
    out = {}
    for route in api.client.app.routes:  # type: ignore[attr-defined]
        if isinstance(route, (APIRoute, Route)):
            for method in sorted((route.methods or set()) - {"HEAD"}):
                out[f"{method} {route.path}"] = route.path
    return out


# --- the surface of 1.0 is still there ---------------------------------------------------


def test_routes(api: Api) -> None:
    assert _missing(SURFACE["routes"], _routes(api)) == []


def test_every_route_but_the_health_checks_needs_a_key(api: Api) -> None:
    for route, path in _routes(api).items():
        method = route.split()[0]
        concrete = path.replace("{vuln_id:path}", "GHSA-q2x7-8rv6-6q7h")
        status = api.client.request(method, concrete, json={}).status_code
        if path in SURFACE["unauthenticated"]:
            assert status != 401, route
        else:
            assert status == 401, route


def test_report_fields(api: Api) -> None:
    shape = SURFACE["report"]
    response = api.client.post("/v1/report", headers=api.read, json={"packages": [WIDGET]})
    answer = response.json()
    assert _missing(shape["headers"], response.headers) == []
    assert _missing(shape["answer"], answer) == []
    finding = answer["findings"][0]
    assert _missing(shape["finding"], finding) == []
    assert _missing(shape["package"], finding["package"]) == []
    assert _missing(shape["severity"], finding["severity"]) == []
    assert _missing(shape["kev"], finding["kev"]) == []
    assert _missing(shape["epss"], finding["epss"]) == []
    assert _missing(shape["coverage"], answer["coverage"][0]) == []
    assert _missing(shape["feed"], answer["feeds"][0]) == []
    models = json.loads((ROOT / "docs" / "openapi.json").read_text("utf-8"))["components"]

    def enum(model: str, field: str) -> list[str]:
        values: list[str] = models["schemas"][model]["properties"][field]["enum"]
        return values

    assert _missing(shape["severity_levels"], enum("Severity", "level")) == []
    assert _missing(shape["severity_sources"], enum("Severity", "source")) == []
    assert _missing(shape["coverage_sources"], enum("Coverage", "source")) == []
    for media_type in shape["media_types"]:
        typed = api.client.post(
            "/v1/report", headers={**api.read, "Accept": media_type}, json={"packages": [WIDGET]}
        )
        assert typed.headers["content-type"].startswith(media_type)


def test_status_fields(api: Api) -> None:
    shape = SURFACE["status"]
    progress = Progress(api.config.work_dir, of=1)
    progress.next_ecosystem("npm")
    progress.phase("download", "bytes")(1, 2)
    try:
        plain = api.client.get("/v1/status", headers=api.read).json()
        admin = api.client.get("/v1/status", headers=api.admin).json()
    finally:
        progress.clear()
    assert _missing(shape["answer"], plain) == []
    assert _missing(shape["refresh"], plain["refresh"]) == []
    assert _missing(shape["progress"], plain["refresh"]["progress"]) == []
    assert _missing(shape["ecosystem"], plain["ecosystems"][0]) == []
    assert _missing(shape["feed"], plain["feeds"][0]) == []
    assert _missing(shape["admin_answer"], admin) == []
    assert _missing(shape["admin_ecosystem"], admin["ecosystems"][0]) == []
    assert _missing(shape["admin_feed"], admin["feeds"][0]) == []


def _documented_errors() -> set[tuple[str, int]]:
    """(code, status) of every row of the error table in docs/api.md."""
    text = (ROOT / "docs" / "api.md").read_text("utf-8")
    section = text.split("\n## Errors\n", 1)[1].split("\n## ", 1)[0]
    found = set()
    for status, codes in re.findall(r"^\| (\d{3}) \| ([^|]+) \|", section, flags=re.M):
        for code in re.findall(r"`(\w+)`", codes):
            found.add((code, int(status)))
    return found


def test_error_codes_are_documented_and_kept() -> None:
    documented = _documented_errors()
    wanted = {(code, status) for code, statuses in SURFACE["errors"].items() for status in statuses}
    assert sorted(wanted - documented) == []
    # every code the service can answer with is in the table
    source = "\n".join(path.read_text("utf-8") for path in (ROOT / "src").rglob("*.py"))
    raised = {
        (code, int(status))
        for status, code in re.findall(r'ApiError\(\s*(\d{3}),\s*"(\w+)"', source)
    }
    assert len(raised) >= 10
    assert sorted(raised - documented) == []


def test_settings_are_kept_and_documented() -> None:
    names = [field.name for field in fields(Config)]
    assert _missing(SURFACE["settings"], names) == []
    operations = (ROOT / "docs" / "operations.md").read_text("utf-8")
    undocumented = [name for name in names if f"ADVISORIES_{name.upper()}" not in operations]
    assert undocumented == []


def _commands(parser: argparse.ArgumentParser, prefix: str = "") -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    options = {flag for action in parser._actions for flag in action.option_strings}
    subparsers = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    if not subparsers:
        out[prefix.strip()] = options
    for action in subparsers:
        for name, child in action.choices.items():
            out.update(_commands(child, f"{prefix} {name}"))
    return out


def test_commands_and_options() -> None:
    parser = _parser()
    globals_ = {flag for action in parser._actions for flag in action.option_strings}
    assert _missing(SURFACE["global_options"], globals_) == []
    offered = _commands(parser)
    for line in SURFACE["commands"]:
        words = line.split()
        command = " ".join(word for word in words if not word.startswith("--"))
        assert command in offered, command
        assert _missing([w for w in words if w.startswith("--")], offered[command]) == [], line


def test_connection_data_and_tls_status(make_api: ApiFactory) -> None:
    from advisories.cli import connection

    api = make_api(tls_auto=True, tls_names=("192.0.2.10",))
    found = connection(api.config)
    assert _missing(SURFACE["connection"], found) == []
    assert found["url"] == f"https://192.0.2.10:{api.config.port}"
    admin = api.client.get("/v1/status", headers=api.admin).json()
    assert admin["tls"]["mode"] == "auto"
    assert _missing(SURFACE["status"]["tls"], admin["tls"]) == []


def test_metric_names(api: Api) -> None:
    text = api.client.get("/metrics", headers=api.read).text
    names = {line.split()[2] for line in text.splitlines() if line.startswith("# TYPE")}
    names |= {name + "_total" for name in names}
    assert _missing(SURFACE["metrics"], names) == []
