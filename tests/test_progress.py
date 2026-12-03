"""Progress of a running refresh, as other processes see it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from advisories.config import load_config
from advisories.progress import FILE_NAME, Progress, read_progress
from advisories.refresh import run_refresh
from conftest import Api
from helpers import FakeHosts


class Clock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def test_progress_is_written_at_most_once_per_interval(tmp_path: Path) -> None:
    clock = Clock()
    progress = Progress(tmp_path, of=3, clock=clock)
    assert read_progress(tmp_path) is None
    progress.next_ecosystem("Debian")
    step = progress.phase("download", "bytes")
    assert read_progress(tmp_path) == {
        "ecosystem": "Debian", "number": 1, "of": 3, "phase": "download", "unit": "bytes",
        "done": None, "total": None,
    }  # fmt: skip
    step(10, 100)
    first = read_progress(tmp_path)
    assert first is not None
    assert (first["done"], first["total"]) == (None, None)  # too soon after the last write
    clock.now += 1.5
    step(40, 100)
    second = read_progress(tmp_path)
    assert second is not None
    assert (second["done"], second["total"]) == (40, 100)
    step(100, 100)  # the end of a phase is always written
    third = read_progress(tmp_path)
    assert third is not None
    assert third["done"] == 100
    progress.next_ecosystem("Ubuntu")
    progress.phase("index")
    assert read_progress(tmp_path) == {
        "ecosystem": "Ubuntu", "number": 2, "of": 3, "phase": "index", "unit": None,
        "done": None, "total": None,
    }  # fmt: skip
    progress.clear()
    assert read_progress(tmp_path) is None
    assert not list(tmp_path.iterdir())


def test_what_a_dead_refresh_left_behind_is_not_shown(tmp_path: Path) -> None:
    state: dict[str, Any] = {"ecosystem": "npm", "number": 1, "of": 1, "phase": "import"}
    path = tmp_path / FILE_NAME
    path.write_text(json.dumps({**state, "pid": 2**22 + 12345}))  # above the largest pid
    assert read_progress(tmp_path) is None
    for content in ("", "[]", "{", json.dumps(state), json.dumps({**state, "pid": "1"}),
                    json.dumps({"pid": 1, "phase": "napping"})):  # fmt: skip
        path.write_text(content)
        assert read_progress(tmp_path) is None


def test_progress_cannot_stop_a_refresh(tmp_path: Path) -> None:
    blocked = tmp_path / "file"
    blocked.write_text("not a directory")
    progress = Progress(blocked / "tmp")
    progress.next_ecosystem("npm")
    progress.phase("download", "bytes")(1, 2)
    progress.clear()


def test_a_refresh_tells_what_it_is_doing(tmp_path: Path) -> None:
    hosts = FakeHosts()
    hosts.put_feeds()
    for name in ("npm", "PyPI"):
        record = {
            "id": f"{name}-1",
            "modified": "2026-11-01T00:00:00Z",
            "affected": [{"package": {"ecosystem": name, "name": "pkg"}, "versions": ["1.0.0"]}],
        }
        hosts.put_ecosystem(name, [record], tmp_path / "published")
    config = load_config(
        env={}, data_dir=tmp_path / "data", ecosystems=("npm", "PyPI"), **hosts.settings()
    )
    seen: dict[str, dict[str, Any] | None] = {}

    def watching(request: httpx.Request) -> httpx.Response:
        seen[str(request.url)] = read_progress(config.work_dir)
        return hosts(request)

    run_refresh(config, transport=httpx.MockTransport(watching))
    assert seen[f"{hosts.OSV}/npm/all.zip"] == {
        "ecosystem": "npm", "number": 1, "of": 2, "phase": "download", "unit": "bytes",
        "done": None, "total": None,
    }  # fmt: skip
    second = seen[f"{hosts.OSV}/PyPI/all.zip"]
    assert second is not None
    assert (second["ecosystem"], second["number"], second["phase"]) == ("PyPI", 2, "download")
    # when the feeds are fetched the last ecosystem is done
    after = seen[hosts.KEV]
    assert after is not None
    assert (after["ecosystem"], after["phase"]) == ("PyPI", "index")
    assert read_progress(config.work_dir) is None
    assert not list(config.work_dir.iterdir())


def test_status_shows_the_progress_of_a_running_refresh(api: Api) -> None:
    quiet = api.client.get("/v1/status", headers=api.read).json()["refresh"]
    assert quiet == {"running": False, "interval_seconds": 21600, "progress": None}
    progress = Progress(api.config.work_dir, of=16, interval=0)
    progress.next_ecosystem("Ubuntu")
    progress.phase("import", "records")(39000, 78317)
    busy = api.client.get("/v1/status", headers=api.read).json()["refresh"]
    assert busy == {
        "running": True,
        "interval_seconds": 21600,
        "progress": {
            "ecosystem": "Ubuntu", "number": 1, "of": 16, "phase": "import", "unit": "records",
            "done": 39000, "total": 78317,
        },
    }  # fmt: skip
    progress.clear()
