"""Refreshing against stand-in data hosts: full and incremental loads, broken
downloads, failures that must not damage what is there."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from advisories.config import Config, load_config
from advisories.download import DownloadError, Fetcher, make_client
from advisories.engine import PackageQuery, match_package
from advisories.refresh import RefreshBusy, refresh_lock, run_refresh
from advisories.service import Refresher
from advisories.store import Mirror
from helpers import EPSS_DATE, FakeHosts


def record(vuln_id: str, modified: str, name: str = "pkg", fixed: str = "2.0.0") -> dict[str, Any]:
    return {
        "id": vuln_id,
        "modified": modified,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            }
        ],
    }


BASE = [
    record("A-1", "2026-11-01T00:00:00Z"),
    record("A-2", "2026-11-02T00:00:00.123456789Z"),
    record("B-1", "2026-11-03T00:00:00Z", name="other"),
]


class World:
    def __init__(self, tmp_path: Path, **settings: Any) -> None:
        self.tmp = tmp_path
        self.hosts = FakeHosts()
        self.hosts.put_feeds()
        self.settings = {"ecosystems": ("npm",), **self.hosts.settings(), **settings}
        self.publish("npm", BASE)

    @property
    def config(self) -> Config:
        return load_config(env={}, data_dir=self.tmp / "data", **self.settings)

    def publish(self, name: str, records: list[dict[str, Any]]) -> None:
        self.hosts.put_ecosystem(name, records, self.tmp / "published")

    def refresh(self, **options: Any) -> dict[str, str]:
        return run_refresh(self.config, transport=self.hosts.transport(), **options).results

    def ids(self, name: str = "pkg", version: str = "1.0.0", ecosystem: str = "npm") -> list[str]:
        mirror = Mirror(self.config.mirror_path, readonly=True)
        try:
            with mirror.view() as view:
                hits = match_package(view, PackageQuery(ecosystem, name, version))
                return [hit.vuln_id for hit in hits]
        finally:
            mirror.close()

    def source(self, name: str = "npm") -> Any:
        mirror = Mirror(self.config.mirror_path, readonly=True)
        try:
            return mirror.sources()[name]
        finally:
            mirror.close()

    def newest(self, name: str = "npm") -> dict[str, str] | None:
        mirror = Mirror(self.config.mirror_path, readonly=True)
        try:
            return mirror.newest(name)
        finally:
            mirror.close()

    def feeds(self) -> Any:
        mirror = Mirror(self.config.mirror_path, readonly=True)
        try:
            with mirror.view() as view:
                return view.feeds(), view.kev(["CVE-2099-0008"]), view.epss(["CVE-2099-0008"])
        finally:
            mirror.close()


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("advisories.download.time.sleep", lambda seconds: None)


def test_first_refresh_loads_everything(world: World) -> None:
    assert world.refresh() == {"npm": "full", "kev": "full", "epss": "full"}
    assert world.ids() == ["A-1", "A-2"]
    source = world.source()
    assert (source.records, source.error) == (3, None)
    assert source.watermark == 1793664000_000_000_000
    feeds, kev, epss = world.feeds()
    assert (feeds["kev"].records, feeds["kev"].data_date) == (2, "2026-12-01")
    assert (feeds["epss"].records, feeds["epss"].data_date) == (3, EPSS_DATE)
    assert kev["CVE-2099-0008"].ransomware is True
    assert epss["CVE-2099-0008"].score == 0.91234
    work = world.config.work_dir
    assert not work.exists() or not list(work.iterdir())
    agents = {request.headers["user-agent"] for request in world.hosts.requests}
    assert len(agents) == 1
    assert agents.pop().startswith("advisories/")


def test_second_refresh_changes_nothing(world: World) -> None:
    world.refresh()
    world.hosts.requests.clear()
    assert world.refresh() == {"npm": "current", "kev": "current", "epss": "current"}
    assert not world.hosts.seen("all.zip")
    assert len(world.hosts.seen("modified_id.csv")) == 1
    assert not world.hosts.seen("A-1.json")


def test_incremental_refresh_fetches_only_changed_records(world: World) -> None:
    world.refresh()
    world.publish(
        "npm",
        [
            *BASE[1:],
            record("A-1", "2026-11-10T00:00:00Z", fixed="0.5.0"),
            record("C-1", "2026-11-11T00:00:00Z"),
        ],
    )
    world.hosts.requests.clear()
    assert world.refresh()["npm"] == "incremental"
    assert world.ids() == ["A-2", "C-1"]
    assert not world.hosts.seen("all.zip")
    fetched = sorted(
        str(r.url).rsplit("/", 1)[1] for r in world.hosts.requests if ".json" in str(r.url)
    )
    assert fetched == ["A-1.json", "C-1.json", "kev.json"]
    source = world.source()
    assert source.records == 4
    assert source.watermark == 1794355200_000_000_000
    assert source.full_load is not None
    assert source.full_load <= source.updated


def test_record_that_vanished_between_list_and_fetch(world: World) -> None:
    world.refresh()
    world.publish("npm", [*BASE, record("C-1", "2026-11-11T00:00:00Z")])
    del world.hosts.files[f"{FakeHosts.OSV}/npm/C-1.json"]
    assert world.refresh()["npm"] == "current"
    assert world.ids() == ["A-1", "A-2"]


def test_many_changes_turn_into_a_full_load(tmp_path: Path) -> None:
    world = World(tmp_path, incremental_max_records=2)
    world.refresh()
    world.publish("npm", [record(f"N-{n}", f"2026-11-2{n}T00:00:00Z") for n in range(5)])
    world.hosts.requests.clear()
    assert world.refresh()["npm"] == "full"
    assert world.ids() == [f"N-{n}" for n in range(5)]
    assert len(world.hosts.seen("all.zip")) == 1


def test_full_load_removes_records_that_are_gone(world: World) -> None:
    world.refresh()
    world.publish("npm", BASE[1:])
    assert world.refresh()["npm"] == "current"  # a removal is not in the list of changes
    assert world.ids() == ["A-1", "A-2"]
    assert world.refresh(full=True)["npm"] == "full"
    assert world.ids() == ["A-2"]


def test_old_full_load_is_repeated(tmp_path: Path) -> None:
    world = World(tmp_path, full_reload_interval="1s")
    world.refresh()
    mirror = Mirror(world.config.mirror_path)
    mirror.writer.execute("UPDATE sources SET full_load = '2026-01-01T00:00:00Z'")
    mirror.close()
    assert world.refresh()["npm"] == "full"


def forget_newest(world: World) -> None:
    """Leave the mirror the way version 0.1.0 wrote it."""
    mirror = Mirror(world.config.mirror_path)
    mirror.writer.execute("DELETE FROM meta WHERE key LIKE 'newest:%'")
    assert mirror.newest("npm") is None
    mirror.close()


def test_data_of_the_first_version_is_loaded_again_once(world: World) -> None:
    world.refresh()
    forget_newest(world)
    assert world.ids() == ["A-1", "A-2"]  # still answers
    assert world.refresh()["npm"] == "full"
    mirror = Mirror(world.config.mirror_path, readonly=True)
    assert mirror.newest("npm") == {}  # the stand-in records have no publication time
    mirror.close()
    assert world.refresh()["npm"] == "current"


def test_data_of_the_first_version_is_refreshed_at_once(world: World) -> None:
    refresher = Refresher(world.config)
    world.refresh()
    assert refresher._due_in() > 3600
    forget_newest(world)
    assert refresher._due_in() == 0.0


def test_refresh_keeps_the_day_current(world: World) -> None:
    def dated(vuln_id: str, modified: str, day: str) -> dict[str, Any]:
        return {**record(vuln_id, modified), "published": f"{day}T00:00:00Z"}

    world.publish("npm", [dated("A-1", "2026-11-01T00:00:00Z", "2026-10-30")])
    world.refresh()
    assert world.newest() == {"npm": "2026-10-30"}
    world.publish(
        "npm",
        [
            dated("A-1", "2026-11-01T00:00:00Z", "2026-10-30"),
            dated("A-2", "2026-11-09T00:00:00Z", "2026-11-08"),
        ],
    )
    assert world.refresh()["npm"] == "incremental"
    assert world.newest() == {"npm": "2026-11-08"}


def test_broken_download_resumes(world: World) -> None:
    url = f"{FakeHosts.OSV}/npm/all.zip"
    size = len(world.hosts.files[url])
    world.hosts.break_after[url] = 100
    assert world.refresh()["npm"] == "full"
    first, second = world.hosts.seen("all.zip")
    assert "range" not in first.headers
    assert second.headers["range"] == "bytes=100-"
    assert second.headers["if-range"].startswith('"')
    assert world.ids() == ["A-1", "A-2"]
    assert size > 100


def test_download_resumes_in_a_later_run(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    url = f"{FakeHosts.OSV}/npm/all.zip"
    monkeypatch.setattr("advisories.download.ATTEMPTS", 1)
    world.hosts.break_after[url] = 150
    assert world.refresh()["npm"].startswith("failed: DownloadError")
    assert world.source().loaded is False
    assert "ReadError" in world.source().error
    part = world.config.work_dir / "npm.zip.part"
    assert part.stat().st_size == 150
    assert world.refresh()["npm"] == "full"
    assert world.hosts.seen("all.zip")[-1].headers["range"] == "bytes=150-"
    assert not part.exists()
    assert world.ids() == ["A-1", "A-2"]


def test_partial_file_of_an_older_object_is_not_reused(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"{FakeHosts.OSV}/npm/all.zip"
    monkeypatch.setattr("advisories.download.ATTEMPTS", 1)
    world.hosts.break_after[url] = 150
    world.refresh()
    world.publish("npm", [record("Z-1", "2026-11-20T00:00:00Z")])
    assert world.refresh()["npm"] == "full"  # If-Range does not match: the host sends all of it
    assert world.ids() == ["Z-1"]


def test_damaged_download_is_refused(world: World) -> None:
    world.hosts.wrong_md5.add(f"{FakeHosts.OSV}/npm/all.zip")
    assert world.refresh()["npm"] == "failed: DownloadError: " + (
        f"{FakeHosts.OSV}/npm/all.zip: checksum mismatch"
    )
    assert world.source().loaded is False
    assert not list(world.config.work_dir.glob("npm.zip*"))


def test_failure_keeps_the_data_and_the_other_ecosystems(tmp_path: Path) -> None:
    world = World(tmp_path, ecosystems=("npm", "PyPI"))
    world.publish("PyPI", [{**record("P-1", "2026-11-01T00:00:00Z"),
                            "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"},
                                          "versions": ["1.0.0"]}]}])  # fmt: skip
    world.refresh()
    before = world.source()
    world.hosts.status[f"{FakeHosts.OSV}/npm/modified_id.csv"] = 503
    world.hosts.files[f"{FakeHosts.OSV}/npm/all.zip"] = b"this is not a zip archive"
    results = world.refresh()
    assert results["npm"].startswith("failed: DownloadError")
    assert results["PyPI"] == "current"
    after = world.source()
    assert (after.generation, after.updated, after.records) == (
        before.generation, before.updated, before.records,
    )  # fmt: skip
    assert "503" in after.error
    assert world.ids() == ["A-1", "A-2"]
    results = world.refresh(full=True)
    assert results["npm"].startswith("failed: ArchiveError")
    assert world.ids() == ["A-1", "A-2"]
    assert world.ids(ecosystem="PyPI") == ["P-1"]
    # the next good run clears the error
    del world.hosts.status[f"{FakeHosts.OSV}/npm/modified_id.csv"]
    world.publish("npm", BASE)
    assert world.refresh()["npm"] == "current"
    assert world.source().error is None


def test_feed_failure_keeps_the_feed(world: World) -> None:
    world.refresh()
    world.hosts.files[FakeHosts.KEV] = b"<html>maintenance</html>"
    world.hosts.files["https://epss.test/epss_scores-2026-12-02.csv.gz"] = b"not gzip"
    results = world.refresh()
    assert results["kev"].startswith("failed: FeedError")
    assert results["epss"].startswith("failed: FeedError")
    feeds, kev, epss = world.feeds()
    assert feeds["kev"].records == 2
    assert "FeedError" in feeds["kev"].error
    assert "CVE-2099-0008" in kev
    assert "CVE-2099-0008" in epss


def test_only_some_ecosystems(tmp_path: Path) -> None:
    world = World(tmp_path, ecosystems=("npm", "PyPI"))
    world.publish("PyPI", [])
    assert world.refresh(only=("npm",)) == {"npm": "full"}


def test_ecosystem_taken_out_of_the_configuration_is_removed(tmp_path: Path) -> None:
    world = World(tmp_path, ecosystems=("npm", "PyPI"))
    world.publish("PyPI", [])
    world.refresh()
    world.settings["ecosystems"] = ("PyPI",)
    world.refresh()
    mirror = Mirror(world.config.mirror_path, readonly=True)
    assert list(mirror.sources()) == ["PyPI"]
    mirror.close()


def test_one_refresh_at_a_time(world: World) -> None:
    with refresh_lock(world.config), pytest.raises(RefreshBusy):
        world.refresh()
    assert world.refresh()["npm"] == "full"


def test_leftovers_of_a_stopped_run_are_cleaned(world: World) -> None:
    work = world.config.work_dir
    work.mkdir(parents=True)
    (work / "stage-1.db").write_bytes(b"x")
    (work / "npm.zip").write_bytes(b"x")
    world.refresh()
    assert not list(work.iterdir())


def test_ids_from_the_change_list_cannot_leave_the_ecosystem_directory(world: World) -> None:
    world.refresh()
    base = f"{FakeHosts.OSV}/npm"
    lines = "2026-12-01T00:00:00Z,../PyPI/X-1\n2026-12-01T00:00:01Z,ok/../../x\n"
    world.hosts.files[f"{base}/modified_id.csv"] = lines.encode()
    world.hosts.requests.clear()
    assert world.refresh()["npm"] == "current"
    assert all("/PyPI/" not in str(request.url) for request in world.hosts.requests)


# --- the downloader on its own ---


def fetcher(handler: Any, hosts: list[str]) -> Fetcher:
    return Fetcher(make_client(5, httpx.MockTransport(handler)), hosts, sleep=lambda seconds: None)


def test_redirect_to_a_host_that_is_not_configured_is_refused(tmp_path: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://elsewhere.test/file"})

    with pytest.raises(DownloadError, match=r"elsewhere\.test is not one of the configured"):
        fetcher(handler, ["data.test"]).fetch("https://data.test/a", tmp_path / "a", 1000)
    assert seen == ["data.test"]
    with pytest.raises(DownloadError, match="not one of the configured"):
        fetcher(handler, ["data.test"]).read("https://other.test/a", 1000)


def test_redirect_loop_ends(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    with pytest.raises(DownloadError, match="too many redirects"):
        fetcher(handler, ["data.test"]).read("https://data.test/a", 1000)


def test_download_size_limit(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 5000)

    with pytest.raises(DownloadError, match="larger than 1000 bytes"):
        fetcher(handler, ["data.test"]).fetch("https://data.test/a", tmp_path / "a", 1000)
    assert not list(tmp_path.iterdir())
    with pytest.raises(DownloadError, match="larger than 1000 bytes"):
        fetcher(handler, ["data.test"]).read("https://data.test/a", 1000)


def test_missing_object_is_not_retried(tmp_path: Path) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404)

    with pytest.raises(DownloadError, match="status 404"):
        fetcher(handler, ["data.test"]).fetch("https://data.test/a", tmp_path / "a", 1000)
    assert calls == 1


def test_server_errors_are_retried(tmp_path: Path) -> None:
    answers = [httpx.Response(503), httpx.Response(500), httpx.Response(200, content=b"data")]

    def handler(request: httpx.Request) -> httpx.Response:
        return answers.pop(0)

    fetched = fetcher(handler, ["data.test"]).fetch("https://data.test/a", tmp_path / "a", 1000)
    assert (fetched.path.read_bytes(), fetched.size) == (b"data", 4)
    assert json.loads("[]") == answers


def test_damaged_record_is_refused_and_the_data_kept(world: World) -> None:
    world.refresh()
    world.publish("npm", [*BASE, record("C-1", "2026-11-11T00:00:00Z")])
    world.hosts.wrong_md5.add(f"{FakeHosts.OSV}/npm/C-1.json")
    result = world.refresh()["npm"]
    assert result == f"failed: DownloadError: {FakeHosts.OSV}/npm/C-1.json: checksum mismatch"
    assert world.ids() == ["A-1", "A-2"]
    assert len(world.hosts.seen("C-1.json")) == 4  # tried again before giving up
    world.hosts.wrong_md5.clear()
    assert world.refresh()["npm"] == "incremental"
    assert world.ids() == ["A-1", "A-2", "C-1"]


def test_a_document_compressed_for_the_transfer_is_not_compared_with_the_stored_digest(
    tmp_path: Path,
) -> None:
    import gzip
    from base64 import b64encode
    from hashlib import md5

    stored = gzip.compress(b'{"id": "A-1"}')

    def handler(request: httpx.Request) -> httpx.Response:
        digest = b64encode(md5(stored, usedforsecurity=False).digest()).decode()
        headers = {"content-encoding": "gzip", "x-goog-hash": f"md5={digest}"}
        return httpx.Response(200, headers=headers, content=stored)

    content, _ = fetcher(handler, ["data.test"]).read("https://data.test/a", 1000)
    assert content == b'{"id": "A-1"}'


def _kev(*cves: str) -> bytes:
    entries = [{"cveID": cve, "dateAdded": "2026-11-20"} for cve in cves]
    return json.dumps({"dateReleased": "2026-12-01", "vulnerabilities": entries}).encode()


def test_a_feed_that_shrinks_to_less_than_half_is_refused(world: World) -> None:
    world.hosts.files[FakeHosts.KEV] = _kev(*(f"CVE-2099-000{n}" for n in range(1, 7)))
    assert world.refresh()["kev"] == "full"
    world.hosts.files[FakeHosts.KEV] = _kev("CVE-2099-0001", "CVE-2099-0002")
    result = world.refresh()["kev"]
    assert result.startswith("failed: FeedError: KEV: the new document has 2 usable entries")
    assert "advisories refresh --full" in result
    feeds, _, _ = world.feeds()
    assert (feeds["kev"].records, "fewer than half" in feeds["kev"].error) == (6, True)
    # half of what is held is still taken
    world.hosts.files[FakeHosts.KEV] = _kev("CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003")
    assert world.refresh()["kev"] == "full"
    # and a full refresh takes even less
    world.hosts.files[FakeHosts.KEV] = _kev("CVE-2099-0001")
    assert world.refresh()["kev"].startswith("failed: FeedError")
    assert world.refresh(full=True)["kev"] == "full"
    feeds, _, _ = world.feeds()
    assert (feeds["kev"].records, feeds["kev"].error) == (1, None)
