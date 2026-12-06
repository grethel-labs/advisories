"""The Arch Linux security tracker as the ecosystem "Arch Linux": checked strictly,
loaded like an OSV archive, and answering as ``arch-audit`` reads the tracker."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from advisories import arch
from advisories.bundle import export_bundle, import_bundle
from advisories.config import Config, load_config
from advisories.engine import PackageQuery, match_package
from advisories.feeds import FeedError
from advisories.refresh import run_refresh
from advisories.store import Mirror
from advisories.versions import alpm
from conftest import ApiFactory
from helpers import FIXTURES, FakeHosts

HERE = FIXTURES / "arch"
TRACKER = gzip.decompress((HERE / "all.json.gz").read_bytes())
URL = "https://tracker.test/issues/all.json"
NAME = "Arch Linux"


def groups() -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = json.loads(TRACKER)
    return found


class Tracker:
    def __init__(self, tmp_path: Path) -> None:
        self.tmp = tmp_path
        self.hosts = FakeHosts()
        self.hosts.put_feeds()
        self.hosts.files[URL] = TRACKER

    def config(self, directory: str = "data") -> Config:
        return load_config(
            env={}, data_dir=self.tmp / directory, ecosystems=(NAME,), arch_tracker_url=URL,
            **self.hosts.settings(),
        )  # fmt: skip

    def refresh(self, **options: Any) -> dict[str, str]:
        return run_refresh(self.config(), transport=self.hosts.transport(), **options).results

    def source(self) -> Any:
        mirror = Mirror(self.config().mirror_path, readonly=True)
        try:
            return mirror.sources()[NAME]
        finally:
            mirror.close()


@pytest.fixture
def tracker(tmp_path: Path) -> Tracker:
    return Tracker(tmp_path)


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("advisories.download.time.sleep", lambda seconds: None)


def test_the_recorded_tracker_passes_the_strict_check(tmp_path: Path) -> None:
    found = arch.parse_tracker(TRACKER)
    usable = [
        g for g in found
        if g["status"] != "Not affected" and (g["fixed"] is not None or g["status"] == "Vulnerable")
    ]  # fmt: skip
    count, digest = arch.write_archive(TRACKER, tmp_path / "a.zip", "2026-12-06T00:00:00Z")
    assert len(found) == 2444
    assert count == len(usable) == 2249
    assert digest == "0e517f6606121737ed4bddd7c9f5f975ba9fc0cfe176b77552cf15f25cf246ee"


def _changed(index: int, **values: Any) -> bytes:
    document = groups()
    document[index] = {**document[index], **values}
    return json.dumps(document).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"{}",
        b"[]",
        _changed(0, status="Maybe"),
        _changed(0, severity="Severe"),
        _changed(0, name="GHSA-1"),
        _changed(0, packages=[]),
        _changed(0, packages=["Curl Tools"]),
        _changed(0, issues=["XSA-1"]),
        _changed(0, fixed="8.4.0"),
        _changed(0, affected=None),
        json.dumps([*groups(), groups()[0]]).encode(),
        json.dumps([{"name": "AVG-1"}]).encode(),
    ],
    ids=[
        "not-json", "object", "empty", "status", "severity", "id", "no-packages",
        "package-name", "issue", "version", "no-affected", "duplicate", "fields",
    ],
)  # fmt: skip
def test_a_document_of_another_shape_is_refused(content: bytes) -> None:
    with pytest.raises(FeedError):
        arch.parse_tracker(content)


def test_what_becomes_a_record() -> None:
    base = {"name": "AVG-1", "packages": ["curl"], "severity": "High", "type": "x",
            "affected": "8.3.0-1", "issues": ["CVE-2023-38545"]}  # fmt: skip
    fixed = arch.record({**base, "status": "Fixed", "fixed": "8.4.0-1"}, "2026-12-06T00:00:00Z")
    assert fixed is not None
    events = fixed["affected"][0]["ranges"][0]["events"]
    assert events == [{"introduced": "0"}, {"fixed": "8.4.0-1"}]
    assert fixed["aliases"] == ["CVE-2023-38545"]
    assert fixed["database_specific"]["severity"] == "High"
    open_ = arch.record({**base, "status": "Vulnerable", "fixed": None}, "2026-12-06T00:00:00Z")
    assert open_ is not None
    assert open_["affected"][0]["ranges"][0]["events"] == [{"introduced": "0"}]
    for status, value in (("Not affected", "8.4.0-1"), ("Unknown", None), ("Testing", None)):
        assert arch.record({**base, "status": status, "fixed": value}, "x") is None


def test_the_tracker_is_mirrored_and_a_known_document_is_not_loaded_again(
    tracker: Tracker,
) -> None:
    assert tracker.refresh() == {NAME: "full", "kev": "full", "epss": "full"}
    source = tracker.source()
    assert (source.records, source.error) == (2249, None)
    assert tracker.refresh()[NAME] == "current"
    assert "tracker.test" in tracker.config().data_hosts()
    assert "tracker.test" not in load_config(env={}, ecosystems=("npm",)).data_hosts()


def test_a_broken_or_shrunk_document_keeps_the_data_held(tracker: Tracker) -> None:
    tracker.refresh()
    tracker.hosts.files[URL] = json.dumps([{"name": "AVG-x"}]).encode()
    assert tracker.refresh()[NAME].startswith("failed: FeedError")
    tracker.hosts.files[URL] = json.dumps(groups()[:100]).encode()
    assert "fewer than half" in tracker.refresh()[NAME]
    assert tracker.source().records == 2249
    # A full refresh takes it: the tracker really can shrink.
    assert tracker.refresh(full=True)[NAME] == "full"
    assert tracker.source().records < 100


def _pending() -> list[tuple[str, str, str]]:
    """The updates an Arch Linux machine waited for in OpsTend's live test; its curl
    was the one release older than the fix of AVG-2845, as on that machine."""
    lines = (HERE / "checkupdates.txt").read_text().splitlines()
    pending = [(name, old, new) for name, old, _, new in (line.split() for line in lines)]
    return [("curl", "8.3.0-1", "8.4.0-1") if p[0] == "curl" else p for p in pending]


def test_a_report_says_what_arch_audit_says(tracker: Tracker, make_api: ApiFactory) -> None:
    """The same as ``arch-audit -u`` on that machine: curl has an update that fixes a
    security issue, nano has none; openssl, pam and systemd are affected without a fix."""
    tracker.refresh()
    mirror = Mirror(tracker.config().mirror_path, readonly=True)
    api = make_api(mirror)
    packages = [{"ecosystem": NAME, "name": n, "version": old} for n, old, _ in _pending()]
    response = api.client.post("/v1/report", json={"packages": packages}, headers=api.read)
    assert response.status_code == 200, response.text
    answer = response.json()
    assert [c["source"] for c in answer["coverage"]] == ["mirror"]
    by_package: dict[str, list[dict[str, Any]]] = {}
    for finding in answer["findings"]:
        by_package.setdefault(finding["package"]["name"], []).append(finding)
    assert "nano" not in by_package
    curl = next(f for f in by_package["curl"] if f["id"] == "AVG-2845")
    assert set(curl["aliases"]) == {"CVE-2023-38545", "CVE-2023-38546"}
    assert curl["fixed"] == ["8.4.0-1"]
    assert curl["severity"]["level"] == "high"
    assert all(f["fixed"] for f in by_package["curl"])
    for name in ("openssl", "pam", "systemd"):
        assert all(f["fixed"] == [] for f in by_package[name]), name

    def fixes(name: str, new: str) -> bool:
        wanted = alpm.ORDERING.parse(new)
        return any(
            alpm.ORDERING.compare(wanted, alpm.ORDERING.parse(fix)) >= 0
            for finding in by_package.get(name, [])
            for fix in finding["fixed"]
        )

    marked = {name for name, _, new in _pending() if fixes(name, new)}
    assert marked == {"curl"}
    mirror.close()


def test_a_bundle_carries_the_tracker(tracker: Tracker, tmp_path: Path) -> None:
    target = tmp_path / "out" / "advisories.bundle"
    manifest = export_bundle(tracker.config("online"), target, transport=tracker.hosts.transport())
    assert f"osv/{NAME}.zip" in manifest.members
    offline = tracker.config("offline")
    assert import_bundle(offline, target)[f"osv/{NAME}.zip"] == "2249 records"
    mirror = Mirror(offline.mirror_path, readonly=True)
    try:
        with mirror.view() as view:
            hits = match_package(view, PackageQuery(NAME, "curl", "8.3.0-1"))
            assert "AVG-2845" in {hit.vuln_id for hit in hits}
    finally:
        mirror.close()
