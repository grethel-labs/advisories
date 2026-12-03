"""Bundles for hosts without network: export, import, and archives that lie."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from advisories.bundle import BundleError, export_bundle, import_bundle, read_manifest
from advisories.config import Config, load_config
from advisories.engine import PackageQuery, match_package
from advisories.store import Mirror
from helpers import FakeHosts, write_archive

RECORD = {
    "id": "A-1",
    "modified": "2026-11-01T00:00:00Z",
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "pkg"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
        }
    ],
}


def config_for(directory: Path, **settings: Any) -> Config:
    return load_config(env={}, data_dir=directory, **{"ecosystems": ("npm",), **settings})


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    hosts = FakeHosts()
    hosts.put_feeds()
    hosts.put_ecosystem("npm", [RECORD], tmp_path / "published")
    config = config_for(tmp_path / "online", **hosts.settings())
    target = tmp_path / "out" / "advisories.bundle"
    manifest = export_bundle(config, target, transport=hosts.transport())
    assert sorted(manifest.members) == ["epss.csv.gz", "kev.json", "osv/npm.zip"]
    assert not list((tmp_path / "online" / "tmp" / "bundle").iterdir())
    return target


def ids(config: Config) -> list[str]:
    mirror = Mirror(config.mirror_path, readonly=True)
    try:
        with mirror.view() as view:
            return [h.vuln_id for h in match_package(view, PackageQuery("npm", "pkg", "1.0.0"))]
    finally:
        mirror.close()


def test_export_and_import(bundle: Path, tmp_path: Path) -> None:
    config = config_for(tmp_path / "offline")
    manifest = read_manifest(bundle, config.max_download_bytes)
    results = import_bundle(config, bundle, expect_manifest_sha256=manifest.sha256)
    assert results == {
        "osv/npm.zip": "1 records",
        "kev.json": "2 entries",
        "epss.csv.gz": "3 entries",
    }
    assert ids(config) == ["A-1"]
    mirror = Mirror(config.mirror_path, readonly=True)
    with mirror.view() as view:
        source = view.sources["npm"]
        feeds = view.feeds()
    mirror.close()
    # the age shown is the age of the data, not the time of the import
    assert source.updated == manifest.created
    assert feeds["kev"].updated == manifest.created
    assert feeds["epss"].records == 3
    assert not list(config.work_dir.iterdir())


def test_ecosystems_that_are_not_configured_are_left_out(bundle: Path, tmp_path: Path) -> None:
    config = config_for(tmp_path / "offline", ecosystems=("PyPI",))
    results = import_bundle(config, bundle)
    assert results["osv/npm.zip"] == "skipped: ecosystem is not configured"
    mirror = Mirror(config.mirror_path, readonly=True)
    assert not mirror.sources()["PyPI"].loaded
    mirror.close()


def test_manifest_digest_must_match_when_given(bundle: Path, tmp_path: Path) -> None:
    with pytest.raises(BundleError, match="expected SHA-256"):
        import_bundle(config_for(tmp_path / "offline"), bundle, expect_manifest_sha256="0" * 64)


# --- hostile bundles ---


def member(name: str, content: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(content)
    return info, content


def make_bundle(
    path: Path, files: dict[str, bytes], *, manifest: dict[str, Any] | None = None,
    extra: list[tuple[tarfile.TarInfo, bytes]] | None = None, mode: str = "w",
) -> Path:  # fmt: skip
    if manifest is None:
        manifest = {
            "format": 1,
            "created": "2026-12-01T00:00:00Z",
            "files": [
                {"name": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
                for name, content in files.items()
            ],
        }
    members = [member("manifest.json", json.dumps(manifest).encode())]
    members += [member(name, content) for name, content in files.items()]
    members += extra or []
    with tarfile.open(path, mode) as archive:  # type: ignore[call-overload]
        for info, content in members:
            archive.addfile(info, io.BytesIO(content))
    return path


@pytest.fixture
def archive_bytes(tmp_path: Path) -> bytes:
    return write_archive(tmp_path / "src" / "npm.zip", [RECORD]).read_bytes()


def refused(tmp_path: Path, bundle: Path, message: str) -> None:
    config = config_for(tmp_path / "offline")
    with pytest.raises(BundleError, match=message):
        import_bundle(config, bundle)
    # nothing was imported and nothing was written outside the data directory
    if config.mirror_path.exists():
        mirror = Mirror(config.mirror_path, readonly=True)
        assert not any(source.loaded for source in mirror.sources().values())
        mirror.close()
    assert not list(tmp_path.rglob("escaped*"))
    assert not (tmp_path.parent / "escaped").exists()


def test_good_handmade_bundle(tmp_path: Path, archive_bytes: bytes) -> None:
    bundle = make_bundle(tmp_path / "b.bundle", {"osv/npm.zip": archive_bytes})
    assert import_bundle(config_for(tmp_path / "offline"), bundle) == {"osv/npm.zip": "1 records"}


@pytest.mark.parametrize(
    "name",
    [
        "../escaped", "/tmp/escaped", "osv/../../escaped.zip", "osv/npm.zip/../../escaped",
        "osv/Nope.zip", "osv/npm.json", "mirror.db", "keys.db", "osv\\npm.zip", "",
    ],
)  # fmt: skip
def test_member_names_outside_the_fixed_set(
    tmp_path: Path, archive_bytes: bytes, name: str
) -> None:
    bundle = make_bundle(tmp_path / "b.bundle", {name: archive_bytes})
    refused(tmp_path, bundle, "not a file a bundle may hold|without a name")


def test_member_that_the_manifest_does_not_list(tmp_path: Path, archive_bytes: bytes) -> None:
    bundle = make_bundle(
        tmp_path / "b.bundle", {"osv/npm.zip": archive_bytes},
        extra=[member("../../escaped", b"x")],
    )  # fmt: skip
    refused(tmp_path, bundle, "does not belong in the bundle")


def test_links_and_devices_are_refused(tmp_path: Path, archive_bytes: bytes) -> None:
    for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.DIRTYPE):
        link = tarfile.TarInfo("osv/npm.zip")
        link.type, link.linkname = kind, "/etc/passwd"
        manifest = {
            "format": 1, "created": "2026-12-01T00:00:00Z",
            "files": [
                {"name": "osv/npm.zip", "size": 0, "sha256": hashlib.sha256(b"").hexdigest()}
            ],
        }  # fmt: skip
        bundle = make_bundle(
            tmp_path / f"b{kind!r}.bundle", {}, manifest=manifest, extra=[(link, b"")]
        )
        refused(tmp_path, bundle, "does not belong in the bundle")


def test_content_that_differs_from_the_manifest(tmp_path: Path, archive_bytes: bytes) -> None:
    changed = bytearray(archive_bytes)
    changed[40] ^= 0xFF
    manifest = {
        "format": 1, "created": "2026-12-01T00:00:00Z",
        "files": [{"name": "osv/npm.zip", "size": len(archive_bytes),
                   "sha256": hashlib.sha256(archive_bytes).hexdigest()}],
    }  # fmt: skip
    bundle = make_bundle(tmp_path / "b.bundle", {}, manifest=manifest,
                         extra=[member("osv/npm.zip", bytes(changed))])  # fmt: skip
    refused(tmp_path, bundle, "SHA-256 differs")


def test_size_that_differs_from_the_manifest(tmp_path: Path, archive_bytes: bytes) -> None:
    manifest = {
        "format": 1, "created": "2026-12-01T00:00:00Z",
        "files": [{"name": "osv/npm.zip", "size": 10,
                   "sha256": hashlib.sha256(archive_bytes).hexdigest()}],
    }  # fmt: skip
    bundle = make_bundle(tmp_path / "b.bundle", {}, manifest=manifest,
                         extra=[member("osv/npm.zip", archive_bytes)])  # fmt: skip
    refused(tmp_path, bundle, "size differs")


def test_missing_and_repeated_members(tmp_path: Path, archive_bytes: bytes) -> None:
    manifest = {
        "format": 1, "created": "2026-12-01T00:00:00Z",
        "files": [{"name": "osv/npm.zip", "size": len(archive_bytes),
                   "sha256": hashlib.sha256(archive_bytes).hexdigest()}],
    }  # fmt: skip
    missing = make_bundle(tmp_path / "missing.bundle", {}, manifest=manifest)
    refused(tmp_path, missing, "missing from the bundle")
    twice = make_bundle(tmp_path / "twice.bundle", {"osv/npm.zip": archive_bytes},
                        extra=[member("osv/npm.zip", archive_bytes)])  # fmt: skip
    refused(tmp_path, twice, "does not belong")
    second_manifest = make_bundle(tmp_path / "m.bundle", {"osv/npm.zip": archive_bytes},
                                  extra=[member("manifest.json", b"{}")])  # fmt: skip
    refused(tmp_path, second_manifest, "does not belong")


def test_member_over_the_size_limit(tmp_path: Path, archive_bytes: bytes) -> None:
    bundle = make_bundle(tmp_path / "b.bundle", {"osv/npm.zip": archive_bytes})
    config = config_for(tmp_path / "offline", max_download_bytes=50)
    with pytest.raises(BundleError, match="over the limit"):
        import_bundle(config, bundle)


@pytest.mark.parametrize(
    "manifest",
    [
        [],
        {"format": 2, "created": "2026-12-01T00:00:00Z", "files": []},
        {"format": 1, "created": "2026-12-01T00:00:00Z", "files": []},
        {"format": 1, "created": "yesterday", "files": [{}]},
        {"format": 1, "created": "2026-12-01T00:00:00Z", "files": ["osv/npm.zip"]},
        {"format": 1, "created": "2026-12-01T00:00:00Z",
         "files": [{"name": "osv/npm.zip", "size": -1, "sha256": "0" * 64}]},
        {"format": 1, "created": "2026-12-01T00:00:00Z",
         "files": [{"name": "osv/npm.zip", "size": True, "sha256": "0" * 64}]},
        {"format": 1, "created": "2026-12-01T00:00:00Z",
         "files": [{"name": "osv/npm.zip", "size": 1, "sha256": "xyz"}]},
        {"format": 1, "created": "2026-12-01T00:00:00Z",
         "files": [{"name": "kev.json", "size": 1, "sha256": "0" * 64}] * 2},
    ],
)  # fmt: skip
def test_bad_manifests(tmp_path: Path, manifest: Any) -> None:
    bundle = make_bundle(tmp_path / "b.bundle", {}, manifest=manifest)
    with pytest.raises(BundleError):
        import_bundle(config_for(tmp_path / "offline"), bundle)


def test_files_that_are_no_bundles(tmp_path: Path, archive_bytes: bytes) -> None:
    config = config_for(tmp_path / "offline")
    plain = tmp_path / "plain"
    plain.write_bytes(b"hello" * 1000)
    with pytest.raises(BundleError, match="not a readable bundle"):
        import_bundle(config, plain)
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    with pytest.raises(BundleError):
        import_bundle(config, empty)
    with pytest.raises(BundleError):
        import_bundle(config, tmp_path / "missing")
    # compressed archives are not read: no decompression of untrusted data
    packed = make_bundle(tmp_path / "packed.bundle", {"osv/npm.zip": archive_bytes}, mode="w:gz")
    with pytest.raises(BundleError, match="not a readable bundle"):
        import_bundle(config, packed)
    wrong_start = tmp_path / "wrong.bundle"
    with tarfile.open(wrong_start, "w") as archive:
        info, content = member("osv/npm.zip", archive_bytes)
        archive.addfile(info, io.BytesIO(content))
    with pytest.raises(BundleError, match=r"does not start with manifest\.json"):
        import_bundle(config, wrong_start)
    big = tmp_path / "big.bundle"
    with tarfile.open(big, "w") as archive:
        info, content = member("manifest.json", b" " * (2 * 1024 * 1024))
        archive.addfile(info, io.BytesIO(content))
    with pytest.raises(BundleError, match="manifest is too large"):
        import_bundle(config, big)


def test_truncated_bundle(bundle: Path, tmp_path: Path) -> None:
    cut = tmp_path / "cut.bundle"
    cut.write_bytes(bundle.read_bytes()[:3000])
    with pytest.raises(BundleError):
        import_bundle(config_for(tmp_path / "offline"), cut)


def test_hostile_archive_inside_a_valid_bundle(tmp_path: Path) -> None:
    """The digest of the manifest matches, but the archive inside is not usable."""
    bundle = make_bundle(tmp_path / "b.bundle", {"osv/npm.zip": b"PK\x03\x04 not really a zip"})
    config = config_for(tmp_path / "offline")
    with pytest.raises(Exception, match="not a zip archive"):
        import_bundle(config, bundle)
    mirror = Mirror(config.mirror_path, readonly=True)
    assert not mirror.sources()["npm"].loaded
    mirror.close()
    assert not list(config.work_dir.iterdir())
