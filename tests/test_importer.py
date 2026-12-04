"""Loading archives: hostile input, atomic replacement and incremental changes."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest

from advisories.engine import PackageQuery, match_package
from advisories.importer import (
    ArchiveError,
    ArchiveLimits,
    apply_changes,
    import_archive,
    iter_archive,
    parse_record,
)
from advisories.index import build_group
from advisories.store import Mirror, MirrorError
from helpers import write_archive


def record(vuln_id: str, name: str = "pkg", fixed: str = "2.0.0", **extra: Any) -> dict[str, Any]:
    return {
        "id": vuln_id,
        "modified": extra.pop("modified", "2026-11-01T00:00:00Z"),
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": name},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": fixed}]}],
            }
        ],
        **extra,
    }


def ids(mirror: Mirror, name: str = "pkg", version: str = "1.0.0") -> list[str]:
    with mirror.view() as view:
        return [hit.vuln_id for hit in match_package(view, PackageQuery("npm", name, version))]


@pytest.fixture
def mirror(tmp_path: Path) -> Any:
    mirror = Mirror(tmp_path / "mirror.db")
    mirror.ensure_sources(["npm"])
    yield mirror
    mirror.close()


def load(mirror: Mirror, tmp_path: Path, records: list[dict[str, Any]], **options: Any) -> Any:
    archive = write_archive(tmp_path / "in" / "all.zip", records)
    return import_archive(mirror, "npm", archive, work_dir=tmp_path / "tmp", **options)


def test_import_and_query(mirror: Mirror, tmp_path: Path) -> None:
    result = load(
        mirror, tmp_path, [record("A-1"), record("A-2", fixed="0.5.0"), record("B-1", "other")]
    )
    assert (result.records, result.groups, result.skipped) == (3, 2, 0)
    assert ids(mirror) == ["A-1"]
    source = mirror.sources()["npm"]
    assert (source.records, source.groups, source.ecosystems) == (3, 2, ("npm",))
    assert source.updated is not None
    assert not list((tmp_path / "tmp").iterdir())


def test_record_is_stored_unchanged(mirror: Mirror, tmp_path: Path) -> None:
    original = record("A-1", summary="Ünïcödé", database_specific={"x": [1, 2.5, None]})
    load(mirror, tmp_path, [original])
    with mirror.view() as view:
        assert view.record("A-1") == json.dumps(original).encode()


def test_unusable_records_are_skipped_not_fatal(mirror: Mirror, tmp_path: Path) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
        out.writestr("A-1.json", json.dumps(record("A-1")))
        out.writestr("broken.json", "{not json")
        out.writestr("list.json", "[1, 2]")
        out.writestr("no-id.json", json.dumps({"modified": "2026-01-01T00:00:00Z"}))
        out.writestr("bad-time.json", json.dumps({"id": "X", "modified": "yesterday"}))
        out.writestr("deep.json", "[" * 100000 + "]" * 100000)
        out.writestr("README.txt", "not a record")
        out.writestr(
            "odd-affected.json", json.dumps({**record("A-3"), "affected": ["x", {"package": 5}]})
        )
    result = import_archive(mirror, "npm", archive, work_dir=tmp_path / "tmp")
    assert (result.records, result.skipped) == (2, 5)
    assert ids(mirror) == ["A-1"]


def test_records_of_other_ecosystems_are_stored_but_not_indexed_here(
    mirror: Mirror, tmp_path: Path
) -> None:
    mixed = record("A-1")
    mixed["affected"].append(
        {"package": {"ecosystem": "PyPI", "name": "pkg"}, "versions": ["1.0.0"]}
    )
    load(mirror, tmp_path, [mixed])
    assert mirror.sources()["npm"].ecosystems == ("npm",)


def test_withdrawn_records_do_not_match(mirror: Mirror, tmp_path: Path) -> None:
    load(mirror, tmp_path, [record("A-1", withdrawn="2026-11-02T00:00:00Z"), record("A-2")])
    assert ids(mirror) == ["A-2"]
    with mirror.view() as view:
        assert view.record("A-1") is not None


# --- hostile archives ---


def test_member_names_are_never_used_as_paths(mirror: Mirror, tmp_path: Path) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr("../../escape.json", json.dumps(record("A-1")))
        out.writestr("/abs/olute.json", json.dumps(record("A-2")))
    before = sorted(p.name for p in tmp_path.parent.iterdir())
    import_archive(mirror, "npm", archive, work_dir=tmp_path / "tmp")
    assert ids(mirror) == ["A-1", "A-2"]
    assert sorted(p.name for p in tmp_path.parent.iterdir()) == before
    assert not list(tmp_path.rglob("escape.json"))


def test_not_an_archive(mirror: Mirror, tmp_path: Path) -> None:
    path = tmp_path / "all.zip"
    path.write_bytes(b"<html>Service unavailable</html>")
    with pytest.raises(ArchiveError):
        import_archive(mirror, "npm", path, work_dir=tmp_path / "tmp")
    assert not mirror.sources()["npm"].loaded


def test_member_larger_than_the_limit(tmp_path: Path) -> None:
    archive = write_archive(tmp_path / "all.zip", [record("A-1", summary="x" * 5000)])
    with pytest.raises(ArchiveError, match="larger than the member limit"):
        list(iter_archive(archive, ArchiveLimits(max_member_bytes=1000)))


def test_total_size_limit(tmp_path: Path) -> None:
    archive = write_archive(
        tmp_path / "all.zip", [record(f"A-{n}", summary="x" * 500) for n in range(10)]
    )
    with pytest.raises(ArchiveError, match="total limit"):
        list(iter_archive(archive, ArchiveLimits(max_total_bytes=3000)))


def test_member_count_limit(tmp_path: Path) -> None:
    archive = write_archive(tmp_path / "all.zip", [record(f"A-{n}") for n in range(10)])
    with pytest.raises(ArchiveError, match="more members"):
        list(iter_archive(archive, ArchiveLimits(max_members=5)))


def _patch_directory(path: Path, offset: int, fmt: str, value: int) -> None:
    """Overwrite a field of the first central directory entry."""
    data = bytearray(path.read_bytes())
    start = data.index(b"PK\x01\x02")
    struct.pack_into(fmt, data, start + offset, value)
    path.write_bytes(bytes(data))


def test_member_that_inflates_beyond_its_declared_size(tmp_path: Path) -> None:
    """A zip bomb: the directory claims a small size, the data inflates to much more."""
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
        out.writestr("A-1.json", b" " * 5_000_000)
    _patch_directory(archive, 24, "<I", 100)  # uncompressed size
    with pytest.raises(ArchiveError, match="declared size"):
        list(iter_archive(archive, ArchiveLimits()))


def test_member_with_wrong_checksum(tmp_path: Path) -> None:
    archive = write_archive(tmp_path / "all.zip", [record("A-1")])
    _patch_directory(archive, 16, "<I", 12345)  # CRC-32
    with pytest.raises(ArchiveError, match="checksum"):
        list(iter_archive(archive, ArchiveLimits()))


def test_encrypted_member(tmp_path: Path) -> None:
    archive = write_archive(tmp_path / "all.zip", [record("A-1")])
    _patch_directory(archive, 8, "<H", 0x1)  # general purpose flags
    with pytest.raises(ArchiveError, match="encrypted"):
        list(iter_archive(archive, ArchiveLimits()))


def test_unsupported_compression(tmp_path: Path) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_BZIP2) as out:
        out.writestr("A-1.json", json.dumps(record("A-1")))
    with pytest.raises(ArchiveError, match="unsupported compression"):
        list(iter_archive(archive, ArchiveLimits()))


def test_truncated_archive(tmp_path: Path) -> None:
    archive = write_archive(tmp_path / "all.zip", [record(f"A-{n}") for n in range(50)])
    archive.write_bytes(archive.read_bytes()[:-200])
    with pytest.raises(ArchiveError):
        list(iter_archive(archive, ArchiveLimits()))


def test_stored_members_are_read(mirror: Mirror, tmp_path: Path) -> None:
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as out:
        out.writestr("A-1.json", json.dumps(record("A-1")))
    import_archive(mirror, "npm", archive, work_dir=tmp_path / "tmp")
    with mirror.view() as view:
        assert view.record("A-1") == json.dumps(record("A-1")).encode()


# --- atomic replacement ---


def test_failed_load_keeps_the_previous_data(mirror: Mirror, tmp_path: Path) -> None:
    load(mirror, tmp_path, [record("A-1")])
    before = mirror.sources()["npm"]
    broken = write_archive(tmp_path / "broken.zip", [record(f"B-{n}") for n in range(3000)])
    data = bytearray(broken.read_bytes())
    position = data.rindex(b"PK\x01\x02")
    struct.pack_into("<I", data, position + 16, 1)  # break the checksum of the last member
    broken.write_bytes(bytes(data))
    with pytest.raises(ArchiveError):
        import_archive(mirror, "npm", broken, work_dir=tmp_path / "tmp")
    after = mirror.sources()["npm"]
    assert (after.generation, after.records, after.updated) == (
        before.generation, before.records, before.updated,
    )  # fmt: skip
    assert ids(mirror) == ["A-1"]
    tables = [
        row[0] for row in mirror.writer.execute("SELECT name FROM sqlite_master WHERE type='table'")
    ]
    assert sorted(t for t in tables if t[0] in "vg" and t[1].isdigit()) == [
        before.group_table, before.record_table,
    ]  # fmt: skip


def test_reader_keeps_its_view_while_a_load_replaces_the_data(
    mirror: Mirror, tmp_path: Path
) -> None:
    load(mirror, tmp_path, [record("A-1")])
    with mirror.view() as view:
        query = PackageQuery("npm", "pkg", "1.0.0")
        assert [hit.vuln_id for hit in match_package(view, query)] == ["A-1"]
        load(mirror, tmp_path, [record("C-1"), record("C-2")])
        # still the state the read began with, records included
        assert [hit.vuln_id for hit in match_package(view, query)] == ["A-1"]
        assert view.record("A-1") is not None
    assert ids(mirror) == ["C-1", "C-2"]
    with mirror.view() as view:
        assert view.record("A-1") is None


def test_time_of_bundled_data_is_kept(mirror: Mirror, tmp_path: Path) -> None:
    load(mirror, tmp_path, [record("A-1")], as_of="2026-10-01T00:00:00Z")
    source = mirror.sources()["npm"]
    assert source.updated == source.full_load == "2026-10-01T00:00:00Z"


# --- incremental changes ---


def test_apply_changes(mirror: Mirror, tmp_path: Path) -> None:
    load(mirror, tmp_path, [record("A-1"), record("A-2"), record("B-1", "other")])
    changed = apply_changes(
        mirror,
        "npm",
        {
            "A-1": json.dumps(
                record("A-1", fixed="0.9.0", modified="2026-11-05T00:00:00Z")
            ).encode(),
            "A-2": None,
            "A-3": json.dumps(record("A-3", modified="2026-11-06T00:00:00.5Z")).encode(),
            "B-1": json.dumps(record("B-1", "moved", modified="2026-11-04T00:00:00Z")).encode(),
            "GONE-9": None,
            "BAD-1": b"{not json",
        },
    )
    assert changed == 4
    assert ids(mirror) == ["A-3"]
    assert ids(mirror, version="0.8.0") == ["A-1", "A-3"]
    assert ids(mirror, "other") == []
    assert ids(mirror, "moved") == ["B-1"]
    source = mirror.sources()["npm"]
    assert (source.records, source.groups) == (3, 2)
    assert source.watermark == 1793923200_500_000_000
    with mirror.view() as view:
        assert view.record("A-2") is None


def test_apply_changes_is_all_or_nothing(
    mirror: Mirror, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    load(mirror, tmp_path, [record("A-1")])
    calls = 0
    real = build_group

    def failing(*arguments: Any) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("disk full")
        return real(*arguments)

    monkeypatch.setattr("advisories.importer.build_group", failing)
    changes = {
        "A-1": None,
        "N-1": json.dumps(record("N-1", "one")).encode(),
        "N-2": json.dumps(record("N-2", "two")).encode(),
    }
    with pytest.raises(RuntimeError):
        apply_changes(mirror, "npm", changes)
    assert ids(mirror) == ["A-1"]
    assert ids(mirror, "one") == []


def test_apply_changes_needs_loaded_data(mirror: Mirror) -> None:
    with pytest.raises(ValueError, match="no data"):
        apply_changes(mirror, "npm", {"A-1": None})


def test_parse_record_limits() -> None:
    assert parse_record("npm", json.dumps(record("A" * 300)).encode()) is None
    parsed = parse_record("npm", json.dumps(record("A-1", name="")).encode())
    assert parsed is not None
    assert parsed.entries == {}


# --- the newest publication day per ecosystem ---


def published(vuln_id: str, day: str | None, ecosystem: str = "npm", **extra: Any) -> bytes:
    entry = record(vuln_id, **extra)
    entry["affected"][0]["package"]["ecosystem"] = ecosystem
    if day is not None:
        entry["published"] = f"{day}T12:00:00Z"
    return json.dumps(entry).encode()


def load_published(mirror: Mirror, tmp_path: Path, *records: bytes) -> None:
    load(mirror, tmp_path, [json.loads(entry) for entry in records])


def test_load_records_the_newest_publication_day(mirror: Mirror, tmp_path: Path) -> None:
    assert mirror.newest("npm") is None  # nothing loaded yet
    load_published(
        mirror,
        tmp_path,
        published("A-1", "2025-01-01"),
        published("A-2", "2026-03-03"),
        published("A-3", "2026-02-02"),
        published("A-4", "2026-11-11", withdrawn="2026-11-12T00:00:00Z"),
        published("A-5", None),
        published("A-6", "2026-10-10", ecosystem="PyPI"),  # not a package of this source
    )
    assert mirror.newest("npm") == {"npm": "2026-03-03"}
    with mirror.view() as view:
        assert view.newest(view.sources["npm"]) == {"npm": "2026-03-03"}


@pytest.mark.parametrize(
    "value",
    ["2999-01-01T00:00:00Z", "yesterday", "2026-13-40T00:00:00Z", "", 20260101, None, "2026-01-01"],
)
def test_unusable_publication_times_are_not_counted(
    mirror: Mirror, tmp_path: Path, value: Any
) -> None:
    good, bad = record("A-1", published="2026-01-01T00:00:00Z"), record("A-2", published=value)
    load(mirror, tmp_path, [good, bad])
    assert mirror.newest("npm") == {"npm": "2026-01-01"}
    assert ids(mirror) == ["A-1", "A-2"]  # the record itself is used


def test_a_day_after_tomorrow_is_a_mistake(
    mirror: Mirror, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("advisories.importer.tomorrow", lambda: "2026-06-02")
    load_published(mirror, tmp_path, published("A-1", "2026-06-02"), published("A-2", "2026-06-03"))
    assert mirror.newest("npm") == {"npm": "2026-06-02"}


def test_changes_raise_the_day_and_never_lower_it(mirror: Mirror, tmp_path: Path) -> None:
    load_published(mirror, tmp_path, published("A-1", "2026-03-03"))
    apply_changes(mirror, "npm", {"A-2": published("A-2", "2026-01-01")})
    assert mirror.newest("npm") == {"npm": "2026-03-03"}
    apply_changes(
        mirror,
        "npm",
        {
            "A-3": published("A-3", "2026-04-04"),
            "A-4": published("A-4", "2026-09-09", withdrawn="2026-09-10T00:00:00Z"),
        },
    )
    assert mirror.newest("npm") == {"npm": "2026-04-04"}
    # A removed record does not take the day back; the next full load does.
    apply_changes(mirror, "npm", {"A-3": None})
    assert mirror.newest("npm") == {"npm": "2026-04-04"}
    load_published(mirror, tmp_path, published("A-1", "2026-03-03"))
    assert mirror.newest("npm") == {"npm": "2026-03-03"}


def test_changes_are_all_or_nothing_for_the_day_too(
    mirror: Mirror, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    load_published(mirror, tmp_path, published("A-1", "2026-03-03"))

    def failing(*arguments: Any) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(mirror, "add_newest", failing)
    with pytest.raises(RuntimeError):
        apply_changes(mirror, "npm", {"A-2": published("A-2", "2026-04-04")})
    assert ids(mirror) == ["A-1"]
    assert mirror.newest("npm") == {"npm": "2026-03-03"}


def test_days_of_another_generation_are_not_used(mirror: Mirror, tmp_path: Path) -> None:
    # A file that version 0.1.0 wrote to after this version: its loads do not record the day.
    load_published(mirror, tmp_path, published("A-1", "2026-03-03"))
    mirror.writer.execute("UPDATE sources SET generation = generation + 1")
    assert mirror.newest("npm") is None


def test_removed_source_takes_its_days_along(mirror: Mirror, tmp_path: Path) -> None:
    load_published(mirror, tmp_path, published("A-1", "2026-03-03"))
    mirror.remove_source("npm")
    assert mirror.writer.execute("SELECT key FROM meta").fetchall() == [("schema",)]


# --- the mirror file ---


def test_schema_of_another_version_is_refused(tmp_path: Path) -> None:
    mirror = Mirror(tmp_path / "mirror.db")
    mirror.writer.execute("UPDATE meta SET value = '999' WHERE key = 'schema'")
    mirror.close()
    with pytest.raises(MirrorError, match="schema"):
        Mirror(tmp_path / "mirror.db")


def test_read_only_mirror(tmp_path: Path, mirror: Mirror) -> None:
    load(mirror, tmp_path, [record("A-1")])
    reader = Mirror(tmp_path / "mirror.db", readonly=True)
    assert ids(reader) == ["A-1"]
    with pytest.raises(MirrorError):
        reader.ensure_sources(["PyPI"])
    reader.close()
    with pytest.raises(MirrorError):
        Mirror(tmp_path / "missing.db", readonly=True)


def test_removed_source_frees_its_tables(mirror: Mirror, tmp_path: Path) -> None:
    load(mirror, tmp_path, [record("A-1")])
    mirror.remove_source("npm")
    assert mirror.sources() == {}
    tables = [
        row[0] for row in mirror.writer.execute("SELECT name FROM sqlite_master WHERE type='table'")
    ]
    assert not [t for t in tables if t[0] in "vg" and t[1].isdigit()]
