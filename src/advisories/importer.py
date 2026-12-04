"""Loading OSV data into the mirror: whole archives and single changed records.

Archives are untrusted input. Nothing is ever extracted to the file system;
members are read into memory one at a time, with limits on their size, their
number and the total, and their checksums are verified.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import struct
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import Any, BinaryIO

from advisories.ecosystems import base_of, match_name
from advisories.index import Entry, build_group, decode_group, entry_from_affected
from advisories.progress import Step
from advisories.store import Generation, Mirror, deflate, inflate, merge_newest
from advisories.summary import summarize
from advisories.timeutil import day_of, now_iso, to_ns, tomorrow
from advisories.versions import Ordering, ordering_for

log = logging.getLogger("advisories.import")

_LOCAL_HEADER = struct.Struct("<4s22xHH")
_MAX_ID_LENGTH = 256


class ArchiveError(Exception):
    """The archive is damaged, hostile or larger than the limits allow."""


@dataclass(frozen=True)
class ArchiveLimits:
    max_member_bytes: int = 256 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024 * 1024
    max_members: int = 5_000_000


@dataclass(frozen=True)
class ImportResult:
    records: int
    groups: int
    skipped: int
    watermark: int


def read_member(
    handle: BinaryIO, info: zipfile.ZipInfo, limits: ArchiveLimits
) -> tuple[bytes, bytes]:
    """One archive member as (raw deflate stream, content), verified against the directory."""
    if info.flag_bits & 0x1:
        raise ArchiveError(f"{info.filename!r} is encrypted")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ArchiveError(f"{info.filename!r} uses an unsupported compression method")
    if info.file_size > limits.max_member_bytes or info.compress_size > limits.max_member_bytes:
        raise ArchiveError(f"{info.filename!r} is larger than the member limit")
    handle.seek(info.header_offset)
    header = handle.read(_LOCAL_HEADER.size)
    if len(header) != _LOCAL_HEADER.size:
        raise ArchiveError(f"{info.filename!r} has a truncated header")
    signature, name_length, extra_length = _LOCAL_HEADER.unpack(header)
    if signature != b"PK\x03\x04":
        raise ArchiveError(f"{info.filename!r} has no local header")
    handle.seek(name_length + extra_length, 1)
    packed = handle.read(info.compress_size)
    if len(packed) != info.compress_size:
        raise ArchiveError(f"{info.filename!r} is truncated")
    if info.compress_type == zipfile.ZIP_STORED:
        content, packed = packed, deflate(packed)
    else:
        inflater = zlib.decompressobj(-15)
        try:
            # One byte more than declared is enough to notice a lying directory.
            content = inflater.decompress(packed, info.file_size + 1)
        except zlib.error as error:
            raise ArchiveError(f"{info.filename!r} is not valid deflate data") from error
        if len(content) != info.file_size or inflater.unconsumed_tail or not inflater.eof:
            raise ArchiveError(f"{info.filename!r} does not have its declared size")
    if zlib.crc32(content) != info.CRC:
        raise ArchiveError(f"{info.filename!r} fails its checksum")
    return packed, content


def _count_members(path: Path) -> int:
    """The number of records in the archive, for progress figures only."""
    try:
        with zipfile.ZipFile(path) as archive:
            return sum(1 for name in archive.namelist() if name.endswith(".json"))
    except (zipfile.BadZipFile, OSError):
        return 0


def iter_archive(path: Path, limits: ArchiveLimits) -> Iterator[tuple[str, bytes, bytes]]:
    """Yield (member name, raw deflate stream, content) of every ``.json`` member."""
    with path.open("rb") as handle:
        try:
            archive = zipfile.ZipFile(handle)
        except (zipfile.BadZipFile, OSError) as error:
            raise ArchiveError(f"not a zip archive: {error}") from error
        members = archive.infolist()
        if len(members) > limits.max_members:
            raise ArchiveError("the archive has more members than the limit allows")
        total = 0
        for info in members:
            if info.is_dir() or not info.filename.endswith(".json"):
                continue
            total += info.file_size
            if total > limits.max_total_bytes:
                raise ArchiveError("the archive is larger than the total limit")
            packed, content = read_member(handle, info, limits)
            yield info.filename, packed, content


@dataclass(frozen=True)
class Parsed:
    vuln_id: str
    modified: str
    modified_ns: int
    withdrawn: bool
    summary: str
    # (ecosystem, match name) -> entries; empty for a withdrawn record
    entries: dict[tuple[str, str], list[Entry]]
    # the record's ``published`` time, if it has a usable one
    published: str | None = None

    def ecosystems(self) -> set[str]:
        return {ecosystem for ecosystem, _ in self.entries}


def parse_record(source: str, content: bytes) -> Parsed | None:
    """Read one OSV record; None if it is not usable."""
    try:
        record = json.loads(content)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict):
        return None
    vuln_id, modified = record.get("id"), record.get("modified")
    if not isinstance(vuln_id, str) or not 0 < len(vuln_id) <= _MAX_ID_LENGTH:
        return None
    if not isinstance(modified, str):
        return None
    try:
        modified_ns = to_ns(modified)
    except ValueError:
        return None
    withdrawn = bool(record.get("withdrawn"))
    entries: dict[tuple[str, str], list[Entry]] = {}
    affected_list = record.get("affected")
    if not withdrawn and isinstance(affected_list, list):
        for affected in affected_list:
            package = affected.get("package") if isinstance(affected, dict) else None
            if not isinstance(package, dict):
                continue
            ecosystem, name = package.get("ecosystem"), package.get("name")
            if not isinstance(ecosystem, str) or not isinstance(name, str) or not name:
                continue
            # A record is filed under every ecosystem it affects; each source
            # indexes only its own packages.
            if base_of(ecosystem) != source:
                continue
            key = (ecosystem, match_name(source, name))
            entries.setdefault(key, []).append(entry_from_affected(vuln_id, affected))
    summary = json.dumps(summarize(record), separators=(",", ":"), ensure_ascii=False)
    published = record.get("published")
    return Parsed(
        vuln_id, modified, modified_ns, withdrawn, summary, entries,
        published if isinstance(published, str) else None,
    )  # fmt: skip


def _pack_entry(entry: Entry) -> bytes:
    return zlib.compress(
        json.dumps([entry.vuln_id, entry.ranges, entry.versions], separators=(",", ":")).encode(),
        1,
    )


def _unpack_entry(blob: bytes) -> Entry:
    vuln_id, ranges, versions = json.loads(zlib.decompress(blob))
    return Entry(
        vuln_id, [[(kind, value) for kind, value in events] for events in ranges], versions
    )


class _Stage:
    """Affected entries on their way into groups, kept on disk to bound memory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.unlink(missing_ok=True)
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=OFF")
        self.db.execute("PRAGMA synchronous=OFF")
        self.db.execute("PRAGMA cache_size=-65536")
        self.db.execute(
            "CREATE TABLE stage (eco TEXT, name TEXT, seq INTEGER, entry BLOB, "
            "PRIMARY KEY (eco, name, seq)) WITHOUT ROWID"
        )
        self.db.execute("BEGIN")
        self._seq = 0

    def add(self, key: tuple[str, str], entry: Entry) -> None:
        self._seq += 1
        self.db.execute(
            "INSERT INTO stage VALUES (?, ?, ?, ?)", (key[0], key[1], self._seq, _pack_entry(entry))
        )
        if self._seq % 20000 == 0:
            self.db.execute("COMMIT")
            self.db.execute("BEGIN")

    def groups(self) -> Iterator[tuple[tuple[str, str], list[Entry]]]:
        self.db.execute("COMMIT")
        rows = self.db.execute("SELECT eco, name, entry FROM stage ORDER BY eco, name, seq")
        for key, members in groupby(rows, key=lambda row: (row[0], row[1])):
            yield key, [_unpack_entry(row[2]) for row in members]

    def close(self) -> None:
        self.db.close()
        self.path.unlink(missing_ok=True)


def _ordering(source: str) -> Ordering:
    ordering = ordering_for(source)
    if ordering is None:
        raise ValueError(f"ecosystem {source!r} cannot be mirrored: no version ordering")
    return ordering


def import_archive(
    mirror: Mirror,
    source: str,
    archive: Path,
    *,
    work_dir: Path,
    object_version: str | None = None,
    limits: ArchiveLimits | None = None,
    as_of: str | None = None,
    on_progress: Callable[[str, str | None], Step] | None = None,
) -> ImportResult:
    """Load a per-ecosystem OSV archive as a new generation and publish it.

    ``on_progress`` is told which phase begins (``import``, then ``index``) and
    returns the function that takes the number of records done and their total.
    """
    ordering = _ordering(source)
    limits = limits or ArchiveLimits()
    step = on_progress("import", "records") if on_progress is not None else None
    total = _count_members(archive) if step is not None else 0
    done = 0
    work_dir.mkdir(parents=True, exist_ok=True)
    generation = mirror.begin_generation(source)
    stage = _Stage(work_dir / f"stage-{generation.source.id}.db")
    skipped = 0
    watermark = 0
    latest = tomorrow()  # a publication day after that is a mistake in the record
    try:
        batch: list[tuple[str, str, int, str, bytes]] = []
        size = 0
        for name, packed, content in iter_archive(archive, limits):
            done += 1
            if step is not None:
                step(done, max(total, done))
            parsed = parse_record(source, content)
            if parsed is None:
                skipped += 1
                log.warning("skipped unreadable record", extra={"source": source, "member": name})
                continue
            watermark = max(watermark, parsed.modified_ns)
            batch.append(
                (parsed.vuln_id, parsed.modified, int(parsed.withdrawn), parsed.summary, packed)
            )
            size += len(packed)
            for key, entries in parsed.entries.items():
                for entry in entries:
                    stage.add(key, entry)
            merge_newest(
                generation.newest, parsed.ecosystems(), day_of(parsed.published, latest=latest)
            )
            if len(batch) >= 2000 or size >= 32 * 1024 * 1024:
                generation.add_records(batch)
                batch, size = [], 0
        if batch:
            generation.add_records(batch)
        if on_progress is not None:
            on_progress("index", None)
        _write_groups(generation, ordering, stage)
        generation.publish(watermark=watermark, object_version=object_version, as_of=as_of)
    except BaseException:
        stage.close()
        generation.abort()
        raise
    stage.close()
    return ImportResult(generation.records, generation.groups, skipped, watermark)


def _write_groups(generation: Generation, ordering: Ordering, stage: _Stage) -> None:
    rows: list[tuple[str, str, bytes]] = []
    size = 0
    for (ecosystem, name), entries in stage.groups():
        blob = build_group(ordering, entries)
        rows.append((name, ecosystem, blob))
        size += len(blob)
        if len(rows) >= 2000 or size >= 16 * 1024 * 1024:
            generation.add_groups(rows)
            rows, size = [], 0
    if rows:
        generation.add_groups(rows)


def apply_changes(mirror: Mirror, source: str, changes: dict[str, bytes | None]) -> int:
    """Apply changed records (id -> JSON, or None for a removed record) to the live data.

    Everything happens in one transaction, so readers see all of it or none.
    Returns the number of records written or removed.
    """
    ordering = _ordering(source)
    live = mirror.source(source)
    if not live.loaded:
        raise ValueError(f"{source!r} has no data to update")
    records, groups = live.record_table, live.group_table
    db = mirror.writer
    db.execute("BEGIN IMMEDIATE")
    try:
        touched: dict[tuple[str, str], list[Entry]] = {}
        changed_ids: set[str] = set()
        newest: dict[str, str] = {}
        latest = tomorrow()
        watermark = live.watermark
        applied = 0
        for vuln_id, content in changes.items():
            old = db.execute(f"SELECT data FROM {records} WHERE id = ?", (vuln_id,)).fetchone()
            if old is not None:
                before = parse_record(source, inflate(old[0]))
                for key in before.entries if before else {}:
                    touched.setdefault(key, [])
            parsed: Any = parse_record(source, content) if content is not None else None
            if parsed is None or parsed.vuln_id != vuln_id:
                if content is not None:
                    log.warning("skipped unreadable record", extra={"source": source})
                    continue
                if old is not None:
                    db.execute(f"DELETE FROM {records} WHERE id = ?", (vuln_id,))
                    changed_ids.add(vuln_id)
                    applied += 1
                continue
            assert content is not None
            changed_ids.add(vuln_id)
            watermark = max(watermark, parsed.modified_ns)
            db.execute(
                f"INSERT OR REPLACE INTO {records} VALUES (?, ?, ?, ?, ?)",
                (vuln_id, parsed.modified, int(parsed.withdrawn), parsed.summary, deflate(content)),
            )
            applied += 1
            for key, entries in parsed.entries.items():
                touched.setdefault(key, []).extend(entries)
            merge_newest(newest, parsed.ecosystems(), day_of(parsed.published, latest=latest))
        ecosystems = set(live.ecosystems)
        for (ecosystem, name), added in touched.items():
            row = db.execute(
                f"SELECT data FROM {groups} WHERE name = ? AND eco = ?",
                (name, ecosystem),
            ).fetchone()
            kept = [e for e in decode_group(row[0]) if e.vuln_id not in changed_ids] if row else []
            merged = kept + added
            if merged:
                db.execute(
                    f"INSERT OR REPLACE INTO {groups} VALUES (?, ?, ?)",
                    (name, ecosystem, build_group(ordering, merged)),
                )
                ecosystems.add(ecosystem)
            elif row:
                db.execute(
                    f"DELETE FROM {groups} WHERE name = ? AND eco = ?",
                    (name, ecosystem),
                )
        moment = now_iso()
        db.execute(
            "UPDATE sources SET updated = ?, attempted = ?, error = NULL, watermark = ?, "
            f"records = (SELECT count(*) FROM {records}), "
            f"groups = (SELECT count(*) FROM {groups}), ecosystems = ? WHERE id = ?",
            (moment, moment, watermark, json.dumps(sorted(ecosystems)), live.id),
        )
        if newest:
            mirror.add_newest(live, newest)
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    return applied
