"""The mirror: one SQLite file with the OSV records, the match index, KEV and EPSS.

Every mirrored ecosystem ("source") has its own pair of tables per generation:
``v<source>_<generation>`` with the records and ``g<source>_<generation>`` with
the match groups. A full reload writes a new generation next to the live one
and publishes it by updating one row of ``sources``; readers work inside a
read transaction and therefore see either the old or the new generation, never
a mixture. Small updates change the live tables inside one transaction.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from advisories.ecosystems import query_selects
from advisories.timeutil import is_day, now_iso

SCHEMA_VERSION = 1
_GENERATION_TABLE = re.compile(r"[vg](\d+)_(\d+)\Z")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL DEFAULT 0,
    updated TEXT,            -- last successful refresh (data confirmed current)
    full_load TEXT,          -- last full load from the archive
    watermark INTEGER NOT NULL DEFAULT 0,  -- newest record timestamp seen, in ns
    object_version TEXT,     -- version of the archive the full load used
    records INTEGER NOT NULL DEFAULT 0,
    groups INTEGER NOT NULL DEFAULT 0,
    ecosystems TEXT NOT NULL DEFAULT '[]',
    attempted TEXT,          -- last refresh attempt
    error TEXT               -- why the last attempt failed, if it did
);
CREATE TABLE IF NOT EXISTS feeds (
    name TEXT PRIMARY KEY,
    updated TEXT,
    data_date TEXT,
    validator TEXT,
    records INTEGER NOT NULL DEFAULT 0,
    attempted TEXT,
    error TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kev (
    cve TEXT PRIMARY KEY,
    date_added TEXT,
    due_date TEXT,
    ransomware INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS epss (
    cve TEXT PRIMARY KEY,
    score REAL NOT NULL,
    percentile REAL NOT NULL
) WITHOUT ROWID;
"""


class MirrorError(Exception):
    """The mirror file cannot be used."""


@dataclass(frozen=True)
class Source:
    id: int
    name: str
    generation: int
    updated: str | None
    full_load: str | None
    watermark: int
    object_version: str | None
    records: int
    groups: int
    ecosystems: tuple[str, ...]
    attempted: str | None
    error: str | None

    @property
    def loaded(self) -> bool:
        return self.generation > 0

    @property
    def record_table(self) -> str:
        return f"v{self.id}_{self.generation}"

    @property
    def group_table(self) -> str:
        return f"g{self.id}_{self.generation}"


@dataclass(frozen=True)
class Feed:
    name: str
    updated: str | None
    data_date: str | None
    validator: str | None
    records: int
    attempted: str | None
    error: str | None


@dataclass(frozen=True)
class RecordInfo:
    modified: str
    summary: dict[str, Any]


@dataclass(frozen=True)
class Kev:
    date_added: str | None
    due_date: str | None
    ransomware: bool


@dataclass(frozen=True)
class Epss:
    score: float
    percentile: float


def inflate(data: bytes) -> bytes:
    """Records are stored as raw deflate streams, the way they sit in the OSV archives."""
    return zlib.decompress(data, -15)


def deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


def _newest_key(source: Source) -> str:
    return f"newest:{source.id}"


def _read_newest(db: sqlite3.Connection, source: Source) -> dict[str, str] | None:
    """Newest publication day per OSV ecosystem of a source, as stored by a load.

    None if the live generation was written without it (by version 0.1.0).
    """
    row = db.execute("SELECT value FROM meta WHERE key = ?", (_newest_key(source),)).fetchone()
    if row is None or not source.loaded:
        return None
    try:
        stored = json.loads(row[0])
    except ValueError:
        return None
    if not isinstance(stored, dict) or stored.get("generation") != source.generation:
        return None
    days = stored.get("days")
    if not isinstance(days, dict):
        return None
    return {name: day for name, day in days.items() if is_day(day)}


def _write_newest(
    db: sqlite3.Connection, source: Source, generation: int, days: dict[str, str]
) -> None:
    value = json.dumps({"generation": generation, "days": dict(sorted(days.items()))})
    db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (_newest_key(source), value))


def merge_newest(days: dict[str, str], ecosystems: Iterable[str], day: str | None) -> None:
    """Note that a record published on ``day`` affects these ecosystems."""
    if day is None:
        return
    for ecosystem in ecosystems:
        if day > days.get(ecosystem, ""):
            days[ecosystem] = day


def _connect(path: Path, *, readonly: bool) -> sqlite3.Connection:
    if readonly:
        connection = sqlite3.connect(
            f"file:{path}?mode=ro", uri=True, isolation_level=None, check_same_thread=False
        )
    else:
        connection = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        connection.execute("PRAGMA journal_size_limit=67108864")
    connection.execute("PRAGMA busy_timeout=60000")
    connection.execute("PRAGMA cache_size=-32768")
    return connection


def _source(row: tuple[Any, ...]) -> Source:
    return Source(
        id=row[0],
        name=row[1],
        generation=row[2],
        updated=row[3],
        full_load=row[4],
        watermark=row[5],
        object_version=row[6],
        records=row[7],
        groups=row[8],
        ecosystems=tuple(json.loads(row[9])),
        attempted=row[10],
        error=row[11],
    )


_SOURCE_COLUMNS = (
    "id, name, generation, updated, full_load, watermark, object_version, records, groups, "
    "ecosystems, attempted, error"
)


class View:
    """A consistent read-only look at the mirror, valid inside ``Mirror.view()``."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._db = connection
        self.sources: dict[str, Source] = {
            row[1]: _source(row)
            for row in connection.execute(f"SELECT {_SOURCE_COLUMNS} FROM sources")
        }

    def feeds(self) -> dict[str, Feed]:
        rows = self._db.execute(
            "SELECT name, updated, data_date, validator, records, attempted, error FROM feeds"
        )
        return {row[0]: Feed(*row) for row in rows}

    def newest(self, source: Source) -> dict[str, str] | None:
        """Newest publication day per OSV ecosystem; None if it was not recorded."""
        return _read_newest(self._db, source)

    def groups(self, source: Source, name: str, ecosystem: str) -> list[tuple[str, bytes]]:
        """The match groups of a package for every ecosystem the query covers."""
        if not source.loaded:
            return []
        table = source.group_table
        if ecosystem == source.name:
            rows = self._db.execute(f"SELECT eco, data FROM {table} WHERE name = ?", (name,))
            return rows.fetchall()
        return self.groups_in(
            source, name, [e for e in source.ecosystems if query_selects(ecosystem, e)]
        )

    def groups_in(
        self, source: Source, name: str, ecosystems: Iterable[str]
    ) -> list[tuple[str, bytes]]:
        """The match groups of a package in exactly the given ecosystems."""
        if not source.loaded:
            return []
        out: list[tuple[str, bytes]] = []
        query = f"SELECT eco, data FROM {source.group_table} WHERE name = ? AND eco = ?"
        for ecosystem in ecosystems:
            out.extend(self._db.execute(query, (name, ecosystem)))
        return out

    def record_info(self, source: Source, vuln_ids: Iterable[str]) -> dict[str, RecordInfo]:
        """Modification time and report summary of records of one source."""
        out: dict[str, RecordInfo] = {}
        if not source.loaded:
            return out
        query = f"SELECT modified, summary FROM {source.record_table} WHERE id = ?"
        for vuln_id in vuln_ids:
            row = self._db.execute(query, (vuln_id,)).fetchone()
            if row is not None:
                out[vuln_id] = RecordInfo(row[0], json.loads(row[1]))
        return out

    def modified(self, source: Source, vuln_id: str) -> str | None:
        if not source.loaded:
            return None
        row = self._db.execute(
            f"SELECT modified FROM {source.record_table} WHERE id = ?",
            (vuln_id,),
        ).fetchone()
        return None if row is None else str(row[0])

    def record(self, vuln_id: str, source: Source | None = None) -> bytes | None:
        """The stored OSV record as JSON bytes, exactly as it was downloaded."""
        candidates = [source] if source is not None else list(self.sources.values())
        best: tuple[str, bytes] | None = None
        for candidate in candidates:
            if not candidate.loaded:
                continue
            row = self._db.execute(
                f"SELECT modified, data FROM {candidate.record_table} WHERE id = ?",
                (vuln_id,),
            ).fetchone()
            if row is not None and (best is None or row[0] > best[0]):
                best = (row[0], row[1])
        return None if best is None else inflate(best[1])

    def kev(self, cves: Iterable[str]) -> dict[str, Kev]:
        out: dict[str, Kev] = {}
        for cve in cves:
            row = self._db.execute(
                "SELECT date_added, due_date, ransomware FROM kev WHERE cve = ?", (cve,)
            ).fetchone()
            if row is not None:
                out[cve] = Kev(row[0], row[1], bool(row[2]))
        return out

    def epss(self, cves: Iterable[str]) -> dict[str, Epss]:
        out: dict[str, Epss] = {}
        for cve in cves:
            row = self._db.execute(
                "SELECT score, percentile FROM epss WHERE cve = ?", (cve,)
            ).fetchone()
            if row is not None:
                out[cve] = Epss(row[0], row[1])
        return out


@dataclass
class Generation:
    """A new generation of one source, invisible to readers until ``publish``."""

    mirror: Mirror
    source: Source
    number: int
    records: int = 0
    groups: int = 0
    ecosystems: set[str] = field(default_factory=set)
    # newest publication day per ecosystem, filled by the importer
    newest: dict[str, str] = field(default_factory=dict)

    @property
    def record_table(self) -> str:
        return f"v{self.source.id}_{self.number}"

    @property
    def group_table(self) -> str:
        return f"g{self.source.id}_{self.number}"

    def add_records(self, rows: list[tuple[str, str, int, str, bytes]]) -> None:
        """Rows of (id, modified, withdrawn, summary JSON, deflated record)."""
        db = self.mirror.writer
        db.execute("BEGIN IMMEDIATE")
        cursor = db.executemany(
            f"INSERT OR REPLACE INTO {self.record_table} VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        db.execute("COMMIT")
        self.records += cursor.rowcount

    def add_groups(self, rows: list[tuple[str, str, bytes]]) -> None:
        """Rows of (package name, ecosystem, encoded group)."""
        db = self.mirror.writer
        db.execute("BEGIN IMMEDIATE")
        db.executemany(f"INSERT INTO {self.group_table} VALUES (?, ?, ?)", rows)
        db.execute("COMMIT")
        self.groups += len(rows)
        self.ecosystems.update(row[1] for row in rows)

    def publish(
        self, *, watermark: int, object_version: str | None, as_of: str | None = None
    ) -> None:
        """Make this generation the live one. ``as_of`` is the time the data was
        fetched, when that was not now (data from a bundle)."""
        db = self.mirror.writer
        db.execute("BEGIN IMMEDIATE")
        count = db.execute(f"SELECT count(*) FROM {self.record_table}").fetchone()[0]
        moment = as_of or now_iso()
        db.execute(
            "UPDATE sources SET generation = ?, updated = ?, full_load = ?, watermark = ?, "
            "object_version = ?, records = ?, groups = ?, ecosystems = ?, attempted = ?, "
            "error = NULL WHERE id = ?",
            (
                self.number,
                moment,
                moment,
                watermark,
                object_version,
                count,
                self.groups,
                json.dumps(sorted(self.ecosystems)),
                moment,
                self.source.id,
            ),
        )
        _write_newest(db, self.source, self.number, self.newest)
        db.execute("COMMIT")
        self.mirror.drop_stale_generations()

    def abort(self) -> None:
        self.mirror.drop_stale_generations()


class Mirror:
    """Access to the mirror file. Reads are safe from any thread; writes belong to one."""

    def __init__(self, path: Path, *, readonly: bool = False) -> None:
        self.path = path
        self.readonly = readonly
        self._lock = threading.Lock()
        self._idle: list[sqlite3.Connection] = []
        self._closed = False
        self._writer: sqlite3.Connection | None = None
        if readonly:
            if not path.exists():
                raise MirrorError(f"{path} does not exist")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            db = self.writer
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.executescript(_SCHEMA)
            row = db.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is None:
                db.execute("INSERT INTO meta VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
            elif int(row[0]) != SCHEMA_VERSION:
                self.close()
                raise MirrorError(
                    f"{path} has schema {row[0]}, this version needs {SCHEMA_VERSION}; "
                    "delete the file and refresh"
                )

    # --- reading ---

    @contextmanager
    def view(self) -> Iterator[View]:
        """A read transaction: everything seen through it belongs to one state of the mirror."""
        with self._lock:
            connection = self._idle.pop() if self._idle else None
        if connection is None:
            connection = _connect(self.path, readonly=True)
            connection.execute("PRAGMA query_only=1")
        connection.execute("BEGIN")
        try:
            yield View(connection)
        finally:
            connection.execute("ROLLBACK")
            with self._lock:
                if self._closed:
                    connection.close()
                else:
                    self._idle.append(connection)

    def sources(self) -> dict[str, Source]:
        with self.view() as view:
            return view.sources

    # --- writing ---

    @property
    def writer(self) -> sqlite3.Connection:
        if self.readonly:
            raise MirrorError("the mirror was opened read-only")
        if self._writer is None:
            self._writer = _connect(self.path, readonly=False)
        return self._writer

    def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            self._writer = None
        with self._lock:
            self._closed = True
            for connection in self._idle:
                connection.close()
            self._idle.clear()

    def ensure_sources(self, names: Iterable[str]) -> None:
        db = self.writer
        db.execute("BEGIN IMMEDIATE")
        for name in names:
            db.execute("INSERT OR IGNORE INTO sources (name) VALUES (?)", (name,))
        db.execute("COMMIT")

    def remove_source(self, name: str) -> None:
        db = self.writer
        row = db.execute("SELECT id FROM sources WHERE name = ?", (name,)).fetchone()
        db.execute("BEGIN IMMEDIATE")
        if row is not None:
            db.execute("DELETE FROM meta WHERE key = ?", (f"newest:{row[0]}",))
        db.execute("DELETE FROM sources WHERE name = ?", (name,))
        db.execute("COMMIT")
        self.drop_stale_generations()

    def newest(self, name: str) -> dict[str, str] | None:
        """Newest publication day per OSV ecosystem of a source; None if not recorded."""
        with self.view() as view:
            source = view.sources.get(name)
            return None if source is None else view.newest(source)

    def add_newest(self, source: Source, days: dict[str, str]) -> None:
        """Raise the stored days of the live generation; call inside a write transaction."""
        known = _read_newest(self.writer, source)
        if known is None:
            return  # written by 0.1.0: the next full load records it
        for ecosystem, day in days.items():
            merge_newest(known, (ecosystem,), day)
        _write_newest(self.writer, source, source.generation, known)

    def source(self, name: str) -> Source:
        row = self.writer.execute(
            f"SELECT {_SOURCE_COLUMNS} FROM sources WHERE name = ?",
            (name,),
        ).fetchone()
        if row is None:
            raise MirrorError(f"unknown source {name!r}")
        return _source(row)

    def begin_generation(self, name: str) -> Generation:
        self.drop_stale_generations()
        source = self.source(name)
        generation = Generation(self, source, source.generation + 1)
        db = self.writer
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            f"CREATE TABLE {generation.record_table} (id TEXT PRIMARY KEY, "
            "modified TEXT NOT NULL, withdrawn INTEGER NOT NULL, summary TEXT NOT NULL, "
            "data BLOB NOT NULL)"
        )
        db.execute(
            f"CREATE TABLE {generation.group_table} (name TEXT NOT NULL, eco TEXT NOT NULL, "
            "data BLOB NOT NULL, PRIMARY KEY (name, eco)) WITHOUT ROWID"
        )
        db.execute("COMMIT")
        return generation

    def drop_stale_generations(self) -> None:
        """Remove tables of generations that are not live (old ones, broken loads)."""
        db = self.writer
        live = {(row[0], row[1]) for row in db.execute("SELECT id, generation FROM sources")}
        tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            match = _GENERATION_TABLE.match(table)
            if match and (int(match.group(1)), int(match.group(2))) not in live:
                db.execute(f"DROP TABLE {table}")

    def note_attempt(self, name: str, error: str | None, *, current: bool = False) -> None:
        """Record the outcome of a refresh attempt that changed no data."""
        moment = now_iso()
        if error is None and current:
            self.writer.execute(
                "UPDATE sources SET attempted = ?, updated = ?, error = NULL WHERE name = ?",
                (moment, moment, name),
            )
        else:
            self.writer.execute(
                "UPDATE sources SET attempted = ?, error = ? WHERE name = ?", (moment, error, name)
            )

    def set_watermark(self, name: str, watermark: int) -> None:
        self.writer.execute(
            "UPDATE sources SET watermark = max(watermark, ?) WHERE name = ?", (watermark, name)
        )

    def checkpoint(self) -> None:
        """Move finished writes from the write-ahead log into the file and shrink the log."""
        self.writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()

    # --- feeds ---

    def feed(self, name: str) -> Feed | None:
        row = self.writer.execute(
            "SELECT name, updated, data_date, validator, records, attempted, error "
            "FROM feeds WHERE name = ?",
            (name,),
        ).fetchone()
        return None if row is None else Feed(*row)

    def note_feed(self, name: str, error: str | None) -> None:
        moment = now_iso()
        db = self.writer
        db.execute("INSERT OR IGNORE INTO feeds (name) VALUES (?)", (name,))
        if error is None:
            db.execute(
                "UPDATE feeds SET attempted = ?, updated = ?, error = NULL WHERE name = ?",
                (moment, moment, name),
            )
        else:
            db.execute(
                "UPDATE feeds SET attempted = ?, error = ? WHERE name = ?", (moment, error, name)
            )

    def _replace_feed(
        self, name: str, rows: list[tuple[Any, ...]], data_date: str | None,
        validator: str | None, as_of: str | None,
    ) -> None:  # fmt: skip
        table = {"kev": "kev", "epss": "epss"}[name]
        moment = as_of or now_iso()
        db = self.writer
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute(f"DELETE FROM {table}")
            marks = ", ".join("?" * len(rows[0])) if rows else ""
            if rows:
                db.executemany(f"INSERT OR REPLACE INTO {table} VALUES ({marks})", rows)
            db.execute("INSERT OR IGNORE INTO feeds (name) VALUES (?)", (name,))
            db.execute(
                "UPDATE feeds SET updated = ?, data_date = ?, validator = ?, records = ?, "
                "attempted = ?, error = NULL WHERE name = ?",
                (moment, data_date, validator, len(rows), moment, name),
            )
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def replace_kev(
        self, rows: list[tuple[str, str | None, str | None, int]], data_date: str | None,
        validator: str | None, as_of: str | None = None,
    ) -> None:  # fmt: skip
        self._replace_feed("kev", list(rows), data_date, validator, as_of)

    def replace_epss(
        self, rows: list[tuple[str, float, float]], data_date: str | None, validator: str | None,
        as_of: str | None = None,
    ) -> None:  # fmt: skip
        self._replace_feed("epss", list(rows), data_date, validator, as_of)
