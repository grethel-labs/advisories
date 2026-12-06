"""Bringing the mirror up to date: OSV exports per ecosystem, the Arch Linux security
tracker, KEV and EPSS."""

from __future__ import annotations

import fcntl
import logging
import os
import re
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

import httpx

from advisories import arch, feeds, log
from advisories.config import Config
from advisories.download import DownloadError, Fetcher, make_client
from advisories.ecosystems import ARCH_LINUX
from advisories.importer import ArchiveError, apply_changes, import_archive
from advisories.progress import Progress
from advisories.store import Feed, Mirror, Source
from advisories.timeutil import age_seconds, now_iso, to_ns

# Changes this much older than the newest known record are looked at again, to
# catch records that reached the export out of order.
OVERLAP_NS = 15 * 60 * 1_000_000_000
MAX_RECORD_BYTES = 256 * 1024 * 1024
MAX_KEV_BYTES = 64 * 1024 * 1024
MAX_EPSS_DOWNLOAD = 64 * 1024 * 1024
MAX_INDEX_LINE = 1024
_WORKERS = 8
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}\Z")


class RefreshBusy(Exception):
    """Another refresh holds the lock."""


@dataclass
class Outcome:
    """What a refresh did, per ecosystem and feed: ``full``, ``incremental``,
    ``current`` or ``failed: <reason>``."""

    results: dict[str, str] = field(default_factory=dict)

    @property
    def failed(self) -> list[str]:
        return [name for name, result in self.results.items() if result.startswith("failed")]


@contextmanager
def refresh_lock(config: Config) -> Iterator[None]:
    """One refresh at a time per data directory, across processes."""
    config.data_dir.mkdir(parents=True, exist_ok=True)
    handle = os.open(config.data_dir / "refresh.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RefreshBusy("a refresh is running already") from error
        yield
    finally:
        os.close(handle)


def source_url(config: Config, source: str, name: str) -> str:
    return f"{config.osv_base_url.rstrip('/')}/{quote(source, safe='')}/{quote(name, safe='')}"


def changed_since(
    fetcher: Fetcher, config: Config, source: Source, limit: int
) -> tuple[dict[str, int], int] | None:
    """Ids changed since the last update with their modification times, and the
    newest time seen. None if there are more than ``limit`` (or the list is unusable)."""
    floor = source.watermark - OVERLAP_NS
    changed: dict[str, int] = {}
    newest = source.watermark
    url = source_url(config, source.name, "modified_id.csv")
    with fetcher.open(url) as response:
        if response.status_code != 200:
            raise DownloadError(f"{url}: status {response.status_code}")
        # The list is sorted newest first, so reading stops at the first known entry.
        for line in response.iter_lines():
            if len(line) > MAX_INDEX_LINE:
                return None
            stamp, _, vuln_id = line.strip().partition(",")
            if not stamp:
                continue
            try:
                modified = to_ns(stamp)
            except ValueError:
                return None
            if modified <= floor:
                break
            if not _ID.match(vuln_id):
                continue
            newest = max(newest, modified)
            changed.setdefault(vuln_id, modified)
            if len(changed) > limit:
                return None
    return changed, newest


def _load_full(
    mirror: Mirror, fetcher: Fetcher, config: Config, name: str, progress: Progress | None = None
) -> None:
    archive = config.work_dir / f"{name}.zip"
    fetched = fetcher.fetch(
        source_url(config, name, "all.zip"),
        archive,
        config.max_download_bytes,
        progress.phase("download", "bytes") if progress is not None else None,
    )
    try:
        result = import_archive(
            mirror,
            name,
            fetched.path,
            work_dir=config.work_dir,
            object_version=fetched.version,
            on_progress=progress.phase if progress is not None else None,
        )
    finally:
        archive.unlink(missing_ok=True)
    mirror.checkpoint()
    log.event(
        "ecosystem loaded", ecosystem=name, records=result.records, packages=result.groups,
        skipped=result.skipped, bytes=fetched.size,
    )  # fmt: skip


def _load_changes(
    mirror: Mirror, fetcher: Fetcher, config: Config, source: Source,
    found: tuple[dict[str, int], int],
) -> int:  # fmt: skip
    changed, newest = found
    with mirror.view() as view:
        current = view.sources[source.name]
        wanted = []
        for vuln_id, modified in changed.items():
            known = view.modified(current, vuln_id)
            if known is None or to_ns(known) != modified:
                wanted.append(vuln_id)

    def fetch(vuln_id: str) -> bytes | None:
        try:
            content, _ = fetcher.read(
                source_url(config, source.name, f"{vuln_id}.json"), MAX_RECORD_BYTES
            )
        except DownloadError as error:
            if "status 404" in str(error):
                return None  # removed since the list was written
            raise
        return content

    applied = 0
    if wanted:
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            changes = dict(zip(wanted, pool.map(fetch, wanted), strict=True))
        applied = apply_changes(mirror, source.name, changes)
    mirror.note_attempt(source.name, None, current=True)
    mirror.set_watermark(source.name, newest)
    return applied


def fetch_arch_archive(fetcher: Fetcher, config: Config, target: Path) -> tuple[int, str]:
    """Download the Arch Linux security tracker and write it as an archive of OSV
    records (advisories.arch). Returns the number of records and the SHA-256 of the
    tracker's document."""
    content, _ = fetcher.read(config.arch_tracker_url, arch.MAX_TRACKER_BYTES)
    assert content is not None  # asked without a validator
    return arch.write_archive(content, target, now_iso())


def _refresh_arch(
    mirror: Mirror, fetcher: Fetcher, config: Config, *, full: bool,
    progress: Progress | None,
) -> str:  # fmt: skip
    """The tracker is one small document without a validator: it is read whole every
    time and loaded when it changed. A document with fewer than half the records held
    is refused, like KEV and EPSS, unless the refresh is a full one."""
    source = mirror.source(ARCH_LINUX)
    archive = config.work_dir / f"{ARCH_LINUX}.zip"
    try:
        count, digest = fetch_arch_archive(fetcher, config, archive)
        if source.loaded and not full and digest == source.object_version:
            mirror.note_attempt(ARCH_LINUX, None, current=True)
            return "current"
        if source.loaded and not full and count < source.records / 2:
            raise feeds.FeedError(
                f"Arch Linux tracker: the new document has {count} usable groups, fewer than "
                f"half of the {source.records} held, so the held ones are kept. If the "
                "tracker really shrank, take it with `advisories refresh --full`"
            )
        result = import_archive(
            mirror, ARCH_LINUX, archive, work_dir=config.work_dir, object_version=digest,
            on_progress=progress.phase if progress is not None else None,
        )  # fmt: skip
    finally:
        archive.unlink(missing_ok=True)
    mirror.checkpoint()
    log.event(
        "ecosystem loaded", ecosystem=ARCH_LINUX, records=result.records,
        packages=result.groups, skipped=result.skipped,
    )  # fmt: skip
    return "full"


def refresh_source(
    mirror: Mirror, fetcher: Fetcher, config: Config, name: str, *, full: bool = False,
    progress: Progress | None = None,
) -> str:  # fmt: skip
    """Update one ecosystem. Returns ``full``, ``incremental`` or ``current``."""
    if name == ARCH_LINUX:
        return _refresh_arch(mirror, fetcher, config, full=full, progress=progress)
    source = mirror.source(name)
    age = age_seconds(source.full_load)
    if full or not source.loaded or age is None or age > config.full_reload_interval:
        _load_full(mirror, fetcher, config, name, progress)
        return "full"
    if mirror.newest(name) is None:
        # Loaded by version 0.1.0, which did not record the newest publication
        # day per release. Only a full load reads every record again.
        _load_full(mirror, fetcher, config, name, progress)
        return "full"
    found = changed_since(fetcher, config, source, config.incremental_max_records)
    if found is None:
        _load_full(mirror, fetcher, config, name, progress)
        return "full"
    count = _load_changes(mirror, fetcher, config, source, found)
    if count:
        log.event("ecosystem updated", ecosystem=name, records=count)
    return "incremental" if count else "current"


def _check_size(name: str, rows: int, known: Feed | None, *, full: bool) -> None:
    """Refuse a feed that has shrunk to less than half of what is held.

    KEV and EPSS are replaced as a whole and both only grow in normal use; a
    document with far fewer entries is more likely cut short or broken at the
    source than real. A full refresh takes it anyway.
    """
    held = known.records if known is not None and known.updated else 0
    if not full and rows < held / 2:
        raise feeds.FeedError(
            f"{name.upper()}: the new document has {rows} usable entries, fewer than half of "
            f"the {held} held, so the held ones are kept. If the source really shrank, take "
            'it with `advisories refresh --full` or POST /v1/refresh {"full": true}'
        )


def refresh_kev(mirror: Mirror, fetcher: Fetcher, config: Config, *, full: bool = False) -> str:
    known = mirror.feed("kev")
    validator = known.validator if known is not None and known.updated else None
    content, etag = fetcher.read(config.kev_url, MAX_KEV_BYTES, validator=validator)
    # Not every host answers a conditional request with 304; the ETag is compared here as well.
    if content is None or (etag is not None and etag == validator):
        mirror.note_feed("kev", None)
        return "current"
    rows, date = feeds.parse_kev(content)
    _check_size("kev", len(rows), known, full=full)
    mirror.replace_kev(rows, date, etag)
    return "full"


def refresh_epss(mirror: Mirror, fetcher: Fetcher, config: Config, *, full: bool = False) -> str:
    known = mirror.feed("epss")
    validator = known.validator if known is not None and known.updated else None
    content, etag = fetcher.read(config.epss_url, MAX_EPSS_DOWNLOAD, validator=validator)
    # Not every host answers a conditional request with 304; the ETag is compared here as well.
    if content is None or (etag is not None and etag == validator):
        mirror.note_feed("epss", None)
        return "current"
    rows, date = feeds.parse_epss(feeds.gunzip(content))
    _check_size("epss", len(rows), known, full=full)
    mirror.replace_epss(rows, date, etag)
    return "full"


def _clean_work_dir(config: Config) -> None:
    """Remove what an interrupted run left behind, except downloads that can resume."""
    if not config.work_dir.is_dir():
        return
    for path in config.work_dir.iterdir():
        if path.is_file() and not path.name.endswith((".part", ".part.json")):
            path.unlink(missing_ok=True)


def run_refresh(
    config: Config, *, full: bool = False, only: tuple[str, ...] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> Outcome:  # fmt: skip
    """Refresh everything that is configured. Failures are recorded per ecosystem
    and feed and do not stop the rest. Raises ``RefreshBusy`` if a refresh runs."""
    outcome = Outcome()
    with refresh_lock(config):
        started = time.monotonic()
        mirror = Mirror(config.mirror_path)
        client = make_client(config.http_timeout, transport)
        fetcher = Fetcher(client, config.data_hosts())
        try:
            _clean_work_dir(config)
            mirror.drop_stale_generations()
            mirror.ensure_sources(config.ecosystems)
            for name in mirror.sources():
                if name not in config.ecosystems:
                    mirror.remove_source(name)
                    log.event("ecosystem removed", ecosystem=name)
            wanted = [name for name in config.ecosystems if only is None or name in only]
            progress = Progress(config.work_dir, of=len(wanted))
            for name in wanted:
                progress.next_ecosystem(name)
                try:
                    outcome.results[name] = refresh_source(
                        mirror, fetcher, config, name, full=full, progress=progress
                    )
                except (DownloadError, ArchiveError, httpx.HTTPError, OSError, ValueError) as error:
                    reason = f"{type(error).__name__}: {error}"
                    mirror.note_attempt(name, reason)
                    outcome.results[name] = f"failed: {reason}"
                    log.event(
                        "ecosystem refresh failed",
                        level=logging.ERROR,
                        ecosystem=name,
                        error=reason,
                    )
            if only is None:
                for feed, refresher in (("kev", refresh_kev), ("epss", refresh_epss)):
                    try:
                        outcome.results[feed] = refresher(mirror, fetcher, config, full=full)
                    except (DownloadError, feeds.FeedError, httpx.HTTPError, OSError) as error:
                        reason = f"{type(error).__name__}: {error}"
                        mirror.note_feed(feed, reason)
                        outcome.results[feed] = f"failed: {reason}"
                        log.event(
                            "feed refresh failed", level=logging.ERROR, feed=feed, error=reason
                        )
            mirror.checkpoint()
        finally:
            Progress(config.work_dir).clear()
            client.close()
            mirror.close()
        log.event(
            "refresh finished",
            seconds=round(time.monotonic() - started, 1),
            results=outcome.results,
        )
    return outcome


def work_dir_size(path: Path) -> int:
    return sum(item.stat().st_size for item in path.iterdir()) if path.is_dir() else 0
