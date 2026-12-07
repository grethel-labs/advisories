"""Running the service: the HTTP server and the scheduled refresh next to it."""

from __future__ import annotations

import logging
import multiprocessing
import signal
import ssl
import sys
import threading
import time
from multiprocessing.process import BaseProcess
from types import FrameType
from typing import Any

import uvicorn

from advisories import log, tls
from advisories.api import create_app
from advisories.config import Config, read_initial_key
from advisories.keys import KeyStore
from advisories.refresh import RefreshBusy, run_refresh
from advisories.repositories import Repositories
from advisories.store import Mirror
from advisories.timeutil import age_seconds, now_iso
from advisories.upstream import Upstream


def _refresh_process(config: Config, full: bool) -> None:
    """Entry point of the refresh process."""
    log.setup_logging(config.log_level, config.log_format)
    try:
        outcome = run_refresh(config, full=full)
    except RefreshBusy:
        log.event("refresh skipped: another one is running")
        sys.exit(0)
    sys.exit(1 if outcome.failed else 0)


class Refresher:
    """Runs refreshes in a process of their own, on demand and on a schedule.

    Loading a large ecosystem takes minutes of CPU and several hundred
    megabytes of memory. In a separate process this neither slows down the
    answers nor stays in the memory of the server.
    """

    def __init__(self, config: Config) -> None:
        self._config = config
        self._context = multiprocessing.get_context("spawn")
        self._lock = threading.Lock()
        self._process: BaseProcess | None = None
        self._last: dict[str, Any] | None = None
        self._started: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _reap(self) -> None:
        process = self._process
        if process is not None and not process.is_alive():
            process.join()
            self._last = {
                "started": self._started,
                "finished": now_iso(),
                "ok": process.exitcode == 0,
            }
            self._process = None

    def running(self) -> bool:
        with self._lock:
            self._reap()
            return self._process is not None

    def describe(self) -> dict[str, Any]:
        with self._lock:
            self._reap()
            return {"last": self._last}

    def trigger(self, *, full: bool = False) -> bool:
        with self._lock:
            self._reap()
            if self._process is not None:
                return False
            process = self._context.Process(
                target=_refresh_process, args=(self._config, full), name="advisories-refresh"
            )
            process.start()
            self._process = process
            self._started = now_iso()
            return True

    def _due_in(self) -> float:
        """Seconds until the next scheduled refresh, from the age of the data."""
        interval = self._config.refresh_interval
        mirror = Mirror(self._config.mirror_path, readonly=True)
        try:
            with mirror.view() as view:
                sources = view.sources
                # data of version 0.1.0 lacks what the next refresh adds: do not wait
                complete = all(view.newest(s) is not None for s in sources.values() if s.loaded)
        finally:
            mirror.close()
        if not complete:
            return 0.0
        ages = []
        for name in self._config.ecosystems:
            source = sources.get(name)
            age = age_seconds(source.attempted or source.updated) if source is not None else None
            if source is None or not source.loaded or age is None:
                return 0.0
            ages.append(age)
        return max(0.0, interval - max(ages, default=float(interval)))

    def _schedule(self) -> None:
        next_at = time.monotonic() + self._due_in()
        while True:
            if time.monotonic() >= next_at and not self.running():
                self.trigger()
                next_at = time.monotonic() + self._config.refresh_interval
            if self._stop.wait(5.0):
                return

    def start(self) -> None:
        if self._config.refresh_interval > 0 and self._thread is None:
            self._thread = threading.Thread(
                target=self._schedule, name="advisories-schedule", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        with self._lock:
            process = self._process
            if process is not None and process.is_alive():
                # A stopped load leaves no trace: unpublished data is dropped on the next run.
                process.terminate()
                process.join(timeout=30)
            self._process = None


def prepare(config: Config) -> KeyStore:
    """Create what the service needs in the data directory; install the initial key."""
    config.data_dir.mkdir(parents=True, exist_ok=True)
    mirror = Mirror(config.mirror_path)
    mirror.ensure_sources(config.ecosystems)
    mirror.close()
    keys = KeyStore(config.keys_path)
    initial = read_initial_key(config)
    if initial is not None and keys.ensure_initial(initial):
        log.event("initial key installed", key="initial", scope="admin")
    if not any(key.revoked is None for key in keys.list()):
        log.event(
            "no API key exists; create one with `advisories key add NAME --scope admin`",
            level=logging.WARNING,
        )
    return keys


def _end(signum: int, frame: FrameType | None) -> None:
    raise SystemExit(0)


def certificate_files(config: Config) -> tuple[str | None, str | None]:
    """Certificate and key uvicorn serves: the given ones, the service's own (made or
    renewed here), or none for plain HTTP."""
    if config.tls_mode == "files":
        return str(config.tls_cert_file), str(config.tls_key_file)
    if config.tls_mode == "off":
        return None, None
    files = tls.Files(config.tls_dir)
    names = tls.names_for(config.tls_names)
    changed = tls.ensure(files, names)
    if changed:
        log.event("tls certificate made", made=changed, names=names)
    state = tls.describe(files)
    if "warning" in state:
        log.event(state["warning"], level=logging.WARNING)
    return str(files.cert), str(files.key)


class Renewer:
    """Renews the service's own certificate while it runs: once a day the files are
    checked, and a new certificate is loaded into the running server's TLS context, so
    that new connections get it without a restart."""

    def __init__(self, config: Config, server: uvicorn.Server) -> None:
        self._config = config
        self._server = server
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def check(self) -> bool:
        files = tls.Files(self._config.tls_dir)
        changed = tls.ensure(files, tls.names_for(self._config.tls_names))
        context = getattr(self._server.config, "ssl", None)
        if "certificate" in changed and context is not None:
            context.load_cert_chain(str(files.cert), str(files.key))
            log.event("tls certificate renewed", made=changed)
            return True
        return False

    def _run(self) -> None:
        while not self._stop.wait(86400.0):
            try:
                self.check()
            except (OSError, ValueError) as error:
                log.event("tls certificate renewal failed", level=logging.ERROR, error=str(error))

    def start(self) -> None:
        if self._config.tls_mode == "auto" and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="advisories-tls", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)


def serve(config: Config) -> None:
    log.setup_logging(config.log_level, config.log_format)
    keys = prepare(config)
    certificate, private_key = certificate_files(config)
    mirror = Mirror(config.mirror_path, readonly=True)
    upstream = (
        Upstream(config.upstream_url, timeout=config.http_timeout) if config.upstream else None
    )
    repositories = (
        Repositories(
            config.upstream_url, config.github_api_url,
            keep_seconds=config.repository_cache, timeout=config.http_timeout,
        )
        if config.repositories
        else None
    )  # fmt: skip
    refresher = Refresher(config)
    app = create_app(
        config, mirror, keys, upstream=upstream, refresher=refresher, repositories=repositories
    )
    settings = uvicorn.Config(
        app,
        host=config.host,
        port=config.port,
        ssl_certfile=certificate,
        ssl_keyfile=private_key,
        log_config=None,
        access_log=False,
        server_header=False,
    )
    settings.load()
    if settings.ssl is not None:
        # Whatever the system's OpenSSL allows: nothing older than TLS 1.2.
        settings.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    server = uvicorn.Server(settings)
    log.event(
        "starting",
        host=config.host,
        port=config.port,
        tls=config.tls_mode,
        ecosystems=list(config.ecosystems),
        upstream=config.upstream,
        repositories=config.repositories,
        data_hosts=config.data_hosts(),
    )
    # uvicorn shuts down on SIGTERM and SIGINT and then delivers the signal again.
    # Ending normally at that point lets the clean-up below run.
    signal.signal(signal.SIGTERM, _end)
    signal.signal(signal.SIGINT, _end)
    renewer = Renewer(config, server)
    refresher.start()
    renewer.start()
    try:
        server.run()
    finally:
        renewer.stop()
        refresher.stop()
        if upstream is not None:
            upstream.close()
        if repositories is not None:
            repositories.close()
        mirror.close()
        keys.close()
