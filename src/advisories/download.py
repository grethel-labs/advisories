"""Downloads from the configured data hosts: resumable, bounded and verified.

Every address is built from the configuration. Redirects are followed only to
hosts the configuration names.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from advisories import __version__
from advisories.progress import Step

MAX_REDIRECTS = 5
ATTEMPTS = 4
_CHUNK = 1024 * 1024


class DownloadError(Exception):
    """A download failed for good."""


@dataclass(frozen=True)
class Fetched:
    path: Path
    size: int
    # What the host says identifies this state of the object (generation or ETag).
    version: str | None


def make_client(timeout: float, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(timeout, connect=min(timeout, 20.0)),
        transport=transport,
        follow_redirects=False,
        headers={"User-Agent": f"advisories/{__version__}"},
    )


def _md5_of(response: httpx.Response) -> str | None:
    for value in response.headers.get_list("x-goog-hash"):
        for part in value.split(","):
            name, _, digest = part.strip().partition("=")
            if name == "md5" and digest:
                try:
                    return base64.b64decode(digest).hex()
                except ValueError:
                    return None
    return None


class Fetcher:
    def __init__(
        self, client: httpx.Client, allowed_hosts: list[str], *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:  # fmt: skip
        self._client = client
        self._hosts = set(allowed_hosts)
        self._sleep = sleep

    @contextmanager
    def open(self, url: str, headers: dict[str, str] | None = None) -> Iterator[httpx.Response]:
        """A streamed GET; redirects are followed by hand and only to allowed hosts."""
        for _ in range(MAX_REDIRECTS + 1):
            host = urlsplit(url).hostname
            if host not in self._hosts:
                raise DownloadError(f"{host} is not one of the configured data hosts")
            with self._client.stream("GET", url, headers=headers or {}) as response:
                if response.status_code in (301, 302, 303, 307, 308):
                    target = response.headers.get("location")
                    if not target:
                        raise DownloadError(f"redirect without target from {host}")
                    url = urljoin(url, target)
                    continue
                yield response
                return
        raise DownloadError("too many redirects")

    def read(
        self, url: str, max_bytes: int, *, validator: str | None = None
    ) -> tuple[bytes | None, str | None]:
        """A small document in memory. ``(None, validator)`` if it has not changed.

        When the host states an MD5 digest (the OSV storage host does for every
        record), the document is checked against it and fetched again on a mismatch.
        """
        problem = "no attempt made"
        for attempt in range(ATTEMPTS):
            if attempt:
                self._sleep(2.0**attempt)
            try:
                headers = {"If-None-Match": validator} if validator else {}
                with self.open(url, headers) as response:
                    if response.status_code == 304:
                        return None, validator
                    if response.status_code != 200:
                        problem = f"status {response.status_code}"
                        if response.status_code in (404, 403, 410):
                            break
                        continue
                    chunks: list[bytes] = []
                    size = 0
                    for chunk in response.iter_bytes(_CHUNK):
                        size += len(chunk)
                        if size > max_bytes:
                            raise DownloadError(f"{url}: larger than {max_bytes} bytes")
                        chunks.append(chunk)
                    content = b"".join(chunks)
                    if not _matches_stated_md5(response, content):
                        problem = "checksum mismatch"
                        continue
                    return content, response.headers.get("etag")
            except httpx.HTTPError as error:
                problem = type(error).__name__
        raise DownloadError(f"{url}: {problem}")

    def fetch(
        self, url: str, target: Path, max_bytes: int, on_progress: Step | None = None
    ) -> Fetched:
        """Download to ``target``. An interrupted download continues where it stopped.

        The partial file and a note of which object state it belongs to stay
        next to the target; a later call resumes with a range request that the
        host honours only if the object is unchanged. When the host states an
        MD5 digest the finished file is checked against it.
        """
        part = target.with_name(target.name + ".part")
        note = target.with_name(target.name + ".part.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        problem = "no attempt made"
        for attempt in range(ATTEMPTS):
            if attempt:
                self._sleep(2.0**attempt)
            have = part.stat().st_size if part.exists() else 0
            etag = None
            if have and note.exists():
                try:
                    etag = json.loads(note.read_text("utf-8")).get("etag")
                except ValueError:
                    etag = None
            if have and not isinstance(etag, str):
                part.unlink()
                have = 0
            # Byte ranges count stored bytes, so the host must not compress on the way.
            headers = {"Accept-Encoding": "identity"}
            if have:
                headers.update({"Range": f"bytes={have}-", "If-Range": str(etag)})
            try:
                with self.open(url, headers) as response:
                    if response.status_code == 416:
                        part.unlink(missing_ok=True)
                        problem = "range not satisfiable"
                        continue
                    if response.status_code not in (200, 206):
                        problem = f"status {response.status_code}"
                        if response.status_code in (404, 403, 410):
                            break
                        continue
                    resumed = response.status_code == 206
                    if not resumed:
                        have = 0
                    note.write_text(json.dumps({"etag": response.headers.get("etag")}), "utf-8")
                    length = response.headers.get("content-length", "")
                    total = have + int(length) if length.isdigit() else None
                    with part.open("ab" if resumed else "wb") as stream:
                        # Written as it arrives, so that a dropped connection loses little.
                        for chunk in response.iter_bytes():
                            have += len(chunk)
                            if have > max_bytes:
                                raise DownloadError(f"{url}: larger than {max_bytes} bytes")
                            stream.write(chunk)
                            if on_progress is not None:
                                on_progress(have, total)
                    expected = _md5_of(response)
                    version = response.headers.get("x-goog-generation") or response.headers.get(
                        "etag"
                    )
            except httpx.HTTPError as error:
                problem = type(error).__name__
                continue
            except DownloadError:
                part.unlink(missing_ok=True)
                note.unlink(missing_ok=True)
                raise
            if expected is not None and _file_md5(part) != expected:
                part.unlink()
                note.unlink(missing_ok=True)
                problem = "checksum mismatch"
                continue
            note.unlink(missing_ok=True)
            part.replace(target)
            return Fetched(target, have, version)
        raise DownloadError(f"{url}: {problem}")


def _matches_stated_md5(response: httpx.Response, content: bytes) -> bool:
    """Whether a document read into memory has the MD5 digest the host states.

    The storage host states the digest of the stored bytes. When a body arrives
    compressed for the transfer, the decoded bytes differ from those, so only an
    uncompressed body is compared. Hosts that state no digest pass.
    """
    expected = _md5_of(response)
    encoding = response.headers.get("content-encoding", "identity").strip().lower()
    if expected is None or encoding not in ("", "identity"):
        return True
    # MD5 is what the storage host publishes; it guards against damage in transit, not attack.
    return hashlib.md5(content, usedforsecurity=False).hexdigest() == expected


def _file_md5(path: Path) -> str:
    # MD5 is what the storage host publishes; it guards against damage in transit, not attack.
    digest = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as stream:
        while chunk := stream.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()
