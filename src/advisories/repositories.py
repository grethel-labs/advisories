"""Advisories of a source repository: OSV's records for a git repository at a tag, and
the security advisories GitHub publishes for a repository.

Neither is mirrored: OSV publishes no export of the ``GIT`` ecosystem, and GitHub's
repository advisories exist only per repository. The service asks api.osv.dev and
api.github.com for them and keeps each answer for ``repository_cache`` seconds, so
that its clients need no other way out. On by default (``repositories``).

Both hosts come from the configuration. Of a request, only a repository's owner and
name, each checked against GitHub's rules for names, become part of a path; the
query for OSV goes in the body of a request to the fixed path ``/v1/query``.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

import httpx

from advisories import __version__

GIT = "GIT"
# GitHub's rules: an owner is 1-39 letters, digits or hyphens; a repository name is
# letters, digits, '.', '-' and '_' (but not '.' or '..').
_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}\Z")
_ENTRIES = 2048  # answers kept, the least recently used leave first
_MAX_ANSWER = 4 * 1024 * 1024
_MAX_ADVISORIES = 100  # one page of GitHub's list


class RepositoryError(Exception):
    """A source did not give a usable answer, and nothing is kept for the question."""

    def __init__(self, status: int, code: str, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.retry_after = retry_after


@dataclass
class _Kept:
    at: float
    status: int
    data: Any
    etag: str = ""


class Repositories:
    def __init__(
        self,
        osv_url: str,
        github_url: str,
        *,
        keep_seconds: int,
        timeout: float = 30,
        transport: httpx.BaseTransport | None = None,
        clock: Any = time.monotonic,
    ) -> None:
        headers = {"User-Agent": f"advisories/{__version__}"}
        self._osv = httpx.Client(
            base_url=osv_url.rstrip("/"), timeout=timeout, transport=transport,
            follow_redirects=False, headers=headers,
        )  # fmt: skip
        self._github = httpx.Client(
            base_url=github_url.rstrip("/"), timeout=timeout, transport=transport,
            follow_redirects=False,
            headers={**headers, "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )  # fmt: skip
        self._keep = keep_seconds
        self._clock = clock
        self._kept: OrderedDict[str, _Kept] = OrderedDict()
        self._lock = threading.Lock()

    def close(self) -> None:
        self._osv.close()
        self._github.close()

    # -- the cache ---------------------------------------------------------------------

    def _get(self, key: str) -> _Kept | None:
        with self._lock:
            found = self._kept.get(key)
            if found is not None:
                self._kept.move_to_end(key)
            return found

    def _put(self, key: str, kept: _Kept) -> None:
        with self._lock:
            self._kept[key] = kept
            self._kept.move_to_end(key)
            while len(self._kept) > _ENTRIES:
                self._kept.popitem(last=False)

    def _fresh(self, kept: _Kept | None) -> bool:
        return kept is not None and self._clock() - kept.at < self._keep

    @staticmethod
    def _json(response: httpx.Response, what: str) -> Any:
        if len(response.content) > _MAX_ANSWER:
            raise RepositoryError(502, "upstream_failed", f"{what} answered with too much data")
        try:
            return response.json()
        except ValueError:
            raise RepositoryError(
                502, "upstream_failed", f"{what} answered with something that is not JSON"
            ) from None

    # -- OSV: a git repository at a tag ------------------------------------------------

    def git_query(self, body: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
        """OSV's answer to a query of the ``GIT`` ecosystem: (status, answer, source).
        ``source`` is ``upstream``, or ``cache`` for a kept answer."""
        key = "osv " + json.dumps(body, sort_keys=True)
        kept = self._get(key)
        if kept is not None and self._fresh(kept):
            return kept.status, kept.data, "cache"
        try:
            response = self._osv.post("/v1/query", json=body)
        except httpx.HTTPError as error:
            if kept is not None:
                return kept.status, kept.data, "cache"
            raise RepositoryError(
                502, "upstream_failed", f"OSV API not reachable: {type(error).__name__}"
            ) from error
        if response.status_code >= 500 or response.status_code == 429:
            if kept is not None:
                return kept.status, kept.data, "cache"
            raise RepositoryError(
                502, "upstream_failed", f"OSV API answered {response.status_code}"
            )
        data = self._json(response, "OSV API")
        if not isinstance(data, dict):
            raise RepositoryError(
                502, "upstream_failed", "OSV API answered with an unexpected document"
            )
        if response.status_code == 200:
            self._put(key, _Kept(self._clock(), 200, data))
        return response.status_code, data, "upstream"

    # -- GitHub: the advisories a repository published --------------------------------

    def github_advisories(self, owner: str, name: str) -> tuple[list[dict[str, Any]], str]:
        """The published security advisories of a GitHub repository, as GitHub writes
        them, and ``upstream`` or ``cache``. A repository GitHub does not know has none.
        """
        # Checked here, on the values that go into the URL path, so that no other
        # path of GitHub's API can be asked for.
        if not _OWNER.fullmatch(owner):
            raise RepositoryError(400, "invalid_repository", "not a GitHub owner name")
        if not _NAME.fullmatch(name) or name in (".", ".."):
            raise RepositoryError(400, "invalid_repository", "not a GitHub repository name")
        key = f"github {owner.lower()}/{name.lower()}"
        kept = self._get(key)
        if kept is not None and self._fresh(kept):
            return kept.data, "cache"
        headers = {"If-None-Match": kept.etag} if kept is not None and kept.etag else {}
        try:
            response = self._github.get(
                f"/repos/{owner}/{name}/security-advisories",
                params={"per_page": _MAX_ADVISORIES, "state": "published"},
                headers=headers,
            )
        except httpx.HTTPError as error:
            if kept is not None:
                return kept.data, "cache"
            raise RepositoryError(
                502, "upstream_failed", f"GitHub API not reachable: {type(error).__name__}"
            ) from error
        if response.status_code == 304 and kept is not None:
            self._put(key, _Kept(self._clock(), 200, kept.data, kept.etag))
            return kept.data, "upstream"
        if response.status_code in (403, 429) and _limited(response):
            if kept is not None:
                return kept.data, "cache"
            wait = _reset_in(response)
            raise RepositoryError(
                503, "upstream_limited",
                f"GitHub's limit of requests for this address is used up: ask again in {wait} "
                "seconds (Retry-After)",
                retry_after=wait,
            )  # fmt: skip
        if response.status_code == 404:
            self._put(key, _Kept(self._clock(), 200, []))
            return [], "upstream"
        if response.status_code != 200:
            if kept is not None:
                return kept.data, "cache"
            raise RepositoryError(
                502, "upstream_failed", f"GitHub API answered {response.status_code}"
            )
        data = self._json(response, "GitHub API")
        if not isinstance(data, list):
            raise RepositoryError(
                502, "upstream_failed", "GitHub API answered with an unexpected document"
            )
        found = [item for item in data if isinstance(item, dict)][:_MAX_ADVISORIES]
        self._put(key, _Kept(self._clock(), 200, found, response.headers.get("etag", "")))
        return found, "upstream"


def _limited(response: httpx.Response) -> bool:
    return response.status_code == 429 or response.headers.get("x-ratelimit-remaining") == "0"


def _reset_in(response: httpx.Response) -> int:
    try:
        reset = int(response.headers.get("x-ratelimit-reset", ""))
    except ValueError:
        return 60
    return max(1, min(3600, reset - int(time.time())))
