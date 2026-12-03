"""Optional forwarding to the public OSV API for ecosystems that are not mirrored.

Off by default. The address comes from the configuration only; nothing a
client sends becomes part of a host name or path except a record id, which is
checked and escaped.
"""

from __future__ import annotations

import re
import threading
from collections import OrderedDict
from typing import Any
from urllib.parse import quote

import httpx

from advisories import __version__

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}\Z")
_BATCH = 1000
_MAX_PAGES = 20
_CACHE_SIZE = 4096


class UpstreamError(Exception):
    """The OSV API did not give a usable answer."""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(message)
        self.status = status


class Upstream:
    def __init__(
        self, base_url: str, *, timeout: float = 60, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
            headers={"User-Agent": f"advisories/{__version__}"},
        )
        self._records: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def close(self) -> None:
        self._client.close()

    def _send(self, method: str, path: str, body: Any = None) -> httpx.Response:
        try:
            return self._client.request(method, path, json=body)
        except httpx.HTTPError as error:
            raise UpstreamError(f"OSV API not reachable: {type(error).__name__}") from error

    def _json(self, response: httpx.Response) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError as error:
            raise UpstreamError("OSV API answered with something that is not JSON") from error
        if not isinstance(data, dict):
            raise UpstreamError("OSV API answered with an unexpected document")
        return data

    def forward(self, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Pass one query through and hand back status and answer unchanged."""
        response = self._send("POST", path, body)
        if response.status_code >= 500:
            raise UpstreamError(f"OSV API answered {response.status_code}")
        return response.status_code, self._json(response)

    def record(self, vuln_id: str) -> dict[str, Any] | None:
        if not _ID.match(vuln_id):
            return None
        with self._lock:
            cached = self._records.get(vuln_id)
            if cached is not None:
                self._records.move_to_end(vuln_id)
                return cached
        response = self._send("GET", f"/v1/vulns/{quote(vuln_id, safe='')}")
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise UpstreamError(f"OSV API answered {response.status_code}")
        record = self._json(response)
        with self._lock:
            self._records[vuln_id] = record
            while len(self._records) > _CACHE_SIZE:
                self._records.popitem(last=False)
        return record

    def ids(self, queries: list[dict[str, Any]]) -> list[list[str]]:
        """Record ids for every query, all pages, in the order of the queries."""
        out: list[list[str]] = [[] for _ in queries]
        pending = list(enumerate(queries))
        for _ in range(_MAX_PAGES):
            if not pending:
                break
            following: list[tuple[int, dict[str, Any]]] = []
            for start in range(0, len(pending), _BATCH):
                chunk = pending[start : start + _BATCH]
                response = self._send("POST", "/v1/querybatch", {"queries": [q for _, q in chunk]})
                if response.status_code != 200:
                    raise UpstreamError(f"OSV API answered {response.status_code}")
                results = self._json(response).get("results")
                if not isinstance(results, list) or len(results) != len(chunk):
                    raise UpstreamError("OSV API answered with an unexpected document")
                for (position, query), answer in zip(chunk, results, strict=True):
                    result = answer if isinstance(answer, dict) else {}
                    for vuln in result.get("vulns") or []:
                        if isinstance(vuln, dict) and isinstance(vuln.get("id"), str):
                            out[position].append(vuln["id"])
                    token = result.get("next_page_token")
                    if isinstance(token, str) and token:
                        following.append((position, {**query, "page_token": token}))
            pending = following
        return out
