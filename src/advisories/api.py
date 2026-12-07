"""The HTTP interface."""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.gzip import GZipMiddleware

from advisories import __version__, cyclonedx, log, schemas, tls
from advisories.config import Config
from advisories.engine import (
    NotLoaded,
    NotMirrored,
    PackageQuery,
    Unanswerable,
    UnknownEcosystem,
    match_package,
    source_for,
)
from advisories.keys import Key, KeyStore
from advisories.limits import RateLimiter
from advisories.metrics import Metrics
from advisories.progress import read_progress
from advisories.purl import InvalidPurl, UnmappedPurl, resolve_purl
from advisories.report import (
    InvalidRequest,
    TooManyPackages,
    build_report,
    items_from_list,
    lister,
)
from advisories.repositories import GIT, Repositories, RepositoryError
from advisories.store import Mirror, Source, View
from advisories.timeutil import age_seconds, now_iso
from advisories.upstream import Upstream, UpstreamError

SOURCE_HEADER = "X-Advisories-Source"
# Reports with more findings than this are sent in pieces instead of as one block.
STREAM_FINDINGS = 2000
QUERY_PAGE = 3000
BATCH_PAGE = 1000
PAGE_BYTES = 32 * 1024 * 1024
# How long a report waits for a free place before it is refused with 503.
REPORT_WAIT_SECONDS = 60.0
REPORT_RETRY_AFTER = "30"
MAX_THREATS = 1000
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,7}")
_MAX_FIELD = 1024
_INVALID_ARGUMENT, _NOT_FOUND, _UNIMPLEMENTED, _UNAVAILABLE = 3, 5, 12, 14


class RefreshControl(Protocol):
    def trigger(self, *, full: bool = False) -> bool: ...

    def running(self) -> bool: ...

    def describe(self) -> dict[str, Any]: ...


class _NoRefresh:
    def trigger(self, *, full: bool = False) -> bool:
        return False

    def running(self) -> bool:
        return False

    def describe(self) -> dict[str, Any]:
        return {}


class ApiError(Exception):
    def __init__(
        self, status: int, code: str, message: str, *, grpc: int | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:  # fmt: skip
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.grpc = grpc
        self.headers = headers or {}

    def response(self) -> JSONResponse:
        body: dict[str, Any] = {}
        if self.grpc is not None:
            # The form api.osv.dev uses, so that OSV clients can read the error.
            body.update(code=self.grpc, message=self.message)
        body["error"] = {"code": self.code, "message": self.message}
        return JSONResponse(body, status_code=self.status, headers=self.headers)


def _invalid(message: str) -> ApiError:
    return ApiError(400, "invalid_query", message, grpc=_INVALID_ARGUMENT)


def _unanswerable(error: Unanswerable) -> ApiError:
    if isinstance(error, UnknownEcosystem):
        return _invalid("invalid ecosystem")
    if isinstance(error, NotLoaded):
        return ApiError(
            503, "not_loaded",
            f"{error.ecosystem} is mirrored but has no data yet: its first load is under way "
            "(see GET /v1/status); ask again later",
            grpc=_UNAVAILABLE, headers={"Retry-After": "60"},
        )  # fmt: skip
    return ApiError(
        501, "not_mirrored",
        f"{error.ecosystem} is not mirrored and forwarding to the OSV API is switched off: "
        "add it to ADVISORIES_ECOSYSTEMS, or set ADVISORIES_UPSTREAM=true",
        grpc=_UNIMPLEMENTED,
    )  # fmt: skip


def _commit_query() -> ApiError:
    return ApiError(
        501, "not_mirrored",
        "queries by commit are answered only when forwarding to the OSV API is switched on",
        grpc=_UNIMPLEMENTED,
    )  # fmt: skip


@dataclass(frozen=True)
class _Query:
    package: PackageQuery | None  # None: a query this service can only forward
    after: str | None
    raw: dict[str, Any]


def _encode_token(vuln_id: str) -> str:
    return base64.urlsafe_b64encode(vuln_id.encode()).decode().rstrip("=")


def _decode_token(token: Any) -> str | None:
    if token is None or token == "":
        return None
    if not isinstance(token, str) or len(token) > _MAX_FIELD:
        raise _invalid("invalid page_token")
    try:
        padded = token.replace("-", "+").replace("_", "/") + "=" * (-len(token) % 4)
        return base64.b64decode(padded, validate=True).decode()
    except (binascii.Error, UnicodeDecodeError) as error:
        raise _invalid("invalid page_token") from error


def _field(container: dict[str, Any], key: str) -> str | None:
    value = container.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > _MAX_FIELD:
        raise _invalid(f"invalid {key}")
    return value


def _parse_query(raw: Any, view: View) -> _Query:
    if not isinstance(raw, dict):
        raise _invalid("invalid query")
    version = _field(raw, "version")
    if _field(raw, "commit") is not None:
        if version is not None:
            raise _invalid("invalid query: commit and version are both set")
        return _Query(None, None, raw)
    package = raw.get("package")
    if not isinstance(package, dict):
        raise _invalid("invalid query")
    name, ecosystem, purl = (_field(package, key) for key in ("name", "ecosystem", "purl"))
    if purl is not None:
        if name is not None or ecosystem is not None:
            raise _invalid("name specified in a PURL query")
        try:
            resolved = resolve_purl(purl, lister(view))
        except InvalidPurl as error:
            raise _invalid("invalid purl") from error
        except UnmappedPurl as error:
            raise _invalid(f"no OSV ecosystem is known for this purl ({error.label})") from error
        if resolved.query.version is not None and version is not None:
            raise _invalid("version specified in params and PURL query")
        query = resolved.query
        if version is not None:
            query = PackageQuery(query.ecosystem, query.name, version, query.expanded)
    else:
        if name is None:
            raise _invalid("invalid query")
        if ecosystem is None:
            raise _invalid("invalid query: an ecosystem is required")
        query = PackageQuery(ecosystem, name, version)
    token = raw.get("page_token")
    try:
        source_for(view, query.ecosystem)
    except NotMirrored:
        # The token belongs to the OSV API and goes back to it unread.
        return _Query(query, None, _forwardable(query, token))
    except Unanswerable:
        pass
    return _Query(query, _decode_token(token), raw)


def _batch_time(modified: str) -> str:
    """A modification time the way ``querybatch`` of api.osv.dev prints it.

    api.osv.dev keeps microseconds and prints them as protobuf does: no
    fraction, three digits or six digits, whichever is the shortest exact form.
    """
    head, dot, fraction = modified.rstrip("Zz").partition(".")
    if not dot or not fraction.isdigit():
        return modified
    micros = fraction[:6].ljust(6, "0")
    if micros == "000000":
        return f"{head}Z"
    return f"{head}.{micros[:3]}Z" if micros.endswith("000") else f"{head}.{micros}Z"


def _forwardable(query: PackageQuery, token: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"package": {"name": query.name, "ecosystem": query.ecosystem}}
    if query.version is not None:
        out["version"] = query.version
    if isinstance(token, str) and token:
        out["page_token"] = token[:_MAX_FIELD]
    return out


def _page(view: View, query: PackageQuery, after: str | None, size: int) -> tuple[list[str], bool]:
    """One page of record ids for a query, and whether more follow."""
    ids = [hit.vuln_id for hit in match_package(view, query)]
    if after is not None:
        ids = [vuln_id for vuln_id in ids if vuln_id > after]
    return ids[:size], len(ids) > size


class Service:
    """What the handlers need, bound together."""

    def __init__(
        self, config: Config, mirror: Mirror, keys: KeyStore, upstream: Upstream | None,
        refresher: RefreshControl, *, repositories: Repositories | None = None,
    ) -> None:  # fmt: skip
        self.config = config
        self.mirror = mirror
        self.keys = keys
        self.upstream = upstream
        self.repositories = repositories
        self.refresher = refresher
        self.limiter = RateLimiter(config.rate_limit_per_minute)
        self.metrics = Metrics(mirror, refresher.running)

    # --- OSV ---

    def _forward(self, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        assert self.upstream is not None
        try:
            return self.upstream.forward(path, body)
        except UpstreamError as error:
            raise ApiError(502, "upstream_failed", str(error), grpc=_UNAVAILABLE) from error

    def query(self, body: Any) -> Response:
        with self.mirror.view() as view:
            query = _parse_query(body, view)
            if (
                query.package is not None
                and query.package.ecosystem == GIT
                and self.repositories is not None
            ):
                return self._repository_query(query.raw)
            if query.package is None:
                if self.upstream is None:
                    raise _commit_query()
                return self._forwarded_query(query.raw)
            try:
                source = source_for(view, query.package.ecosystem)
            except NotMirrored as error:
                if self.upstream is None:
                    raise _unanswerable(error) from error
                return self._forwarded_query(query.raw)
            except Unanswerable as error:
                raise _unanswerable(error) from error
            ids, more = _page(view, query.package, query.after, QUERY_PAGE)
            records: list[bytes] = []
            size = 0
            last: str | None = None
            for vuln_id in ids:
                record = view.record(vuln_id, source)
                if record is None:
                    continue
                if records and size + len(record) > PAGE_BYTES:
                    more = True
                    break
                records.append(record)
                size += len(record)
                last = vuln_id
        self.metrics.packages.labels("query", "mirror").inc()
        parts = []
        if records:
            parts.append(b'"vulns":[' + b",".join(records) + b"]")
        if more and last is not None:
            parts.append(b'"next_page_token":' + json.dumps(_encode_token(last)).encode())
        return Response(
            b"{" + b",".join(parts) + b"}",
            media_type="application/json",
            headers={SOURCE_HEADER: "mirror"},
        )

    def _forwarded_query(self, body: dict[str, Any]) -> Response:
        status, answer = self._forward("/v1/query", body)
        self.metrics.packages.labels("query", "upstream").inc()
        return JSONResponse(answer, status_code=status, headers={SOURCE_HEADER: "upstream"})

    def _repository_query(self, body: dict[str, Any]) -> Response:
        """A git repository at a tag: OSV's answer, kept for a while (see repositories)."""
        assert self.repositories is not None
        try:
            status, answer, source = self.repositories.git_query(body)
        except RepositoryError as error:
            raise ApiError(error.status, error.code, str(error), grpc=_UNAVAILABLE) from error
        self.metrics.packages.labels("query", "upstream").inc()
        return JSONResponse(answer, status_code=status, headers={SOURCE_HEADER: _said(source)})

    def repository_advisories(self, owner: str, name: str) -> Response:
        if self.repositories is None:
            raise ApiError(
                501, "not_mirrored",
                "questions about repositories are switched off: set ADVISORIES_REPOSITORIES=true",
            )  # fmt: skip
        try:
            found, source = self.repositories.github_advisories(owner, name)
        except RepositoryError as error:
            headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
            raise ApiError(error.status, error.code, str(error), headers=headers) from error
        return JSONResponse(
            {"repository": f"{owner}/{name}", "advisories": found},
            headers={SOURCE_HEADER: _said(source)},
        )

    def _batch_entry(self, view: View, raw: Any) -> tuple[_Query, Source | None]:
        """A query of a batch and the source that answers it (None: forward it)."""
        query = _parse_query(raw, view)
        if query.package is None:
            if self.upstream is None:
                raise _commit_query()
            return query, None
        try:
            return query, source_for(view, query.package.ecosystem)
        except NotMirrored as error:
            if self.upstream is None:
                raise _unanswerable(error) from error
            return query, None
        except Unanswerable as error:
            raise _unanswerable(error) from error

    def querybatch(self, body: Any) -> Response:
        queries = body.get("queries") if isinstance(body, dict) else None
        if not isinstance(queries, list):
            raise _invalid("invalid query: a list of queries is required")
        if len(queries) > self.config.max_batch_queries:
            raise _invalid(f"too many queries: the limit is {self.config.max_batch_queries}")
        results: list[dict[str, Any]] = [{} for _ in queries]
        forwarded: list[tuple[int, dict[str, Any]]] = []
        answered = 0
        with self.mirror.view() as view:
            for position, raw in enumerate(queries):
                try:
                    query, source = self._batch_entry(view, raw)
                except ApiError as error:
                    error.message = f"error in query at index {position}: {error.message}"
                    raise
                if source is None or query.package is None:
                    forwarded.append((position, query.raw))
                    continue
                answered += 1
                ids, more = _page(view, query.package, query.after, BATCH_PAGE)
                vulns = []
                for vuln_id in ids:
                    modified = view.modified(source, vuln_id)
                    if modified is not None:
                        vulns.append({"id": vuln_id, "modified": _batch_time(modified)})
                if vulns:
                    results[position]["vulns"] = vulns
                if more and ids:
                    results[position]["next_page_token"] = _encode_token(ids[-1])
        if forwarded:
            status, answer = self._forward("/v1/querybatch", {"queries": [q for _, q in forwarded]})
            theirs = answer.get("results")
            if status != 200 or not isinstance(theirs, list) or len(theirs) != len(forwarded):
                if 400 <= status < 500:
                    return JSONResponse(
                        answer, status_code=status, headers={SOURCE_HEADER: "upstream"}
                    )
                raise ApiError(
                    502, "upstream_failed", "The OSV API gave an unexpected answer",
                    grpc=_UNAVAILABLE,
                )  # fmt: skip
            for (position, _), result in zip(forwarded, theirs, strict=True):
                results[position] = result if isinstance(result, dict) else {}
        self.metrics.packages.labels("querybatch", "mirror").inc(answered)
        self.metrics.packages.labels("querybatch", "upstream").inc(len(forwarded))
        paths = [name for name, used in (("mirror", answered), ("upstream", forwarded)) if used]
        return JSONResponse(
            {"results": results}, headers={SOURCE_HEADER: ",".join(paths) or "mirror"}
        )

    def vuln(self, vuln_id: str) -> Response:
        if len(vuln_id) <= 128:
            with self.mirror.view() as view:
                record = view.record(vuln_id)
            if record is not None:
                return Response(
                    record, media_type="application/json", headers={SOURCE_HEADER: "mirror"}
                )
            if self.upstream is not None:
                try:
                    found = self.upstream.record(vuln_id)
                except UpstreamError as error:
                    raise ApiError(502, "upstream_failed", str(error), grpc=_UNAVAILABLE) from error
                if found is not None:
                    return JSONResponse(found, headers={SOURCE_HEADER: "upstream"})
        raise ApiError(404, "not_found", "Vulnerability not found", grpc=_NOT_FOUND)

    # --- threats ---

    def threats(self, body: Any) -> JSONResponse:
        """KEV and EPSS of CVE ids, for flaws a caller learned of elsewhere (the
        advisories of a source repository)."""
        cves = body.get("cves") if isinstance(body, dict) else None
        if (
            not isinstance(cves, list)
            or len(cves) > MAX_THREATS
            or not all(isinstance(cve, str) and CVE_ID.fullmatch(cve) for cve in cves)
        ):
            raise ApiError(
                422, "invalid_body",
                f"cves: a list of at most {MAX_THREATS} CVE ids such as CVE-2024-3094",
            )  # fmt: skip
        unique = list(dict.fromkeys(cves))
        with self.mirror.view() as view:
            kev, epss, feeds = view.kev(unique), view.epss(unique), view.feeds()
        epss_date = feeds["epss"].data_date if "epss" in feeds else None
        threats = []
        for cve in unique:
            listed = kev.get(cve)
            scored = epss.get(cve)
            threats.append({
                "cve": cve,
                "kev": {
                    "listed": listed is not None,
                    "date_added": listed.date_added if listed else None,
                    "due_date": listed.due_date if listed else None,
                    "ransomware": bool(listed and listed.ransomware),
                },
                "epss": None if scored is None else {
                    "score": scored.score, "percentile": scored.percentile, "date": epss_date,
                },
            })  # fmt: skip
        updated = {name: feeds[name].updated if name in feeds else None for name in ("kev", "epss")}
        return JSONResponse({"threats": threats, "updated": updated})

    # --- report ---

    def report(self, body: Any, accept: str, key: Key) -> Response:
        if not isinstance(body, dict):
            raise ApiError(422, "invalid_body", "the body must be a JSON object")
        limit = self.config.max_report_packages
        started = time.perf_counter()
        with self.mirror.view() as view:
            try:
                if cyclonedx.is_bom(body):
                    items = cyclonedx.items_from_bom(body, lister(view), limit)
                else:
                    items = items_from_list(body, lister(view), limit)
            except TooManyPackages as error:
                raise ApiError(413, "too_many_packages", str(error)) from error
            except InvalidRequest as error:
                raise ApiError(422, "invalid_body", str(error)) from error
            report = build_report(view, items, self.upstream)
        for entry in report.coverage:
            self.metrics.packages.labels("report", entry["source"]).inc(entry["packages"])
        log.event(
            "report",
            key=key.name,
            packages=len(report.packages),
            findings=len(report.findings),
            coverage={entry["ecosystem"]: entry["source"] for entry in report.coverage},
            seconds=round(time.perf_counter() - started, 3),
        )
        if log.debug_enabled():
            names = [f"{item.ecosystem}/{item.name}@{item.version}" for item in report.packages]
            log.event("report packages", level=logging.DEBUG, key=key.name, packages=names)
        paths = sorted({entry["source"] for entry in report.coverage} - {"none"})
        headers = {SOURCE_HEADER: ",".join(paths) or "none"}
        if cyclonedx.MEDIA_TYPE in accept:
            return Response(
                json.dumps(cyclonedx.to_vdr(report), ensure_ascii=False).encode(),
                media_type=f"{cyclonedx.MEDIA_TYPE}; version={cyclonedx.SPEC_VERSION}",
                headers=headers,
            )
        if len(report.findings) > STREAM_FINDINGS:
            return StreamingResponse(
                report.chunks(), media_type="application/json", headers=headers
            )
        return Response(
            json.dumps(report.as_json(), ensure_ascii=False).encode(),
            media_type="application/json",
            headers=headers,
        )

    # --- state ---

    def ready(self) -> bool:
        with self.mirror.view() as view:
            sources = view.sources
        return all(
            name in sources and sources[name].loaded for name in self.config.ecosystems
        ) and bool(self.config.ecosystems)

    def status(self, key: Key) -> dict[str, Any]:
        with self.mirror.view() as view:
            sources = sorted(view.sources.values(), key=lambda source: source.name)
            feeds = sorted(view.feeds().values(), key=lambda feed: feed.name)
        admin = key.is_admin
        ecosystems = []
        for source in sources:
            entry: dict[str, Any] = {
                "name": source.name,
                "loaded": source.loaded,
                "updated": source.updated,
                "age_seconds": _whole(age_seconds(source.updated)),
                "records": source.records,
            }
            if admin:
                entry.update(
                    packages=source.groups,
                    full_load=source.full_load,
                    attempted=source.attempted,
                    error=source.error,
                    object_version=source.object_version,
                    ecosystems=len(source.ecosystems),
                )
            ecosystems.append(entry)
        feed_entries = []
        for feed in feeds:
            entry = {
                "name": feed.name,
                "updated": feed.updated,
                "age_seconds": _whole(age_seconds(feed.updated)),
                "data_date": feed.data_date,
                "records": feed.records,
            }
            if admin:
                entry.update(attempted=feed.attempted, error=feed.error)
            feed_entries.append(entry)
        progress = read_progress(self.config.work_dir)
        refresh: dict[str, Any] = {
            # also true for a refresh started with `advisories refresh` next to the server
            "running": self.refresher.running() or progress is not None,
            "interval_seconds": self.config.refresh_interval,
            "progress": progress,
        }
        status: dict[str, Any] = {
            "version": __version__,
            "ready": self.ready(),
            "generated": now_iso(),
            "upstream": self.upstream is not None,
            "repositories": self.repositories is not None,
            "refresh": refresh,
            "ecosystems": ecosystems,
            "feeds": feed_entries,
        }
        if admin:
            refresh.update(self.refresher.describe())
            status["data_hosts"] = self.config.data_hosts()
            status["tls"] = {"mode": self.config.tls_mode}
            if self.config.tls_mode == "auto":
                status["tls"].update(tls.describe(tls.Files(self.config.tls_dir)))
            status["mirror_bytes"] = _file_size(self.mirror)
            status["keys"] = sum(1 for entry in self.keys.list() if entry.revoked is None)
            status["limits"] = {
                "max_body_bytes": self.config.max_body_bytes,
                "max_batch_queries": self.config.max_batch_queries,
                "max_report_packages": self.config.max_report_packages,
                "max_concurrent_reports": self.config.max_concurrent_reports,
                "rate_limit_per_minute": self.config.rate_limit_per_minute,
            }
        return status


def _whole(value: float | None) -> int | None:
    return None if value is None else int(value)


def _file_size(mirror: Mirror) -> int:
    total = 0
    for suffix in ("", "-wal"):
        path = mirror.path.with_name(mirror.path.name + suffix)
        if path.exists():
            total += path.stat().st_size
    return total


async def _read_json(request: Request, limit: int, *, status: int, grpc: int | None) -> Any:
    """The request body as JSON, refusing bodies over the limit while they arrive."""
    too_large = ApiError(
        413, "body_too_large",
        f"the body is larger than {limit} bytes: send the packages in several requests, "
        "or raise ADVISORIES_MAX_BODY_BYTES",
    )  # fmt: skip
    encoding = request.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in ("", "identity"):
        raise ApiError(
            415, "unsupported_encoding",
            "compressed request bodies are not accepted: send the body without Content-Encoding",
        )  # fmt: skip
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise too_large
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise too_large
        chunks.append(chunk)
    try:
        return json.loads(b"".join(chunks))
    except (ValueError, RecursionError) as error:
        raise ApiError(status, "invalid_body", "the body is not valid JSON", grpc=grpc) from error


def _body_schema(model: type[Any]) -> dict[str, Any]:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


_ERRORS: dict[int | str, dict[str, Any]] = {
    401: {"model": schemas.Error, "description": "No key, or a key that is not valid."},
    429: {"model": schemas.Error, "description": "Rate limit reached; see `Retry-After`."},
}
_OSV_ERRORS: dict[int | str, dict[str, Any]] = {
    **_ERRORS,
    400: {"model": schemas.OsvError, "description": "Invalid query."},
    413: {"model": schemas.Error, "description": "Body too large."},
    501: {"model": schemas.OsvError, "description": "Ecosystem not mirrored."},
    503: {"model": schemas.OsvError, "description": "Ecosystem not loaded yet."},
}


def _said(source: str) -> str:
    """What the source header says: a kept answer came from upstream too."""
    return "upstream" if source in ("upstream", "cache") else source


def create_app(
    config: Config, mirror: Mirror, keys: KeyStore, *, upstream: Upstream | None = None,
    refresher: RefreshControl | None = None, repositories: Repositories | None = None,
) -> FastAPI:  # fmt: skip
    service = Service(
        config, mirror, keys, upstream, refresher or _NoRefresh(), repositories=repositories
    )
    app = FastAPI(
        title="advisories",
        version=__version__,
        summary="Known vulnerabilities for lists of packages, from a local mirror of OSV data.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        license_info={"name": "Apache-2.0", "identifier": "Apache-2.0"},
    )
    app.state.service = service
    app.add_middleware(GZipMiddleware, minimum_size=1024)
    bearer = HTTPBearer(auto_error=False, description="An API key (`advisories key add NAME`).")
    # Building a report holds its findings in memory; this bounds how many are built at once.
    reports = asyncio.Semaphore(config.max_concurrent_reports)

    @app.middleware("http")
    async def observe(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        started = time.perf_counter()
        response = await call_next(request)
        route = request.scope.get("route")
        template = getattr(route, "path", "unmatched")
        seconds = time.perf_counter() - started
        service.metrics.requests.labels(template, request.method, str(response.status_code)).inc()
        service.metrics.duration.labels(template).observe(seconds)
        if template not in ("/healthz", "/readyz", "/metrics"):
            log.event(
                "request",
                method=request.method,
                route=template,
                status=response.status_code,
                seconds=round(seconds, 4),
                key=getattr(request.state, "key_name", None),
            )
        return response

    @app.exception_handler(ApiError)
    async def on_api_error(request: Request, error: ApiError) -> JSONResponse:
        return error.response()

    @app.exception_handler(StarletteHTTPException)
    async def on_http_error(request: Request, error: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(error.status_code, "error")
        return ApiError(error.status_code, code, str(error.detail)).response()

    @app.exception_handler(RequestValidationError)
    async def on_invalid(request: Request, error: RequestValidationError) -> JSONResponse:
        return ApiError(422, "invalid_request", "the request is not valid").response()

    def authenticate(
        request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)
    ) -> Key:
        key = None
        if credentials is not None and credentials.scheme.lower() == "bearer":
            key = keys.authenticate(credentials.credentials)
        if key is None:
            service.metrics.rejected.labels("unauthorized").inc()
            raise ApiError(
                401, "unauthorized",
                "a valid API key is required: send it as `Authorization: Bearer <key>`; "
                "`advisories key add NAME` makes one",
                headers={"WWW-Authenticate": "Bearer"},
            )  # fmt: skip
        request.state.key_name = key.name
        wait = service.limiter.check(key.name)
        if wait:
            service.metrics.rejected.labels("rate_limited").inc()
            raise ApiError(
                429, "rate_limited",
                f"too many requests for this key: wait {wait} seconds (Retry-After), or raise "
                "ADVISORIES_RATE_LIMIT_PER_MINUTE",
                headers={"Retry-After": str(wait)},
            )  # fmt: skip
        return key

    def admin(key: Key = Depends(authenticate)) -> Key:
        if not key.is_admin:
            service.metrics.rejected.labels("forbidden").inc()
            raise ApiError(
                403, "forbidden",
                "this needs a key with the admin scope: `advisories key add NAME --scope admin`",
            )  # fmt: skip
        return key

    @app.get("/healthz", response_model=schemas.Health, tags=["state"])
    def healthz() -> dict[str, str]:
        """The process answers. No key needed."""
        return {"status": "ok"}

    @app.get(
        "/readyz", response_model=schemas.Health, tags=["state"],
        responses={503: {"model": schemas.Health, "description": "Data is still missing."}},
    )  # fmt: skip
    def readyz() -> JSONResponse:
        """Every configured ecosystem has data. No key needed."""
        if service.ready():
            return JSONResponse({"status": "ready"})
        return JSONResponse({"status": "loading"}, status_code=503)

    @app.post(
        "/v1/query", tags=["osv"], response_model=schemas.OsvVulnerabilityList,
        responses=_OSV_ERRORS, openapi_extra=_body_schema(schemas.OsvQuery),
    )  # fmt: skip
    async def query(request: Request, key: Key = Depends(authenticate)) -> Response:
        """Records that affect one package version (OSV API v1)."""
        body = await _read_json(request, config.max_body_bytes, status=400, grpc=3)
        return await run_in_threadpool(service.query, body)

    @app.post(
        "/v1/querybatch", tags=["osv"], response_model=schemas.OsvBatchAnswer,
        responses=_OSV_ERRORS, openapi_extra=_body_schema(schemas.OsvBatchQuery),
    )  # fmt: skip
    async def querybatch(request: Request, key: Key = Depends(authenticate)) -> Response:
        """Ids and modification times for many queries at once (OSV API v1)."""
        body = await _read_json(request, config.max_body_bytes, status=400, grpc=3)
        return await run_in_threadpool(service.querybatch, body)

    @app.get(
        "/v1/vulns/{vuln_id:path}", tags=["osv"], response_model=dict[str, Any],
        responses={**_ERRORS, 404: {"model": schemas.OsvError, "description": "Not held."}},
    )  # fmt: skip
    def vuln(vuln_id: str, key: Key = Depends(authenticate)) -> Response:
        """One OSV record, unmodified (OSV API v1)."""
        return service.vuln(vuln_id)

    @app.get(
        "/v1/repositories/github/{owner}/{name}/advisories", tags=["repositories"],
        response_model=schemas.RepositoryAdvisories,
        responses={
            **_ERRORS,
            400: {"model": schemas.Error, "description": "Not a GitHub owner and name."},
            501: {"model": schemas.Error, "description": "Switched off."},
            502: {"model": schemas.Error, "description": "GitHub did not answer."},
            503: {"model": schemas.Error, "description": "GitHub's limit; see `Retry-After`."},
        },
    )  # fmt: skip
    def repository_advisories(owner: str, name: str, key: Key = Depends(authenticate)) -> Response:
        """The security advisories GitHub publishes for a repository, as GitHub writes
        them. Kept for `repository_cache` seconds; a repository GitHub does not know has
        none."""
        return service.repository_advisories(owner, name)

    @app.post(
        "/v1/threats", tags=["report"], response_model=schemas.ThreatsAnswer,
        responses={**_ERRORS, 422: {"model": schemas.Error, "description": "Invalid body."}},
        openapi_extra=_body_schema(schemas.ThreatsRequest),
    )  # fmt: skip
    async def threats(request: Request, key: Key = Depends(authenticate)) -> Response:
        """KEV and EPSS of up to 1000 CVE ids, from the mirrored feeds: for flaws known
        from elsewhere, such as the advisories of a source repository."""
        body = await _read_json(request, 64 * 1024, status=422, grpc=None)
        return await run_in_threadpool(service.threats, body)

    @app.post(
        "/v1/report", tags=["report"], response_model=schemas.ReportAnswer,
        responses={
            **_ERRORS,
            413: {"model": schemas.Error, "description": "Body too large."},
            422: {"model": schemas.Error, "description": "Invalid body."},
            503: {"model": schemas.Error, "description": "Busy; see `Retry-After`."},
        },
        openapi_extra=_body_schema(schemas.ReportRequest),
    )  # fmt: skip
    async def report(request: Request, key: Key = Depends(authenticate)) -> Response:
        """Findings for a package list or a CycloneDX BOM, with KEV and EPSS.

        With `Accept: application/vnd.cyclonedx+json` the answer is a CycloneDX
        BOM with `vulnerabilities`.
        """
        try:
            await asyncio.wait_for(reports.acquire(), REPORT_WAIT_SECONDS)
        except TimeoutError:
            service.metrics.rejected.labels("busy").inc()
            raise ApiError(
                503, "busy",
                f"{config.max_concurrent_reports} reports are being built and none finished "
                f"within {int(REPORT_WAIT_SECONDS)} seconds: send this one again after "
                "Retry-After seconds, or raise ADVISORIES_MAX_CONCURRENT_REPORTS",
                headers={"Retry-After": REPORT_RETRY_AFTER},
            ) from None  # fmt: skip
        try:
            body = await _read_json(request, config.max_body_bytes, status=422, grpc=None)
            accept = request.headers.get("accept", "")
            return await run_in_threadpool(service.report, body, accept, key)
        finally:
            reports.release()

    @app.get("/v1/status", tags=["state"], response_model=schemas.StatusAnswer, responses=_ERRORS)
    def status(key: Key = Depends(authenticate)) -> JSONResponse:
        """Age and size of the mirrored data. Keys with the admin scope see more."""
        return JSONResponse(service.status(key))

    @app.post(
        "/v1/refresh", tags=["state"], response_model=schemas.RefreshAnswer, status_code=202,
        responses={
            **_ERRORS,
            403: {"model": schemas.Error, "description": "Not an admin key."},
            409: {"model": schemas.Error, "description": "A refresh is running already."},
        },
        openapi_extra={
            "requestBody": {
                "required": False,
                "content": {
                    "application/json": {"schema": schemas.RefreshRequest.model_json_schema()}
                },
            }
        },
    )  # fmt: skip
    async def refresh(request: Request, key: Key = Depends(admin)) -> JSONResponse:
        """Start a refresh now. Admin scope."""
        full = False
        if request.headers.get("content-length", "0") not in ("", "0"):
            body = await _read_json(request, 4096, status=422, grpc=None)
            full = isinstance(body, dict) and body.get("full") is True
        if not service.refresher.trigger(full=full):
            raise ApiError(
                409, "refresh_running",
                "a refresh is running already: GET /v1/status shows its progress",
            )  # fmt: skip
        log.event("refresh requested", key=key.name, full=full)
        return JSONResponse({"started": True}, status_code=202)

    @app.get(
        "/metrics", tags=["state"], responses={**_ERRORS, 200: {"content": {"text/plain": {}}}}
    )
    def metrics(request: Request, key: Key = Depends(authenticate)) -> Response:
        """Prometheus / OpenMetrics text."""
        body, content_type = service.metrics.render(request.headers.get("accept", ""))
        return Response(body, media_type=content_type)

    @app.get("/openapi.json", include_in_schema=False)
    def openapi(key: Key = Depends(authenticate)) -> JSONResponse:
        return JSONResponse(app.openapi())

    return app
