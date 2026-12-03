"""Shared test material: fixture records, archives and a small mirror."""

from __future__ import annotations

import gzip
import hashlib
import json
import zipfile
from base64 import b64encode
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from advisories.importer import import_archive
from advisories.store import Mirror
from advisories.timeutil import to_ns

FIXTURES = Path(__file__).parent / "fixtures"
EPSS_DATE = "2026-12-02"
KEV_ROWS: list[tuple[str, str | None, str | None, int]] = [
    ("CVE-2099-0008", "2026-11-20", "2026-12-11", 1),
    ("CVE-2099-0003", "2026-11-21", "2026-12-12", 0),
]
EPSS_ROWS: list[tuple[str, float, float]] = [
    ("CVE-2099-0008", 0.91234, 0.998),
    ("CVE-2099-0001", 0.00213, 0.59),
    ("CVE-2099-0011", 0.01, 0.7),
]


def osvdev(name: str) -> Any:
    """A recorded answer of api.osv.dev."""
    return json.loads((FIXTURES / "osvdev" / f"{name}.json").read_text("utf-8"))


def fixture_records() -> dict[str, list[dict[str, Any]]]:
    """Every fixture record, by the ecosystem export it belongs to."""
    records: dict[str, list[dict[str, Any]]] = {}
    for directory in sorted((FIXTURES / "records").iterdir()):
        if directory.is_dir():
            records[directory.name] = [
                json.loads(path.read_text("utf-8")) for path in sorted(directory.glob("*.json"))
            ]
    records.setdefault("PyPI", []).extend(osvdev("query_pypi")["vulns"])
    records.setdefault("Debian", []).extend(osvdev("query_debian")["vulns"])
    return records


def write_archive(path: Path, records: list[dict[str, Any]]) -> Path:
    """An ``all.zip`` as the OSV exports have it: one ``<id>.json`` per record."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return path


def build_mirror(directory: Path, *, without: tuple[str, ...] = ()) -> Mirror:
    """A mirror holding the fixture records, KEV and EPSS entries."""
    mirror = Mirror(directory / "mirror.db")
    records = {name: found for name, found in fixture_records().items() if name not in without}
    mirror.ensure_sources(records)
    for name, found in records.items():
        archive = write_archive(directory / "archives" / f"{name}.zip", found)
        import_archive(mirror, name, archive, work_dir=directory / "tmp")
    mirror.replace_kev(KEV_ROWS, "2026-12-01", None)
    mirror.replace_epss(EPSS_ROWS, EPSS_DATE, None)
    return mirror


def schema(name: str) -> Any:
    with gzip.open(FIXTURES / "cyclonedx" / f"{name}.gz", "rt", encoding="utf-8") as stream:
        return json.load(stream)


# --- a stand-in for the data hosts ---


class _Broken(httpx.SyncByteStream):
    """A body that stops after ``good`` bytes, as a dropped connection does."""

    def __init__(self, content: bytes, good: int) -> None:
        self._content, self._good = content, good

    def __iter__(self) -> Iterator[bytes]:
        yield self._content[: self._good]
        raise httpx.ReadError("connection reset")


class FakeHosts:
    """Serves files the way the OSV bucket, CISA and the EPSS host do."""

    OSV = "https://data.test/osv"
    KEV = "https://kev.test/feeds/kev.json"
    EPSS = "https://epss.test/epss_scores-current.csv.gz"

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}
        self.requests: list[httpx.Request] = []
        # url -> number of bytes after which the next answer breaks off
        self.break_after: dict[str, int] = {}
        self.status: dict[str, int] = {}
        self.wrong_md5: set[str] = set()
        self.redirects: dict[str, str] = {}

    def put_ecosystem(self, name: str, records: list[dict[str, Any]], directory: Path) -> None:
        archive = write_archive(directory / f"{name}.zip", records)
        base = f"{self.OSV}/{quote(name)}"
        self.files[f"{base}/all.zip"] = archive.read_bytes()
        newest_first = sorted(records, key=lambda record: to_ns(record["modified"]), reverse=True)
        index = "".join(f"{record['modified']},{record['id']}\n" for record in newest_first)
        self.files[f"{base}/modified_id.csv"] = index.encode()
        for record in records:
            self.files[f"{base}/{quote(record['id'], safe='')}.json"] = json.dumps(record).encode()

    def put_feeds(self) -> None:
        kev = {
            "dateReleased": "2026-12-01T00:00:00Z",
            "vulnerabilities": [
                {
                    "cveID": cve, "dateAdded": added, "dueDate": due,
                    "knownRansomwareCampaignUse": "Known" if ransomware else "Unknown",
                }
                for cve, added, due, ransomware in KEV_ROWS
            ],
        }  # fmt: skip
        self.files[self.KEV] = json.dumps(kev).encode()
        lines = [f"#model_version:v1,score_date:{EPSS_DATE}T00:00:00Z", "cve,epss,percentile"]
        lines += [f"{cve},{score},{percentile}" for cve, score, percentile in EPSS_ROWS]
        self.files["https://epss.test/epss_scores-2026-12-02.csv.gz"] = gzip.compress(
            "\n".join(lines).encode()
        )
        self.redirects[self.EPSS] = "epss_scores-2026-12-02.csv.gz"

    def settings(self) -> dict[str, Any]:
        return {"osv_base_url": self.OSV, "kev_url": self.KEV, "epss_url": self.EPSS}

    def seen(self, suffix: str) -> list[httpx.Request]:
        return [request for request in self.requests if str(request.url).endswith(suffix)]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        url = str(request.url)
        if url in self.redirects:
            return httpx.Response(302, headers={"location": self.redirects[url]})
        if url in self.status:
            return httpx.Response(self.status[url])
        content = self.files.get(url)
        if content is None:
            return httpx.Response(404)
        md5 = hashlib.md5(content, usedforsecurity=False)
        etag = f'"{md5.hexdigest()}"'
        digest = (
            "AAAAAAAAAAAAAAAAAAAAAA=="
            if url in self.wrong_md5
            else b64encode(md5.digest()).decode()
        )
        headers = {
            "etag": etag,
            "x-goog-generation": str(len(content)),
            "x-goog-hash": f"md5={digest}",
        }
        if request.headers.get("if-none-match") == etag and url.startswith(self.OSV):
            return httpx.Response(304, headers=headers)
        status, body = 200, content
        offered = request.headers.get("range")
        if offered and request.headers.get("if-range") == etag:
            start = int(offered.removeprefix("bytes=").rstrip("-"))
            if start >= len(content):
                return httpx.Response(416, headers=headers)
            status, body = 206, content[start:]
        good = self.break_after.pop(url, None)
        if good is not None:
            headers["content-length"] = str(len(body))
            return httpx.Response(status, headers=headers, stream=_Broken(body, good))
        return httpx.Response(status, headers=headers, content=body)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)
