"""Shared test material: fixture records, archives and a small mirror."""

from __future__ import annotations

import gzip
import json
import zipfile
from pathlib import Path
from typing import Any

from advisories.importer import import_archive
from advisories.store import Mirror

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
