"""Compare /v1/querybatch of this service with the live api.osv.dev.

For every package list in scripts/differential/ the same queries go to both
sides and the sets of record ids are compared per package. Needs network
access and a loaded mirror; refresh the mirror right before, because every
record that changes between the refresh and the comparison shows up as a
difference.

    uv run advisories --data-dir DATA refresh
    uv run python scripts/differential.py --data-dir DATA --write docs/differential.md

api.osv.dev is asked in batches, with a pause between requests, and its
answers are cached on disk (``--cache``), so that a repeated run does not ask
again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import httpx

from advisories.timeutil import to_ns

LISTS = Path(__file__).parent / "differential"
OSV_API = "https://api.osv.dev"
AGENT = "advisories-differential/1 (compatibility test)"
MAX_PAGES = 50
WITHDRAWN = "withdrawn record that api.osv.dev still returns"
Query = dict[str, Any]
Answer = dict[str, str]  # record id -> modified


class Side(Protocol):
    def batch(self, queries: list[Query]) -> list[dict[str, Any]]: ...


class Service:
    """This service: a running instance, or the application in this process."""

    def __init__(self, arguments: argparse.Namespace) -> None:
        if arguments.url:
            self._client = httpx.Client(
                base_url=arguments.url,
                headers={"Authorization": f"Bearer {arguments.key}"},
                timeout=300,
            )
            return
        # Imported here: only needed without --url.
        from fastapi.testclient import TestClient  # noqa: PLC0415

        from advisories.api import create_app  # noqa: PLC0415
        from advisories.config import load_config  # noqa: PLC0415
        from advisories.keys import KeyStore  # noqa: PLC0415
        from advisories.store import Mirror  # noqa: PLC0415

        config = load_config(data_dir=arguments.data_dir, rate_limit_per_minute=0)
        keys = KeyStore(arguments.cache / "keys.db")
        if not any(key.name == "differential" for key in keys.list()):
            (arguments.cache / "key").write_text(keys.add("differential"))
        token = (arguments.cache / "key").read_text()
        app = create_app(config, Mirror(config.mirror_path, readonly=True), keys)
        self._client = TestClient(app, headers={"Authorization": f"Bearer {token}"})

    def batch(self, queries: list[Query]) -> list[dict[str, Any]]:
        response = self._client.post("/v1/querybatch", json={"queries": queries})
        if response.status_code != 200:
            raise SystemExit(f"this service answered {response.status_code}: {response.text[:300]}")
        results: list[dict[str, Any]] = response.json()["results"]
        return results

    def updated(self) -> dict[str, str]:
        response = self._client.get("/v1/status")
        return {
            entry["name"]: entry["updated"]
            for entry in response.json()["ecosystems"]
            if entry["updated"]
        }


class OsvDev:
    """api.osv.dev, asked politely: cached on disk, with a pause between requests."""

    def __init__(self, cache: Path, delay: float) -> None:
        self._cache = cache / "osv.dev"
        self._cache.mkdir(parents=True, exist_ok=True)
        self._delay = delay
        self._client = httpx.Client(base_url=OSV_API, headers={"User-Agent": AGENT}, timeout=120)
        self.requests = 0

    def _cached(self, key: str, method: str, path: str, body: Any = None) -> Any:
        name = hashlib.sha256(key.encode()).hexdigest()
        target = self._cache / f"{name}.json"
        if target.exists():
            return json.loads(target.read_text("utf-8"))
        for attempt in range(5):
            if self.requests:
                time.sleep(self._delay * (attempt + 1))
            self.requests += 1
            response = self._client.request(method, path, json=body)
            if response.status_code in (200, 404):
                document = {"status": response.status_code, "body": response.json()}
                target.write_text(json.dumps(document), "utf-8")
                return document
            print(f"api.osv.dev answered {response.status_code}, waiting", file=sys.stderr)
            time.sleep(30)
        raise SystemExit("api.osv.dev keeps failing; try again later")

    def batch(self, queries: list[Query]) -> list[dict[str, Any]]:
        body = {"queries": queries}
        document = self._cached(json.dumps(body, sort_keys=True), "POST", "/v1/querybatch", body)
        results: list[dict[str, Any]] = document["body"]["results"]
        return results

    def record(self, vuln_id: str) -> dict[str, Any] | None:
        document = self._cached(f"vuln:{vuln_id}", "GET", f"/v1/vulns/{vuln_id}")
        body: dict[str, Any] | None = document["body"] if document["status"] == 200 else None
        return body


def ask(side: Side, queries: list[Query], size: int) -> list[Answer]:
    """All pages of all queries: one answer (id -> modified) per query."""
    answers: list[Answer] = [{} for _ in queries]
    pending = list(enumerate(queries))
    for _ in range(MAX_PAGES):
        if not pending:
            return answers
        following: list[tuple[int, Query]] = []
        for start in range(0, len(pending), size):
            chunk = pending[start : start + size]
            results = side.batch([query for _, query in chunk])
            for (position, query), result in zip(chunk, results, strict=True):
                for entry in result.get("vulns", []):
                    answers[position][entry["id"]] = entry.get("modified", "")
                if result.get("next_page_token"):
                    following.append((position, {**query, "page_token": result["next_page_token"]}))
        pending = following
    raise SystemExit("a query did not end after 50 pages")


@dataclass
class Difference:
    package: str
    version: str
    only_here: list[str]
    only_there: list[str]
    reasons: dict[str, str] = field(default_factory=dict)

    @property
    def kind(self) -> str:
        """``withdrawn``, ``time`` or ``other``: what explains all of this difference."""
        ids = (*self.only_here, *self.only_there)
        if any(vuln_id not in self.reasons for vuln_id in ids):
            return "other"
        return "withdrawn" if WITHDRAWN in self.reasons.values() else "time"


@dataclass
class Result:
    name: str
    ecosystem: str
    source: str
    queries: int = 0
    with_findings: int = 0
    records: int = 0
    modified_differs: int = 0
    differences: list[Difference] = field(default_factory=list)

    @property
    def identical(self) -> int:
        return self.queries - len(self.differences)

    def of_kind(self, kind: str) -> list[Difference]:
        return [difference for difference in self.differences if difference.kind == kind]


def _newer(modified: str, refreshed: str) -> bool:
    try:
        return to_ns(modified) > to_ns(refreshed)
    except ValueError:
        return False


def explain(difference: Difference, theirs: Answer, osv: OsvDev, refreshed: str) -> None:
    """Mark the ids whose difference comes from a change after the mirror's last refresh."""
    for vuln_id in difference.only_there:
        if _newer(theirs.get(vuln_id, ""), refreshed):
            difference.reasons[vuln_id] = "changed at api.osv.dev after the refresh of the mirror"
            continue
        record = osv.record(vuln_id)
        if record is not None and record.get("withdrawn"):
            difference.reasons[vuln_id] = WITHDRAWN
    for vuln_id in difference.only_here:
        record = osv.record(vuln_id)
        if record is None:
            difference.reasons[vuln_id] = "no longer at api.osv.dev"
        elif record.get("withdrawn") and _newer(record.get("modified", ""), refreshed):
            difference.reasons[vuln_id] = "withdrawn after the refresh of the mirror"
        elif _newer(record.get("modified", ""), refreshed):
            difference.reasons[vuln_id] = "changed at api.osv.dev after the refresh of the mirror"


def compare(
    path: Path, service: Service, osv: OsvDev, size: int, refreshed: dict[str, str]
) -> Result:
    lines = path.read_text("utf-8").splitlines()
    rows = [line.split("\t") for line in lines if line and not line.startswith("#")]
    result = Result(path.stem, rows[0][0], lines[0].lstrip("# "))
    queries = [
        {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
        for ecosystem, name, version in rows
    ]
    ours, theirs = ask(service, queries, size), ask(osv, queries, size)
    base = result.ecosystem.split(":")[0]
    for (_, name, version), mine, other in zip(rows, ours, theirs, strict=True):
        result.queries += 1
        result.with_findings += bool(other)
        result.records += len(other)
        result.modified_differs += sum(
            1 for vuln_id in mine.keys() & other.keys() if mine[vuln_id] != other[vuln_id]
        )
        if mine.keys() != other.keys():
            difference = Difference(
                name,
                version,
                sorted(mine.keys() - other.keys()),
                sorted(other.keys() - mine.keys()),
            )
            explain(difference, other, osv, refreshed.get(base, ""))
            result.differences.append(difference)
    return result


def report(results: list[Result], refreshed: dict[str, str]) -> str:
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "# Differential test against api.osv.dev",
        "",
        f"Run on {now} with `scripts/differential.py`. The same `/v1/querybatch` queries went to "
        "this service and to api.osv.dev; an answer counts as identical when both name the same "
        "set of record ids for the package.",
        "",
        "| Package list | Ecosystem | Packages | With findings | Record ids | Identical | Share | "
        "Changed after the refresh | Withdrawn at api.osv.dev | Other |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for result in results:
        share = 100.0 * result.identical / result.queries if result.queries else 0.0
        out.append(
            f"| `{result.name}` | {result.ecosystem} | {result.queries} | {result.with_findings} | "
            f"{result.records} | {result.identical} | {share:.2f} % | "
            f"{len(result.of_kind('time'))} | {len(result.of_kind('withdrawn'))} | "
            f"{len(result.of_kind('other'))} |"
        )
    stamps = sum(result.modified_differs for result in results)
    out += [
        "",
        "The last three columns count the packages with a difference, by what explains it:",
        "",
        "- Changed after the refresh: the records in question were changed, added or withdrawn "
        "at api.osv.dev after the mirror was last refreshed (times below). The next refresh "
        "removes the difference.",
        "- Withdrawn at api.osv.dev: api.osv.dev returns a record that its own copy marks as "
        "withdrawn. This service does not return withdrawn records.",
        "- Other: explained one by one in [differences.md](differences.md).",
        "",
        f"Of the record ids both sides returned, {stamps} had a different `modified` value.",
        "",
        "Package lists:",
        "",
    ]
    out += [f"- `{result.name}`: {result.source}" for result in results]
    out += ["", "Last refresh of the mirror before the run:", ""]
    out += [
        f"- {name}: {moment}"
        for name, moment in sorted(refreshed.items())
        if any(result.ecosystem.split(":")[0] == name for result in results)
    ]
    out += ["", "## Differences", ""]
    any_difference = False
    for result in results:
        for difference in result.differences:
            any_difference = True
            out.append(f"- `{result.name}`: {difference.package} {difference.version}")
            for label, ids in (
                ("only this service", difference.only_here),
                ("only api.osv.dev", difference.only_there),
            ):
                for vuln_id in ids:
                    reason = difference.reasons.get(vuln_id, "see differences.md")
                    out.append(f"  - {label}: `{vuln_id}` ({reason})")
    if not any_difference:
        out.append("None.")
    return "\n".join(out) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-dir", type=Path, help="data directory of a loaded mirror")
    parser.add_argument("--url", help="base URL of a running service (instead of --data-dir)")
    parser.add_argument("--key", help="API key for --url")
    parser.add_argument("--cache", type=Path, default=Path(".cache/differential"))
    parser.add_argument("--only", action="append", help="only this package list (repeatable)")
    parser.add_argument("--batch", type=int, default=500, help="queries per request")
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    parser.add_argument("--write", type=Path, help="write the report to this file")
    parser.add_argument("--json", type=Path, help="write the raw results to this file")
    arguments = parser.parse_args()
    if not arguments.url and not arguments.data_dir:
        parser.error("give --data-dir or --url")
    arguments.cache.mkdir(parents=True, exist_ok=True)
    service, osv = Service(arguments), OsvDev(arguments.cache, arguments.delay)
    refreshed = service.updated()
    results = []
    for path in sorted(LISTS.glob("*.tsv")):
        if arguments.only and path.stem not in arguments.only:
            continue
        result = compare(path, service, osv, arguments.batch, refreshed)
        results.append(result)
        print(
            f"{result.name}: {result.identical}/{result.queries} identical, "
            f"{len(result.of_kind('other'))} unexplained",
            file=sys.stderr,
        )
    text = report(results, refreshed)
    if arguments.write:
        arguments.write.write_text(text, "utf-8")
    else:
        print(text)
    if arguments.json:
        raw = [
            {
                "name": result.name,
                "queries": result.queries,
                "identical": result.identical,
                "modified_differs": result.modified_differs,
                "differences": [vars(difference) for difference in result.differences],
            }
            for result in results
        ]
        arguments.json.write_text(json.dumps(raw, indent=1), "utf-8")


if __name__ == "__main__":
    main()
