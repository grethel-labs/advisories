"""Measure /v1/report for 3,000 distribution packages against a running service.

Start the service on a loaded mirror, then:

    uv run python scripts/benchmark.py --url http://127.0.0.1:8080 --key KEY [--pid PID]

The request holds the first 3,000 packages of scripts/differential/debian-12.tsv
(source packages of Debian 12); --list names another list of that directory.
It is sent as a package list and, for Debian and Ubuntu lists, as a CycloneDX
BOM, several times each; the first answer of each form is reported separately
as "cold". With --pid (Linux) the memory of the server process is read from
/proc before and after.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

LISTS = Path(__file__).parent / "differential"


def packages(name: str, count: int) -> list[dict[str, str]]:
    rows = [
        line.split("\t")
        for line in (LISTS / f"{name}.tsv").read_text("utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    return [
        {"ecosystem": ecosystem, "name": name, "version": version}
        for ecosystem, name, version in rows[:count]
    ]


def as_bom(entries: list[dict[str, str]]) -> dict[str, Any] | None:
    distribution, _, release = entries[0]["ecosystem"].partition(":")
    if distribution not in ("Debian", "Ubuntu"):
        return None
    distro = f"{distribution.lower()}-{release.split(':')[0]}"
    components = [
        {
            "type": "library",
            "name": entry["name"],
            "version": entry["version"],
            "purl": f"pkg:deb/{distribution.lower()}/{entry['name']}@{quote(entry['version'])}"
            f"?distro={distro}",
        }
        for entry in entries
    ]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def memory(pid: int | None) -> dict[str, int]:
    if pid is None:
        return {}
    found = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(("VmRSS", "VmHWM")):
            name, value = line.split(":")
            found[name] = int(value.split()[0]) // 1024
    return found


def measure(client: httpx.Client, body: Any, runs: int, accept: str) -> dict[str, Any]:
    seconds = []
    answer: dict[str, Any] = {}
    size = 0
    for _ in range(runs):
        started = time.perf_counter()
        response = client.post("/v1/report", json=body, headers={"Accept": accept})
        seconds.append(time.perf_counter() - started)
        response.raise_for_status()
        answer, size = response.json(), len(response.content)
    warm = seconds[1:] or seconds
    return {
        "cold_s": round(seconds[0], 3),
        "warm_median_s": round(statistics.median(warm), 3),
        "warm_max_s": round(max(warm), 3),
        "answer_bytes": size,
        "findings": len(answer.get("findings", answer.get("vulnerabilities", []))),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--pid", type=int, help="process id of the server, to read its memory")
    parser.add_argument("--list", default="debian-12", help="package list to send")
    parser.add_argument("--packages", type=int, default=3000)
    parser.add_argument("--runs", type=int, default=6)
    arguments = parser.parse_args()
    client = httpx.Client(
        base_url=arguments.url, headers={"Authorization": f"Bearer {arguments.key}"}, timeout=300
    )
    entries = packages(arguments.list, arguments.packages)
    result: dict[str, Any] = {
        "list_name": arguments.list,
        "packages": len(entries),
        "memory_before_mb": memory(arguments.pid),
    }
    result["list"] = measure(client, {"packages": entries}, arguments.runs, "application/json")
    bom = as_bom(entries)
    if bom is not None:
        result["bom"] = measure(client, bom, arguments.runs, "application/json")
        result["bom_to_cyclonedx"] = measure(
            client, bom, arguments.runs, "application/vnd.cyclonedx+json"
        )
    result["memory_after_mb"] = memory(arguments.pid)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
