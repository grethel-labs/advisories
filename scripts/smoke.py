"""Query a running service that holds the test fixtures and check the answers.

Used by the image smoke test in CI (see .github/workflows/ci.yml), where it
runs inside a second container of the image. It needs only what the image
contains.

    python scripts/smoke.py --url http://advisories:8080 --key KEY
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Any

import httpx

WIDGET = {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"}
WIDGET_ID = "GHSA-0000-test-0008"


def check(condition: bool, what: str, detail: Any = "") -> None:
    if not condition:
        print(f"FAILED: {what} {detail}", file=sys.stderr)
        raise SystemExit(1)
    print(f"ok: {what}")


def wait_until_ready(client: httpx.Client, seconds: int) -> None:
    deadline = time.monotonic() + seconds
    last: Any = None
    while time.monotonic() < deadline:
        try:
            response = client.get("/readyz")
            last = response.text
            if response.status_code == 200:
                return
        except httpx.HTTPError as error:
            last = error
        time.sleep(1)
    check(False, f"ready within {seconds} s", last)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--wait", type=int, default=90, help="seconds to wait for the first load")
    arguments = parser.parse_args()
    anonymous = httpx.Client(base_url=arguments.url, timeout=30)
    client = httpx.Client(
        base_url=arguments.url, timeout=30, headers={"Authorization": f"Bearer {arguments.key}"}
    )

    wait_until_ready(anonymous, arguments.wait)
    check(anonymous.get("/healthz").status_code == 200, "/healthz answers without a key")
    check(anonymous.get("/v1/status").status_code == 401, "/v1/status refuses without a key")
    wrong = anonymous.get("/v1/status", headers={"Authorization": "Bearer adv_wrong"})
    check(wrong.status_code == 401, "/v1/status refuses a wrong key")

    status = client.get("/v1/status").json()
    loaded = {entry["name"] for entry in status["ecosystems"] if entry["loaded"]}
    check({"npm", "Debian", "Rocky Linux"} <= loaded, "fixture ecosystems are loaded", loaded)
    feeds = {feed["name"]: feed["records"] for feed in status["feeds"]}
    check(feeds == {"kev": 2, "epss": 3}, "KEV and EPSS are loaded", feeds)
    check(status["data_hosts"] != [], "an admin key sees the data hosts", status.get("data_hosts"))

    query = {"package": {"ecosystem": WIDGET["ecosystem"], "name": WIDGET["name"]}}
    answer = client.post("/v1/query", json={**query, "version": WIDGET["version"]}).json()
    check([v["id"] for v in answer.get("vulns", [])] == [WIDGET_ID], "/v1/query finds the record")
    fixed = client.post("/v1/query", json={**query, "version": "1.4.2"}).json()
    check(fixed == {}, "/v1/query finds nothing for the fixed version", fixed)
    batch = client.post(
        "/v1/querybatch", json={"queries": [{**query, "version": WIDGET["version"]}, query]}
    ).json()
    check(batch["results"][0]["vulns"][0]["id"] == WIDGET_ID, "/v1/querybatch finds the record")
    record = client.get(f"/v1/vulns/{WIDGET_ID}")
    check(record.status_code == 200 and record.json()["id"] == WIDGET_ID, "/v1/vulns returns it")
    check(client.get("/v1/vulns/NOPE-1").status_code == 404, "/v1/vulns answers 404")

    report = client.post("/v1/report", json={"packages": [WIDGET]}).json()
    finding = report["findings"][0]
    seen = (finding["id"], finding["severity"]["level"], finding["kev"]["listed"])
    check(
        seen == (WIDGET_ID, "critical", True),
        "/v1/report rates the finding and marks it as known exploited",
        finding,
    )
    check(finding["epss"]["score"] == 0.91234, "/v1/report adds the EPSS score", finding["epss"])
    check(report["coverage"][0]["source"] == "mirror", "/v1/report names the mirror as source")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "bom-ref": "widget",
                "name": "@scope/widget",
                "version": "1.2.0",
                "purl": "pkg:npm/%40scope/widget@1.2.0",
            }
        ],
    }
    vdr = client.post(
        "/v1/report", json=bom, headers={"Accept": "application/vnd.cyclonedx+json"}
    ).json()
    check(
        vdr["bomFormat"] == "CycloneDX" and vdr["vulnerabilities"][0]["id"] == WIDGET_ID,
        "/v1/report answers a BOM with CycloneDX",
    )
    metrics = client.get("/metrics")
    check("advisories_" in metrics.text, "/metrics answers")
    check(client.get("/openapi.json").json()["info"]["title"] != "", "/openapi.json answers")
    print("smoke test passed")


if __name__ == "__main__":
    main()
