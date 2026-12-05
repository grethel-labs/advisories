"""Query a running service that holds the test fixtures and check the answers.

Used by the image smoke test in CI (see .github/workflows/ci.yml), where it
runs inside a second container of the image. It needs only what the image
contains.

    python scripts/smoke.py --url http://advisories:8080 --key KEY
    python scripts/smoke.py --connection connection.json --key KEY --loading
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import time
from typing import Any

import httpx

WIDGET = {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"}
WIDGET_ID = "GHSA-0000-test-0008"


def check(condition: bool, what: str, detail: Any = "", *, quiet: bool = False) -> None:
    if not condition:
        print(f"FAILED: {what} {detail}", file=sys.stderr)
        raise SystemExit(1)
    if not quiet:
        print(f"ok: {what}")


def wait_until_ready(client: httpx.Client, seconds: int) -> None:
    """Wait for the first load. While it runs, /readyz says 503 and /healthz 200."""
    deadline = time.monotonic() + seconds
    last: Any = None
    loading = 0
    while time.monotonic() < deadline:
        try:
            response = client.get("/readyz")
            last = response.text
            if response.status_code == 200:
                if loading:
                    print(
                        f"ok: /readyz answered 503 and /healthz 200 {loading} time(s) "
                        "before the data was loaded"
                    )
                else:
                    print("note: the data was loaded before the first look at /readyz")
                return
            check(
                response.status_code == 503, "/readyz answers 503 while loading", last, quiet=True
            )
            health = client.get("/healthz").status_code
            check(health == 200, "/healthz answers 200 while loading", health, quiet=True)
            loading += 1
        except httpx.HTTPError as error:
            last = error
        time.sleep(0.5)
    check(False, f"ready within {seconds} s", last)


def check_loading(anonymous: httpx.Client, client: httpx.Client) -> None:
    """A service whose first load has not succeeded yet: up, honest, and not ready."""
    deadline = time.monotonic() + 30
    while True:
        try:
            health = anonymous.get("/healthz")
            break
        except httpx.HTTPError as error:
            if time.monotonic() > deadline:
                check(False, "the service starts within 30 s", error)
            time.sleep(0.5)
    check(health.status_code == 200, "/healthz answers 200 before any data is loaded")
    ready = anonymous.get("/readyz")
    check(ready.status_code == 503, "/readyz answers 503 before the data is loaded", ready.text)
    status = client.get("/v1/status")
    check(status.status_code == 200, "the initial key is accepted before the data is loaded")
    document = status.json()
    loaded = [entry["name"] for entry in document["ecosystems"] if entry["loaded"]]
    check(document["ready"] is False and not loaded, "/v1/status says nothing is loaded", loaded)
    query = {"package": {"ecosystem": "npm", "name": "left-pad"}, "version": "1.0.0"}
    answer = client.post("/v1/query", json=query)
    check(answer.status_code == 503, "/v1/query answers 503 before the data is loaded")
    report = client.post("/v1/report", json={"packages": [WIDGET]}).json()
    check(
        report["coverage"][0]["source"] == "none" and report["findings"] == [],
        "/v1/report says that it cannot answer yet",
        report["coverage"],
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", help="address of the service")
    parser.add_argument(
        "--connection",
        help="JSON printed by `advisories connection`: address and authority to trust",
    )
    parser.add_argument("--key", required=True)
    parser.add_argument("--wait", type=int, default=90, help="seconds to wait for the first load")
    parser.add_argument(
        "--loading", action="store_true", help="check a service that has no data yet, then stop"
    )
    arguments = parser.parse_args()
    url = arguments.url
    verify: ssl.SSLContext | bool = True
    if arguments.connection:
        with open(arguments.connection, encoding="utf-8") as stream:
            found = json.load(stream)
        url = found["url"]
        check(url.startswith("https://"), "the connection data name an https address", url)
        check("BEGIN CERTIFICATE" in (found["ca_pem"] or ""), "they carry the authority")
        verify = ssl.create_default_context(cadata=found["ca_pem"])
        verify.minimum_version = ssl.TLSVersion.TLSv1_2
        plain = url.replace("https://", "http://", 1)
        try:
            refused = httpx.get(plain + "/healthz", timeout=10).status_code >= 400
        except httpx.HTTPError:
            refused = True
        check(refused, "plain HTTP gets no answer on the port", plain)
    if not url:
        parser.error("give --url or --connection")
    anonymous = httpx.Client(base_url=url, timeout=30, verify=verify)
    client = httpx.Client(
        base_url=url, timeout=30, headers={"Authorization": f"Bearer {arguments.key}"},
        verify=verify,
    )  # fmt: skip

    if arguments.loading:
        check_loading(anonymous, client)
        return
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
    newest = report["coverage"][0].get("newest")
    check(
        isinstance(newest, str) and len(newest) == 10,
        "/v1/report says how recent the records of the ecosystem are",
        report["coverage"][0],
    )
    dates = {feed["name"]: feed["data_date"] for feed in report.get("feeds", [])}
    check(
        dates == {"kev": "2026-12-01", "epss": "2026-12-02"},
        "/v1/report says which KEV and EPSS data it used",
        report.get("feeds"),
    )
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
