"""``/v1/report``: the pinned answer, coverage, enrichment and CycloneDX in both directions."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest
from referencing import Registry, Resource

from advisories import api as api_module
from advisories.importer import import_archive
from advisories.report import Report
from advisories.store import Mirror
from advisories.upstream import Upstream
from conftest import Api, ApiFactory
from helpers import EPSS_DATE, FIXTURES, schema, write_archive

CDX = "application/vnd.cyclonedx+json"
COVERAGE_KEYS = ["ecosystem", "source", "updated", "newest", "packages"]
FEED_KEYS = ["name", "updated", "data_date"]
FINDING_KEYS = [
    "package", "id", "aliases", "cve", "summary", "severity", "fixed", "kev", "epss",
    "references", "published", "modified",
]  # fmt: skip


_chunks = Report.chunks


def report(api: Api, body: Any, **headers: str) -> httpx.Response:
    response: httpx.Response = api.client.post(
        "/v1/report", json=body, headers={**api.read, **headers}
    )
    return response


def unanswered(ecosystem: str, count: int) -> dict[str, Any]:
    """The coverage entry of packages nobody could answer for."""
    return {
        "ecosystem": ecosystem, "source": "none", "updated": None, "newest": None,
        "packages": count,
    }  # fmt: skip


def packages(api: Api, *entries: dict[str, Any]) -> dict[str, Any]:
    response = report(api, {"packages": list(entries)})
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def test_answer_has_the_pinned_shape(api: Api) -> None:
    answer = packages(
        api,
        {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
        {"purl": "pkg:pypi/jinja2@3.1.4"},
    )
    assert list(answer) == ["findings", "coverage", "feeds", "generated"]
    assert answer["generated"].endswith("Z")
    assert [feed["name"] for feed in answer["feeds"]] == ["kev", "epss"]
    assert [list(feed) for feed in answer["feeds"]] == [FEED_KEYS] * 2
    assert [feed["data_date"] for feed in answer["feeds"]] == ["2026-12-01", EPSS_DATE]
    assert all(feed["updated"].endswith("Z") for feed in answer["feeds"])
    first = answer["findings"][0]
    assert list(first) == FINDING_KEYS
    assert first == {
        "package": {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0", "purl": None},
        "id": "GHSA-0000-test-0008",
        "aliases": ["CVE-2099-0008"],
        "cve": "CVE-2099-0008",
        "summary": "Synthetic record: widget prototype pollution",
        "severity": {
            "level": "critical",
            "score": 9.3,
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "source": "cvss_v4",
        },
        "fixed": ["1.4.2"],
        "kev": {
            "listed": True, "date_added": "2026-11-20", "due_date": "2026-12-11",
            "ransomware": True,
        },
        "epss": {"score": 0.91234, "percentile": 0.998, "date": EPSS_DATE},
        "references": [
            "https://example.org/advisories/GHSA-0000-test-0008",
            "https://example.org/widget/issues/1",
        ],
        "published": "2026-10-01T10:00:00Z",
        "modified": "2026-11-01T10:00:00Z",
    }  # fmt: skip
    jinja = [f for f in answer["findings"] if f["package"]["name"] == "jinja2"]
    assert len(jinja) == 6
    assert jinja[0]["package"] == {
        "ecosystem": "PyPI", "name": "jinja2", "version": "3.1.4", "purl": "pkg:pypi/jinja2@3.1.4",
    }  # fmt: skip
    assert all(f["kev"] == {"listed": False, "date_added": None, "due_date": None,
                            "ransomware": False} for f in jinja)  # fmt: skip
    assert all(f["epss"] is None for f in jinja)
    assert [list(entry) for entry in answer["coverage"]] == [COVERAGE_KEYS] * 2
    assert answer["coverage"] == [
        {"ecosystem": "npm", "source": "mirror", "updated": answer["coverage"][0]["updated"],
         "newest": "2026-10-01", "packages": 1},
        {"ecosystem": "PyPI", "source": "mirror", "updated": answer["coverage"][1]["updated"],
         "newest": answer["coverage"][1]["newest"], "packages": 1},
    ]  # fmt: skip
    assert answer["coverage"][0]["updated"].endswith("Z")


def test_one_finding_per_package_and_vulnerability(api: Api) -> None:
    answer = packages(
        api,
        {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
        {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
        {"ecosystem": "npm", "name": "@scope/widget", "version": "2.1.0"},
        {"ecosystem": "npm", "name": "@scope/widget", "version": "2.1.1"},
        {"ecosystem": "npm", "name": "@scope/widget", "version": "1.4.2"},
    )
    found = [(f["package"]["version"], f["id"], f["fixed"]) for f in answer["findings"]]
    assert found == [
        ("1.2.0", "GHSA-0000-test-0008", ["1.4.2"]),
        ("2.1.0", "GHSA-0000-test-0008", []),
    ]
    assert answer["coverage"][0]["packages"] == 4


@pytest.mark.parametrize(
    ("package", "severity"),
    [
        ({"ecosystem": "crates.io", "name": "some-crate", "version": "0.3.0"},
         {"level": "medium", "score": 5.5, "source": "cvss_v3",
          "vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"}),
        ({"ecosystem": "RubyGems", "name": "examplegem", "version": "1.0.0.rc1"},
         {"level": "high", "score": 7.5, "source": "cvss_v2",
          "vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"}),
        ({"ecosystem": "Maven", "name": "org.example:lib", "version": "2.0.0"},
         {"level": "medium", "score": None, "source": "database", "vector": None}),
        ({"ecosystem": "npm", "name": "evil-widget", "version": "0.0.1"},
         {"level": "high", "score": None, "source": "database", "vector": None}),
        ({"ecosystem": "Ubuntu:24.04:LTS", "name": "openssl", "version": "3.0.13-0ubuntu3"},
         {"level": "medium", "score": None, "source": "ecosystem", "vector": None}),
        ({"ecosystem": "Debian:12", "name": "util-linux", "version": "2.38.1-5"},
         {"level": "low", "score": None, "source": "ecosystem", "vector": None}),
        ({"ecosystem": "Debian:13", "name": "util-linux", "version": "2.41-4"},
         {"level": "unknown", "score": None, "source": "none", "vector": None}),
        ({"ecosystem": "Rocky Linux:9", "name": "openssl-libs", "version": "1:3.0.7-25.el9_3"},
         {"level": "medium", "score": None, "source": "ecosystem", "vector": None}),
        ({"ecosystem": "AlmaLinux:9", "name": "openssl-libs", "version": "1:3.0.7-25.el9_3"},
         {"level": "high", "score": None, "source": "ecosystem", "vector": None}),
        ({"ecosystem": "NuGet", "name": "example.package", "version": "4.0.0"},
         {"level": "unknown", "score": None, "source": "none", "vector": None}),
        ({"ecosystem": "SUSE:Linux Enterprise Module for Basesystem 15 SP5", "name": "openssl-1_1",
          "version": "1.1.1l-150500.17.25.1"},
         {"level": "high", "score": 8.7, "source": "cvss_v4",
          "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"}),
    ],
)  # fmt: skip
def test_severity_sources(api: Api, package: dict[str, str], severity: dict[str, Any]) -> None:
    answer = packages(api, package)
    assert [f["severity"] for f in answer["findings"]] == [severity]


def test_cve_and_enrichment_come_from_aliases_and_upstream(api: Api) -> None:
    answer = packages(
        api,
        {"ecosystem": "Go", "name": "example.org/mod", "version": "1.2.0"},
        {"ecosystem": "Rocky Linux:9", "name": "openssl-libs", "version": "1:3.0.7-25.el9_3"},
        {"ecosystem": "Packagist", "name": "vendor/package", "version": "1.0.0"},
    )
    go, rocky, composer = answer["findings"]
    assert go["aliases"] == ["CVE-2099-0011", "GHSA-0000-test-0011"]
    assert go["cve"] == "CVE-2099-0011"
    assert go["epss"] == {"score": 0.01, "percentile": 0.7, "date": EPSS_DATE}
    assert rocky["cve"] == "CVE-2099-0003"
    assert rocky["kev"] == {
        "listed": True, "date_added": "2026-11-21", "due_date": "2026-12-12", "ransomware": False,
    }  # fmt: skip
    assert rocky["fixed"] == ["1:3.0.7-27.el9_4"]
    assert composer["cve"] is None
    assert composer["aliases"] == []


def test_what_cannot_be_answered_is_counted_not_dropped(api: Api) -> None:
    answer = packages(
        api,
        {"ecosystem": "Hex", "name": "phoenix", "version": "1.0.0"},
        {"ecosystem": "Hex", "name": "plug", "version": "1.0.0"},
        {"ecosystem": "NotAnEcosystem", "name": "x", "version": "1"},
        {"purl": "pkg:generic/openssl@3.0.0"},
        {"purl": "pkg:rpm/fedora/openssl@3.0.0?distro=fedora-40"},
        {"ecosystem": "Debian:99", "name": "zlib", "version": "1"},
        {"purl": "pkg:rpm/suse/curl@8.0.1-1?distro=sles-15.9"},
    )
    assert answer["findings"] == []
    assert answer["coverage"] == [
        unanswered("Hex", 2),
        unanswered("NotAnEcosystem", 1),
        unanswered("unmapped:generic", 1),
        unanswered("unmapped:rpm/fedora", 1),
        unanswered("Debian:99", 1),
        unanswered("SUSE:Linux Enterprise Server 15 SP9", 1),
    ]  # fmt: skip


@pytest.mark.parametrize(
    "body",
    [
        [],
        {},
        {"packages": "openssl"},
        {"packages": ["openssl"]},
        {"packages": [{"name": "openssl", "version": "1"}]},
        {"packages": [{"ecosystem": "Debian:12", "name": "openssl"}]},
        {"packages": [{"ecosystem": "Debian:12", "name": "", "version": "1"}]},
        {"packages": [{"ecosystem": "Debian:12", "name": "x" * 2000, "version": "1"}]},
        {"packages": [{"purl": "not a purl"}]},
        {"packages": [{"purl": "pkg:pypi/django"}]},
        {"packages": [{"purl": 5}]},
    ],
)
def test_invalid_bodies(api: Api, body: Any) -> None:
    response = report(api, body)
    assert response.status_code == 422
    assert set(response.json()) == {"error"}
    assert response.json()["error"]["code"] == "invalid_body"


def test_body_that_is_not_json(api: Api) -> None:
    response = api.client.post("/v1/report", content=b"<bom/>", headers=api.read)
    assert response.status_code == 422


def test_package_limit(make_api: ApiFactory) -> None:
    api = make_api(max_report_packages=2)
    entry = {"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"}
    # 413, like a body that is too large: a client can send the packages in parts
    refused = report(api, {"packages": [entry] * 3})
    assert refused.status_code == 413
    assert refused.json() == {
        "error": {
            "code": "too_many_packages",
            "message": "more than 2 packages in one request: send them in several requests, "
            "or raise ADVISORIES_MAX_REPORT_PACKAGES",
        }
    }
    assert report(api, {"packages": [entry] * 2}).status_code == 200
    bom = {"bomFormat": "CycloneDX", "components": [{"name": "x", "version": "1"}] * 3}
    assert report(api, bom).status_code == 413


def test_purl_with_separate_version(api: Api) -> None:
    answer = packages(api, {"purl": "pkg:npm/%40scope/widget", "version": "1.0.0"})
    assert answer["findings"][0]["package"] == {
        "ecosystem": "npm", "name": "@scope/widget", "version": "1.0.0",
        "purl": "pkg:npm/%40scope/widget",
    }  # fmt: skip


# --- CycloneDX in ---


def bom_report(api: Api, name: str) -> dict[str, Any]:
    bom = json.loads((FIXTURES / "sbom" / name).read_text("utf-8"))
    response = report(api, bom)
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def test_trivy_bom(api: Api) -> None:
    answer = bom_report(api, "trivy-debian.cdx.json")
    # Debian 10 is not among the fixture records, RubyGems is.
    assert answer["coverage"] == [
        unanswered("Debian:10", 5),
        {"ecosystem": "RubyGems", "source": "mirror", "packages": 1, "newest": "2026-10-01",
         "updated": answer["coverage"][1]["updated"]},
    ]  # fmt: skip
    assert answer["findings"] == []


def trivy_component(name: str, version: str, purl: str, **source: str) -> dict[str, Any]:
    properties = [{"name": "aquasecurity:trivy:PkgID", "value": f"{name}@{version}"}]
    properties += [
        {"name": f"aquasecurity:trivy:{key}", "value": value} for key, value in source.items()
    ]
    return {
        "bom-ref": purl, "type": "library", "name": name, "version": version, "purl": purl,
        "properties": properties,
    }  # fmt: skip


def test_trivy_components_use_the_source_package(api: Api) -> None:
    components = [
        {"bom-ref": "os", "type": "operating-system", "name": "debian", "version": "12.5"},
        {"bom-ref": "holder", "type": "application", "name": "app/requirements.txt"},
        # binary package of util-linux with an epoch of its own
        trivy_component(
            "bsdutils", "1:2.38.1-5+deb12u1",
            "pkg:deb/debian/bsdutils@2.38.1-5%2Bdeb12u1?arch=amd64&distro=debian-12.5&epoch=1",
            SrcName="util-linux", SrcVersion="2.38.1", SrcRelease="5+deb12u1",
        ),
        trivy_component(
            "zlib1g", "1:1.2.13.dfsg-1",
            "pkg:deb/debian/zlib1g@1.2.13.dfsg-1?arch=amd64&distro=debian-12.5&epoch=1",
            SrcName="zlib", SrcVersion="1.2.13.dfsg", SrcRelease="1", SrcEpoch="1",
        ),
        trivy_component(
            "libssl3t64", "3.0.13-0ubuntu3",
            "pkg:deb/ubuntu/libssl3t64@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04",
            SrcName="openssl", SrcVersion="3.0.13", SrcRelease="0ubuntu3",
        ),
        trivy_component(
            "musl-utils", "1.2.5-r0",
            "pkg:apk/alpine/musl-utils@1.2.5-r0?arch=x86_64&distro=3.20.3",
            SrcName="musl", SrcVersion="1.2.5-r0",
        ),
        trivy_component(
            "openssl-libs", "1:3.0.7-25.el9_3",
            "pkg:rpm/redhat/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=redhat-9.3",
            SrcName="openssl", SrcVersion="3.0.7", SrcRelease="25.el9_3", SrcEpoch="1",
        ),
        trivy_component(
            "libopenssl1_1", "1.1.1l-150500.17.25.1",
            "pkg:rpm/suse/libopenssl1_1@1.1.1l-150500.17.25.1?arch=x86_64&distro=sles-15.5",
            SrcName="openssl-1_1", SrcVersion="1.1.1l", SrcRelease="150500.17.25.1",
        ),
        trivy_component(
            "curl", "8.6.0-150600.4.3.1",
            "pkg:rpm/opensuse/curl@8.6.0-150600.4.3.1?arch=x86_64&distro=opensuse-leap-15.6",
            SrcName="curl", SrcVersion="8.6.0", SrcRelease="150600.4.3.1",
        ),
        trivy_component("widget", "1.2.0", "pkg:npm/%40scope/widget@1.2.0"),
        trivy_component("firmware", "1.0", "pkg:generic/firmware@1.0"),
        {"bom-ref": "no-purl", "type": "library", "name": "vendored", "version": "0.1"},
    ]  # fmt: skip
    response = report(
        api, {"bomFormat": "CycloneDX", "specVersion": "1.7", "components": components}
    )
    assert response.status_code == 200, response.text
    answer = response.json()
    found = {(f["package"]["ecosystem"], f["package"]["name"], f["id"]) for f in answer["findings"]}
    assert found == {
        ("Debian:12", "bsdutils", "DEBIAN-CVE-2099-0017"),
        ("Debian:12", "zlib1g", "DEBIAN-CVE-2023-45853"),
        ("Debian:12", "zlib1g", "DEBIAN-CVE-2026-27171"),
        ("Debian:12", "zlib1g", "DEBIAN-CVE-2026-85091"),
        ("Debian:12", "zlib1g", "DLA-4951-1"),
        ("Ubuntu:24.04:LTS", "libssl3t64", "UBUNTU-CVE-2099-0001"),
        ("Alpine:v3.20", "musl-utils", "ALPINE-CVE-2099-0002"),
        ("Red Hat:enterprise_linux:9", "openssl-libs", "RHSA-2099:0003"),
        ("SUSE:Linux Enterprise Server 15 SP5", "libopenssl1_1", "SUSE-SU-2099:0006-1"),
        ("openSUSE:Leap 15.6", "curl", "openSUSE-SU-2099:0007-1"),
        ("npm", "@scope/widget", "GHSA-0000-test-0008"),
    }
    by_name = {f["package"]["name"]: f for f in answer["findings"]}
    assert by_name["zlib1g"]["package"] == {
        "ecosystem": "Debian:12", "name": "zlib1g", "version": "1:1.2.13.dfsg-1",
        "purl": "pkg:deb/debian/zlib1g@1.2.13.dfsg-1?arch=amd64&distro=debian-12.5&epoch=1",
    }  # fmt: skip
    assert by_name["openssl-libs"]["fixed"] == ["1:3.0.7-27.el9"]
    assert by_name["libopenssl1_1"]["fixed"] == ["1.1.1l-150500.17.28.2"]
    coverage = {
        entry["ecosystem"]: (entry["source"], entry["packages"]) for entry in answer["coverage"]
    }
    assert coverage == {
        "Debian:12": ("mirror", 2),
        "Ubuntu:24.04:LTS": ("mirror", 1),
        "Alpine:v3.20": ("mirror", 1),
        "Red Hat:enterprise_linux:9": ("mirror", 1),
        "SUSE:Linux Enterprise Server 15 SP5": ("mirror", 1),
        "openSUSE:Leap 15.6": ("mirror", 1),
        "npm": ("mirror", 1),
        "unmapped:generic": ("none", 1),
        "unmapped:no-purl": ("none", 1),
    }


def test_syft_style_bom(api: Api) -> None:
    answer = bom_report(api, "syft-style.cdx.json")
    found = {(f["package"]["ecosystem"], f["package"]["name"], f["id"]) for f in answer["findings"]}
    assert found == {
        ("Ubuntu:24.04:LTS", "libssl3t64", "UBUNTU-CVE-2099-0001"),
        ("Ubuntu:24.04:LTS", "openssl", "UBUNTU-CVE-2099-0001"),
        ("Alpine:v3.20", "musl-utils", "ALPINE-CVE-2099-0002"),
        ("SUSE:Linux Enterprise Server 15 SP5", "libopenssl1_1", "SUSE-SU-2099:0006-1"),
        ("Red Hat:enterprise_linux:9", "openssl-libs", "RHSA-2099:0003"),
        ("Go", "example.org/mod", "GO-2099-0011"),
    }
    coverage = {
        entry["ecosystem"]: (entry["source"], entry["packages"]) for entry in answer["coverage"]
    }
    assert coverage["unmapped:invalid-purl"] == ("none", 1)
    # A Debian purl without release in an Ubuntu image: no Debian release can be named.
    assert coverage["Debian"] == ("mirror", 1)
    assert sum(count for _, count in coverage.values()) == 8


# --- CycloneDX out ---


def validate_bom(bom: dict[str, Any]) -> None:
    resources = [
        (name, Resource.from_contents(schema(name)))
        for name in ("spdx.schema.json", "jsf-0.82.schema.json")
    ]
    registry = Registry().with_resources(
        [(f"http://cyclonedx.org/schema/{name}", resource) for name, resource in resources]
    )
    validator = jsonschema.Draft7Validator(
        schema("bom-1.6.schema.json"),
        registry=registry,
        format_checker=jsonschema.Draft7Validator.FORMAT_CHECKER,
    )
    errors = sorted(validator.iter_errors(bom), key=str)
    assert not errors, errors[:3]


def test_cyclonedx_answer_is_a_valid_bom(api: Api) -> None:
    body = {
        "packages": [
            {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
            {"purl": "pkg:npm/%40scope/widget@1.0.0"},
            {"purl": "pkg:pypi/jinja2@3.1.4"},
            {"ecosystem": "Maven", "name": "org.example:lib", "version": "2.0.0"},
            {"ecosystem": "RubyGems", "name": "examplegem", "version": "1.0.0.rc1"},
            {"ecosystem": "NuGet", "name": "example.package", "version": "4.0.0"},
            {"ecosystem": "Hex", "name": "phoenix", "version": "1.0.0"},
        ]
    }
    response = report(api, body, Accept=CDX)
    assert response.status_code == 200
    assert response.headers["content-type"] == f"{CDX}; version=1.6"
    bom = response.json()
    validate_bom(bom)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert len(bom["components"]) == 7
    by_id = {entry["id"]: entry for entry in bom["vulnerabilities"]}
    widget = by_id["GHSA-0000-test-0008"]
    assert widget["affects"] == [
        {"ref": "npm/@scope/widget@1.2.0"},
        {"ref": "pkg:npm/%40scope/widget@1.0.0"},
    ]
    assert widget["ratings"] == [
        {
            "severity": "critical",
            "score": 9.3,
            "method": "CVSSv4",
            "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        }
    ]
    assert widget["references"] == [{"id": "CVE-2099-0008", "source": {"name": "CVE"}}]
    assert widget["recommendation"] == "Fixed in 1.4.2"
    properties = {entry["name"]: entry["value"] for entry in widget["properties"]}
    assert properties == {
        "advisories:kev:listed": "true",
        "advisories:kev:ransomware": "true",
        "advisories:kev:date_added": "2026-11-20",
        "advisories:kev:due_date": "2026-12-11",
        "advisories:epss:score": "0.91234",
        "advisories:epss:percentile": "0.998",
        "advisories:epss:date": EPSS_DATE,
    }
    assert by_id["GHSA-0000-test-0013"]["ratings"] == [{"severity": "medium", "method": "other"}]
    assert by_id["GHSA-0000-test-0014"]["ratings"][0]["method"] == "CVSSv2"
    assert "ratings" not in by_id["GHSA-0000-test-0015"]
    coverage = {entry["name"]: entry["value"] for entry in bom["metadata"]["properties"]}
    assert coverage["advisories:coverage:Hex"] == "source=none; packages=1"
    assert coverage["advisories:coverage:npm"].startswith("source=mirror; packages=2; updated=")


def test_cyclonedx_in_and_out_keeps_the_references_of_the_request(api: Api) -> None:
    bom = json.loads((FIXTURES / "sbom" / "syft-style.cdx.json").read_text("utf-8"))
    response = report(api, bom, Accept=f"{CDX}; version=1.6")
    answer = response.json()
    validate_bom(answer)
    refs = {component["bom-ref"] for component in answer["components"]}
    asked = {c["bom-ref"] for c in bom["components"] if c["type"] == "library"}
    assert refs == asked
    for entry in answer["vulnerabilities"]:
        assert all(affect["ref"] in refs for affect in entry["affects"])


# --- forwarding ---


def test_report_through_the_osv_api(make_api: ApiFactory) -> None:
    record = {
        "id": "EEF-CVE-2099-0100",
        "modified": "2026-11-05T00:00:00Z",
        "published": "2026-11-01T00:00:00Z",
        "aliases": ["CVE-2099-0100"],
        "summary": "Synthetic record from upstream",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": "Hex", "name": "phoenix"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.7.2"}]}],
            }
        ],
    }
    asked: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            queries = json.loads(request.content)["queries"]
            asked.extend(queries)
            results = [
                {"vulns": [{"id": record["id"], "modified": record["modified"]}]}
                if query["package"]["name"] == "phoenix"
                else {}
                for query in queries
            ]
            return httpx.Response(200, json={"results": results})
        assert request.url.path == f"/v1/vulns/{record['id']}"
        return httpx.Response(200, json=record)

    api = make_api(upstream=Upstream("https://osv.invalid", transport=httpx.MockTransport(handler)))
    answer = packages(
        api,
        {"purl": "pkg:hex/phoenix@1.7.0"},
        {"ecosystem": "Hex", "name": "plug", "version": "1.0.0"},
        {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
    )
    assert asked == [
        {"package": {"ecosystem": "Hex", "name": "phoenix"}, "version": "1.7.0"},
        {"package": {"ecosystem": "Hex", "name": "plug"}, "version": "1.0.0"},
    ]
    npm, hex_finding = answer["findings"]
    assert npm["id"] == "GHSA-0000-test-0008"
    assert hex_finding["id"] == record["id"]
    assert hex_finding["severity"]["score"] == 9.8
    assert hex_finding["fixed"] == ["1.7.2"]
    assert hex_finding["cve"] == "CVE-2099-0100"
    assert answer["coverage"] == [
        {"ecosystem": "Hex", "source": "upstream", "updated": answer["generated"],
         "newest": None, "packages": 2},
        {"ecosystem": "npm", "source": "mirror", "packages": 1, "newest": "2026-10-01",
         "updated": answer["coverage"][1]["updated"]},
    ]  # fmt: skip


def test_report_says_so_when_forwarding_fails(make_api: ApiFactory) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    api = make_api(upstream=Upstream("https://osv.invalid", transport=httpx.MockTransport(handler)))
    answer = packages(api, {"purl": "pkg:hex/phoenix@1.7.0"})
    assert answer["coverage"] == [unanswered("Hex", 1)]


@pytest.mark.parametrize("limit", [0, 1])
def test_large_answers_are_sent_in_pieces_with_the_same_content(
    api: Api, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    body = {
        "packages": [
            {"ecosystem": "PyPI", "name": "jinja2", "version": "3.1.4"},
            {"ecosystem": "npm", "name": "@scope/widget", "version": "1.2.0"},
            {"ecosystem": "npm", "name": "left-pad", "version": "1.0.0"},
        ]
    }
    whole = report(api, body)
    assert "content-length" in whole.headers
    monkeypatch.setattr(api_module, "STREAM_FINDINGS", limit)
    monkeypatch.setattr(Report, "chunks", lambda self: _chunks(self, 2))
    pieces = report(api, body)
    assert pieces.status_code == 200
    assert pieces.headers["X-Advisories-Source"] == "mirror"
    assert pieces.headers["content-type"] == "application/json"
    expected, received = whole.json(), pieces.json()
    assert list(received) == ["findings", "coverage", "feeds", "generated"]
    assert len(received["findings"]) == 7
    expected.pop("generated"), received.pop("generated")
    assert received == expected


def test_an_empty_report_in_pieces_is_valid() -> None:
    document = json.loads(b"".join(Report(generated="2026-12-03T00:00:00Z").chunks()))
    assert document == {
        "findings": [], "coverage": [], "feeds": [], "generated": "2026-12-03T00:00:00Z",
    }  # fmt: skip


def test_a_feed_that_was_never_loaded_is_reported_as_such(
    tmp_path: Path, make_api: ApiFactory
) -> None:
    mirror = Mirror(tmp_path / "mirror.db")
    mirror.ensure_sources(["npm"])
    import_archive(mirror, "npm", write_archive(tmp_path / "npm.zip", []), work_dir=tmp_path)
    mirror.replace_epss([("CVE-2099-0001", 0.5, 0.5)], "2026-12-02", None)
    try:
        api = make_api(mirror, ecosystems=("npm",))
        body = {"packages": [{"ecosystem": "npm", "name": "x", "version": "1.0.0"}]}
        answer = report(api, body).json()
        bom = report(api, body, Accept="application/vnd.cyclonedx+json").json()
    finally:
        mirror.close()
    # without a KEV catalog, "listed: false" means unknown; the answer says so
    assert answer["feeds"][0] == {"name": "kev", "updated": None, "data_date": None}
    assert answer["feeds"][1]["data_date"] == "2026-12-02"
    properties = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert properties["advisories:feed:kev"] == "loaded=false"
    assert properties["advisories:feed:epss"].endswith("; data_date=2026-12-02")


def test_findings_of_one_record_share_nothing_a_client_can_see(api: Api) -> None:
    # The parts of a record are built once per request; two packages hit by it get equal answers.
    answer = packages(
        api,
        {"ecosystem": "PyPI", "name": "jinja2", "version": "3.1.4"},
        {"ecosystem": "PyPI", "name": "Jinja2", "version": "3.1.3"},
    )
    by_package: dict[str, dict[str, Any]] = {}
    for finding in answer["findings"]:
        by_package.setdefault(finding["package"]["version"], {})[finding["id"]] = finding
    assert set(by_package) == {"3.1.4", "3.1.3"}
    for vuln_id, first in by_package["3.1.4"].items():
        second = by_package["3.1.3"][vuln_id]
        for key in ("aliases", "cve", "summary", "kev", "epss", "references", "published"):
            assert first[key] == second[key]


def test_a_sample_question_is_answered_under_the_ecosystem_that_was_asked(api: Api) -> None:
    # A client proves that the service works by asking for a package with known findings
    # and looking for the coverage entry of exactly that ecosystem.
    answer = packages(api, {"ecosystem": "Debian:12", "name": "util-linux", "version": "2.38.1-5"})
    assert answer["coverage"] == [
        {
            "ecosystem": "Debian:12",
            "source": "mirror",
            "updated": answer["coverage"][0]["updated"],
            "newest": answer["coverage"][0]["newest"],
            "packages": 1,
        }
    ]
    assert answer["coverage"][0]["updated"] is not None
    assert answer["findings"]
    assert {finding["package"]["ecosystem"] for finding in answer["findings"]} == {"Debian:12"}


# --- how recent the records of a release are ---


def advisory(
    vuln_id: str, published: str | None, *packages: tuple[str, str], **extra: Any
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": vuln_id,
        # every record was touched last week: a release that gets no advisories
        # any more still has records with a recent ``modified``
        "modified": "2026-11-28T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}],
            }
            for ecosystem, name in packages
        ],
        **extra,
    }
    if published is not None:
        record["published"] = published
    return record


AGING: dict[str, list[dict[str, Any]]] = {
    "Debian": [
        advisory("DLA-9001-1", "2024-03-02T09:00:00Z", ("Debian:10", "zlib")),
        advisory("DLA-9002-1", "2024-06-15T23:59:59Z", ("Debian:10", "curl")),
        advisory("DSA-9003-1", "2026-11-20T08:00:00Z", ("Debian:12", "zlib")),
        advisory("DSA-9004-1", "2026-10-02T08:00:00+02:00", ("Debian:12", "curl")),
        # counted for neither release: withdrawn, or without a publication time
        advisory(
            "DSA-9005-1",
            "2026-12-01T00:00:00Z",
            ("Debian:10", "zlib"),
            ("Debian:12", "zlib"),
            withdrawn="2026-12-02T00:00:00Z",
        ),
        advisory("DEBIAN-CVE-2099-9006", None, ("Debian:10", "zlib"), ("Debian:11", "zlib")),
    ],
    "PyPI": [
        advisory("PYSEC-2099-9007", "2025-03-03T00:00:00Z", ("PyPI", "alpha")),
        advisory("PYSEC-2099-9008", "2026-02-02T00:00:00Z", ("PyPI", "beta")),
    ],
    "Ubuntu": [
        advisory("USN-9009-1", "2026-01-10T00:00:00Z", ("Ubuntu:22.04:LTS", "zlib")),
        advisory("USN-9010-1", "2026-05-05T00:00:00Z", ("Ubuntu:Pro:22.04:LTS", "zlib")),
        advisory("USN-9011-1", "2023-04-04T00:00:00Z", ("Ubuntu:18.04:LTS", "zlib")),
    ],
    "Red Hat": [
        advisory(
            "RHSA-2099:9012", "2026-08-08T00:00:00Z", ("Red Hat:enterprise_linux:9::baseos", "zlib")
        ),
        advisory(
            "RHSA-2099:9013",
            "2026-09-09T00:00:00Z",
            ("Red Hat:enterprise_linux:9::appstream", "curl"),
        ),
        advisory(
            "RHSA-2099:9014", "2022-02-02T00:00:00Z", ("Red Hat:enterprise_linux:7::server", "zlib")
        ),
    ],
}


@pytest.fixture(scope="module")
def aging_mirror(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Mirror]:
    directory: Path = tmp_path_factory.mktemp("aging")
    mirror = Mirror(directory / "mirror.db")
    mirror.ensure_sources(AGING)
    for name, records in AGING.items():
        archive = write_archive(directory / "archives" / f"{name}.zip", records)
        import_archive(mirror, name, archive, work_dir=directory / "tmp")
    yield mirror
    mirror.close()


@pytest.fixture
def aging(make_api: ApiFactory, aging_mirror: Mirror) -> Api:
    return make_api(aging_mirror, ecosystems=tuple(AGING))


def newest(api: Api, *entries: dict[str, Any]) -> dict[str, tuple[str, str | None]]:
    answer = packages(api, *entries)
    return {entry["ecosystem"]: (entry["source"], entry["newest"]) for entry in answer["coverage"]}


def test_release_that_gets_no_advisories_any_more_shows_an_old_day(aging: Api) -> None:
    answer = packages(aging, {"ecosystem": "Debian:10", "name": "bash", "version": "5.0-4"})
    # covered, nothing found: only the day tells this apart from a release that is looked after
    assert answer["findings"] == []
    assert answer["coverage"] == [
        {
            "ecosystem": "Debian:10",
            "source": "mirror",
            "updated": answer["coverage"][0]["updated"],
            "newest": "2024-06-15",
            "packages": 1,
        }
    ]


def test_current_release_shows_a_recent_day(aging: Api) -> None:
    assert newest(
        aging,
        {"ecosystem": "Debian:12", "name": "zlib", "version": "1"},
        {"purl": "pkg:deb/debian/curl@8.0?distro=debian-12.5"},
    ) == {"Debian:12": ("mirror", "2026-11-20")}


def test_ecosystem_without_releases_counts_all_its_records(aging: Api) -> None:
    assert newest(aging, {"purl": "pkg:pypi/gamma@1.0"}) == {"PyPI": ("mirror", "2026-02-02")}
    # asked without a release, a distribution is one ecosystem as well
    assert newest(aging, {"ecosystem": "Debian", "name": "zlib", "version": "1"}) == {
        "Debian": ("mirror", "2026-11-20")
    }


def test_the_day_follows_the_records_a_question_is_matched_against(aging: Api) -> None:
    question = {"name": "zlib", "version": "1"}
    assert newest(
        aging,
        {"ecosystem": "Ubuntu:22.04:LTS", **question},
        {"ecosystem": "Ubuntu:22.04", **question},  # also the records of Ubuntu Pro
        {"ecosystem": "Ubuntu:18.04:LTS", **question},
        # the repositories of one Red Hat release
        {"purl": "pkg:rpm/redhat/zlib@1.2.11-40.el9?distro=rhel-9.4"},
        {"purl": "pkg:rpm/redhat/zlib@1.2.7-21.el7?distro=rhel-7.9"},
    ) == {
        "Ubuntu:22.04:LTS": ("mirror", "2026-01-10"),
        "Ubuntu:22.04": ("mirror", "2026-05-05"),
        "Ubuntu:18.04:LTS": ("mirror", "2023-04-04"),
        "Red Hat:enterprise_linux:9": ("mirror", "2026-09-09"),
        "Red Hat:enterprise_linux:7": ("mirror", "2022-02-02"),
    }


def test_no_day_without_a_record_that_has_one(aging: Api) -> None:
    assert newest(
        aging,
        # the only record of Debian 11 has no publication time
        {"ecosystem": "Debian:11", "name": "zlib", "version": "1"},
        # no record at all for this release: the mirror cannot answer for it
        {"ecosystem": "Debian:9", "name": "zlib", "version": "1"},
        {"ecosystem": "Hex", "name": "plug", "version": "1"},
    ) == {"Debian:11": ("mirror", None), "Debian:9": ("none", None), "Hex": ("none", None)}


def test_cyclonedx_answer_carries_the_day(aging: Api) -> None:
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": "bash", "version": "5.0-4",
             "purl": "pkg:deb/debian/bash@5.0-4?distro=debian-10"},
            {"type": "library", "name": "x", "version": "1", "purl": "pkg:generic/x@1"},
        ],
    }  # fmt: skip
    response = report(aging, bom, Accept=CDX)
    assert response.status_code == 200, response.text
    properties = {p["name"]: p["value"] for p in response.json()["metadata"]["properties"]}
    assert properties["advisories:coverage:Debian:10"].endswith("; newest=2024-06-15")
    assert "newest" not in properties["advisories:coverage:unmapped:generic"]


def test_threats_say_kev_and_epss_of_cve_ids_known_from_elsewhere(api: Api) -> None:
    body = {"cves": ["CVE-2099-0008", "CVE-2099-0001", "CVE-2099-7777", "CVE-2099-0008"]}
    response = api.client.post("/v1/threats", json=body, headers=api.read)
    assert response.status_code == 200, response.text
    answer = response.json()
    by_cve = {threat["cve"]: threat for threat in answer["threats"]}
    assert list(by_cve) == ["CVE-2099-0008", "CVE-2099-0001", "CVE-2099-7777"], "each once"
    assert by_cve["CVE-2099-0008"]["kev"] == {
        "listed": True, "date_added": "2026-11-20", "due_date": "2026-12-11", "ransomware": True,
    }  # fmt: skip
    assert by_cve["CVE-2099-0008"]["epss"] == {"score": 0.91234, "percentile": 0.998,
                                               "date": EPSS_DATE}  # fmt: skip
    assert not by_cve["CVE-2099-0001"]["kev"]["listed"]
    assert by_cve["CVE-2099-7777"]["epss"] is None
    assert set(answer["updated"]) == {"kev", "epss"}
    wrongs: list[Any] = [{"cves": ["not-a-cve"]}, {"cves": ["CVE-2099-0001"] * 1001}, [], {}]
    for wrong in wrongs:
        refused = api.client.post("/v1/threats", json=wrong, headers=api.read)
        assert refused.status_code == 422, wrong
    assert api.client.post("/v1/threats", json=body).status_code == 401
