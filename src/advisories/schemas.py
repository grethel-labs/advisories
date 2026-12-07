"""Shapes of requests and answers, for the OpenAPI description.

The handlers read and write JSON directly (OSV records pass through
unmodified); these models document what they accept and produce.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ErrorDetail(BaseModel):
    code: str = Field(description="Stable word for the kind of error.")
    message: str


class Error(BaseModel):
    error: ErrorDetail


class OsvError(Error):
    code: int = Field(description="gRPC status code, as api.osv.dev returns it.")
    message: str


class OsvPackage(BaseModel):
    name: str | None = None
    ecosystem: str | None = Field(default=None, examples=["Debian:12"])
    purl: str | None = Field(default=None, examples=["pkg:pypi/django@4.2.1"])


class OsvQuery(BaseModel):
    package: OsvPackage | None = None
    version: str | None = None
    commit: str | None = Field(
        default=None, description="Answered only when forwarding to the OSV API is switched on."
    )
    page_token: str | None = None


class OsvBatchQuery(BaseModel):
    queries: list[OsvQuery]


class OsvVulnerabilityList(BaseModel):
    vulns: list[dict[str, Any]] | None = Field(
        default=None, description="OSV records, unmodified. Absent when there are none."
    )
    next_page_token: str | None = None


class OsvBatchEntry(BaseModel):
    id: str
    modified: str


class OsvBatchResult(BaseModel):
    vulns: list[OsvBatchEntry] | None = None
    next_page_token: str | None = None


class OsvBatchAnswer(BaseModel):
    results: list[OsvBatchResult]


class ReportPackage(BaseModel):
    ecosystem: str | None = Field(default=None, examples=["Debian:12"])
    name: str | None = Field(default=None, examples=["openssl"])
    version: str | None = Field(default=None, examples=["3.0.11-1~deb12u2"])
    purl: str | None = None


class ReportRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "description": "A package list. A CycloneDX JSON BOM is accepted in its place."
        }
    )
    packages: list[ReportPackage]


class FindingPackage(BaseModel):
    ecosystem: str
    name: str
    version: str
    purl: str | None


class Severity(BaseModel):
    level: Literal["low", "medium", "high", "critical", "unknown"]
    score: float | None
    vector: str | None
    source: Literal["cvss_v4", "cvss_v3", "cvss_v2", "database", "ecosystem", "none"]


class KevEntry(BaseModel):
    listed: bool
    date_added: str | None
    due_date: str | None
    ransomware: bool


class EpssEntry(BaseModel):
    score: float
    percentile: float
    date: str | None


class ThreatsRequest(BaseModel):
    cves: list[str] = Field(max_length=1000, description="CVE ids such as CVE-2024-3094")


class Threat(BaseModel):
    cve: str
    kev: KevEntry
    epss: EpssEntry | None


class ThreatsAnswer(BaseModel):
    threats: list[Threat]
    updated: dict[str, str | None] = Field(description="When the KEV and EPSS feeds were read")


class Finding(BaseModel):
    package: FindingPackage
    id: str
    aliases: list[str]
    cve: str | None
    summary: str
    severity: Severity
    fixed: list[str]
    kev: KevEntry
    epss: EpssEntry | None
    references: list[str]
    published: str | None
    modified: str | None


class Coverage(BaseModel):
    ecosystem: str
    source: Literal["mirror", "upstream", "none"]
    updated: str | None
    newest: str | None = Field(
        description=(
            "Day (YYYY-MM-DD, UTC) of the newest `published` time among the mirrored records "
            "that affect a package of this release, or of the whole ecosystem when the name has "
            "no release. Null when no such record has a publication time and for the sources "
            "`upstream` and `none`. An old day means that the release no longer gets advisories."
        )
    )
    packages: int


class FeedState(BaseModel):
    name: Literal["kev", "epss"]
    updated: str | None = Field(
        description=(
            "Time of the last successful refresh of the feed. Null when the feed was never "
            "loaded: then `kev.listed: false` and `epss: null` mean unknown, not absent."
        )
    )
    data_date: str | None = Field(
        description="Day the publisher gives for this state of the feed (YYYY-MM-DD), or null."
    )


class ReportAnswer(BaseModel):
    findings: list[Finding]
    coverage: list[Coverage]
    feeds: list[FeedState]
    generated: str


class Health(BaseModel):
    status: str


class StatusAnswer(BaseModel):
    model_config = ConfigDict(extra="allow")
    version: str
    ready: bool
    generated: str
    upstream: bool
    refresh: dict[str, Any]
    ecosystems: list[dict[str, Any]]
    feeds: list[dict[str, Any]]


class RefreshRequest(BaseModel):
    full: bool = Field(default=False, description="Load every archive again.")


class RefreshAnswer(BaseModel):
    started: bool


class RepositoryAdvisories(BaseModel):
    repository: str = Field(description="`owner/name`, as asked.")
    advisories: list[dict[str, Any]] = Field(
        description="GitHub's published repository security advisories, as GitHub writes "
        "them (its REST API, `GET /repos/{owner}/{repo}/security-advisories`); at most 100."
    )
