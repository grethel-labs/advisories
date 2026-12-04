# HTTP API

Base path `/`. JSON in, JSON out. Every call except `/healthz` and `/readyz`
needs a key:

```
Authorization: Bearer <key>
```

The machine-readable description is [`openapi.json`](openapi.json); the running
service serves the same document at `GET /openapi.json`.

| Endpoint | Purpose | Scope |
| --- | --- | --- |
| `POST /v1/query` | OSV API v1: records that affect one package version | read |
| `POST /v1/querybatch` | OSV API v1: ids and modification times for many queries | read |
| `GET /v1/vulns/{id}` | OSV API v1: one record | read |
| `POST /v1/report` | Findings for a package list or a CycloneDX BOM, with KEV and EPSS | read |
| `GET /v1/status` | Age and size of the mirrored data | read (more detail with admin) |
| `POST /v1/refresh` | Start a refresh now | admin |
| `GET /metrics` | Prometheus / OpenMetrics text | read |
| `GET /openapi.json` | This API as OpenAPI 3.1 | read |
| `GET /healthz` | The process answers | none |
| `GET /readyz` | Every configured ecosystem has data (`503` otherwise) | none |

## Errors

Every error has the body

```json
{"error": {"code": "unauthorized", "message": "a valid API key is required"}}
```

| Status | `error.code` | Meaning |
| --- | --- | --- |
| 400 | `invalid_query`, `invalid_body` | OSV endpoints: the query is not valid |
| 401 | `unauthorized` | no key, or a key that is unknown or revoked |
| 403 | `forbidden` | the key lacks the admin scope |
| 404 | `not_found` | unknown path or record |
| 409 | `refresh_running` | a refresh is running already |
| 413 | `body_too_large` | the body exceeds `max_body_bytes` (default 16 MiB) |
| 413 | `too_many_packages` | `/v1/report`: more packages than `max_report_packages` (default 20,000) |
| 415 | `unsupported_encoding` | the request body is compressed |
| 422 | `invalid_body` | `/v1/report`: the body does not have the documented form |
| 429 | `rate_limited` | more than `rate_limit_per_minute` requests for this key; `Retry-After` gives the seconds to wait |
| 501 | `not_mirrored` | OSV endpoints: the ecosystem is not mirrored and forwarding is off |
| 502 | `upstream_failed` | forwarding is on and api.osv.dev did not answer |
| 503 | `not_loaded` | OSV endpoints: the ecosystem is configured but has no data yet |

On the three OSV endpoints the body carries, next to `error`, the two fields
api.osv.dev uses, so that OSV clients can read it:

```json
{"code": 3, "message": "invalid ecosystem",
 "error": {"code": "invalid_query", "message": "invalid ecosystem"}}
```

`code` is the gRPC status code: 3 invalid argument, 5 not found,
12 unimplemented (not mirrored), 14 unavailable.

## OSV endpoints

Requests and answers have the shapes of the
[OSV API v1](https://google.github.io/osv.dev/api/). Records are returned as
they were downloaded, byte for byte.

```
POST /v1/query
{"package": {"ecosystem": "Debian:12", "name": "openssl"}, "version": "3.0.11-1~deb12u2"}

POST /v1/query
{"package": {"purl": "pkg:pypi/jinja2@3.1.4"}}

POST /v1/querybatch
{"queries": [{"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "3.1.4"}, ...]}

GET /v1/vulns/GHSA-q2x7-8rv6-6q7h
```

- `/v1/query` answers `{"vulns": [<OSV record>, ...]}`; `/v1/querybatch`
  answers `{"results": [{"vulns": [{"id": ..., "modified": ...}]}, ...]}` in
  the order of the queries. A query without matches gives `{}`.
- A package is named by `ecosystem` and `name`, or by `purl`. Without
  `version` every record of the package is returned.
- Pages: an answer with more matches carries `next_page_token`; send it back as
  `page_token` with the same query. A page of `/v1/query` holds up to 3,000
  records or 32 MiB of them, a page of `/v1/querybatch` up to 1,000 ids per
  query. A batch has at most 1,000 queries (`max_batch_queries`).
- The header `X-Advisories-Source` says where the answer came from: `mirror`,
  `upstream` (forwarded to api.osv.dev) or `mirror,upstream` for a batch that
  used both.

What differs from api.osv.dev is listed in [differences.md](differences.md).
In short: only the configured ecosystems are answered; a query needs an
ecosystem; queries by `commit` are answered only by forwarding; a purl of a
type without an OSV ecosystem is an error, not an empty answer.

## `POST /v1/report`

Request, list form:

```json
{
  "packages": [
    {"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2"},
    {"purl": "pkg:pypi/django@4.2.1"}
  ]
}
```

Each package is either `{ecosystem, name, version}` (OSV ecosystem names, with
suffix where OSV uses one) or `{purl}`. A CycloneDX JSON BOM (has
`bomFormat: "CycloneDX"`) is accepted instead of this object.

Answer, status 200 (default `Accept: application/json`):

```json
{
  "findings": [
    {
      "package": {"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2", "purl": null},
      "id": "DEBIAN-CVE-2024-0727",
      "aliases": ["CVE-2024-0727"],
      "cve": "CVE-2024-0727",
      "summary": "…",
      "severity": {"level": "medium", "score": 5.5, "vector": "CVSS:3.1/AV:L/…", "source": "cvss_v3"},
      "fixed": ["3.0.13-1~deb12u1"],
      "kev": {"listed": false, "date_added": null, "due_date": null, "ransomware": false},
      "epss": {"score": 0.00213, "percentile": 0.59, "date": "2026-12-02"},
      "references": ["https://security-tracker.debian.org/tracker/CVE-2024-0727"],
      "published": "2024-01-26T09:15:07Z",
      "modified": "2025-11-03T21:15:00Z"
    }
  ],
  "coverage": [
    {"ecosystem": "Debian:12", "source": "mirror", "updated": "2026-12-03T06:00:12Z", "newest": "2026-12-02", "packages": 412}
  ],
  "generated": "2026-12-03T10:15:00Z"
}
```

- One finding per package and OSV record. Several records can describe the
  same CVE (for PyPI, a `GHSA-…` and a `PYSEC-…` record); `cve` lets a client
  group them.
- `package` echoes the request entry (`purl` is null when the list form was
  used; ecosystem/name/version are always filled, derived from the purl if
  needed).
- `aliases`: the record's `aliases` and `upstream` ids.
- `cve`: the first `CVE-…` among id and aliases, or null.
- `summary`: the record's `summary`, or the first paragraph of `details`; at
  most 300 characters.
- `severity.level`: `low|medium|high|critical|unknown`; `source`:
  `cvss_v4|cvss_v3|cvss_v2|database|ecosystem|none`; `score` and `vector` are
  null when unknown. The newest CVSS version present is used and its base
  score is computed here; without a vector the rating of the publishing
  database (`database_specific.severity`) is used, then the rating of the
  distribution (Ubuntu priority, Debian urgency, the `Important:` prefix of
  Red Hat style advisory titles). Severity stated for the affected package
  wins over severity stated for the record.
- `fixed`: fixed versions for this package's ecosystem that are newer than the
  version asked about, possibly empty.
- `kev`: entry of the CISA Known Exploited Vulnerabilities catalog for one of
  the CVEs of the finding; `kev.listed` is false when there is none.
- `epss`: the highest EPSS score among the CVEs of the finding, with the date
  of the EPSS file; null when there is no score.
- `references`: up to 20 URLs, advisories first.
- `published`, `modified`: as in the record; `published` can be null.
- `coverage`: one entry per ecosystem of the request with the number of
  packages. `source` is `mirror` (answered from the local copy), `upstream`
  (forwarded to api.osv.dev) or `none` (the ecosystem could not be answered:
  findings for it are unknown, not zero). `updated` is the time of the last
  successful refresh of that data (for `upstream`: the time of the answer),
  null for `none`. `newest` is the day the newest record for that release was
  published, or null; see [below](#how-recent-the-records-of-a-release-are).
- Errors: 401 without or with a wrong key, 413 body too large, 422 invalid
  body, 429 rate limit (with `Retry-After`); error body
  `{"error": {"code": "…", "message": "…"}}`.

Details the shape above leaves open:

- `coverage[].source` is `none` for: an ecosystem that is not mirrored (with
  forwarding off), a name that is not an OSV ecosystem, an ecosystem that is
  configured but not loaded yet, a distribution release the mirror holds no
  record for (`Debian:99`), and packages that cannot be mapped at all. The
  last group is counted under labels that start with `unmapped:`:
  `unmapped:<purl type>` or `unmapped:<purl type>/<namespace>` (no OSV
  ecosystem for this kind of package URL), `unmapped:no-purl`,
  `unmapped:invalid-purl`, `unmapped:no-version`.
- Identical request entries are counted and answered once.
- At most 20,000 packages per request (`max_report_packages`). More are
  refused with 413 `too_many_packages`; send them in several requests.
- In the list form a `{purl}` entry may carry `version` when the purl has
  none. A package without version, an unknown field type or an unparseable
  purl makes the request invalid (422).
- The header `X-Advisories-Source` lists the sources used (`mirror`,
  `upstream`, `none`).
- An answer with more than 2,000 findings is sent with chunked transfer
  encoding, without `Content-Length`. The JSON document is the same.

### How recent the records of a release are

A release that no longer gets advisories is still covered: `Debian:10` has
records, so its `source` is `mirror`, and an installation of it gets few
findings because nothing new is written for it. `coverage[].newest` tells
this apart from a release that is looked after and has nothing open.

- `newest` is the day (`YYYY-MM-DD`, UTC) of the newest `published` time
  among the mirrored records that affect a package of the release. These are
  the records a question for that name is matched against: for `Debian:10`
  the records with an affected package in exactly `Debian:10`; for
  `Ubuntu:22.04` also those of `Ubuntu:22.04:LTS` and `Ubuntu:Pro:22.04:LTS`;
  for a Red Hat or SUSE release named by a package URL, those of its
  repositories or modules.
- For a name without a release (`PyPI`, `npm`, also `Debian` alone) all
  records of the ecosystem count.
- Not counted: withdrawn records, records without `published`, and a
  `published` time that lies more than a day after the load (a mistake in the
  record).
- `newest` is null when no counted record exists, and always for the sources
  `upstream` and `none`. A release without any record has the source `none`.
- `published` is used and not `modified`: records of a release are still
  rewritten after its last advisory, so `modified` stays recent. In the data
  of 2026-12-04 the newest `published` of `Debian:10` was 2024-07-01 and its
  newest `modified` 2026-11-20.
- The day is recorded when the data is loaded, not computed per request. A
  full load sets it exactly. An incremental refresh only raises it: a record
  that is withdrawn or removed lowers it at the next full load (weekly by
  default).
- The day says when the last advisory for the release was published. It does
  not say whether the release is supported; where the line between current
  and abandoned lies is the client's decision. Small ecosystems and releases
  with few packages can have an old day while they are looked after.

Days in the data of 2026-12-04, as an illustration: `Debian:10` 2024-07-01,
`Debian:11` 2026-08-31, `Debian:12` 2026-12-03, `Alpine:v3.13` 2024-04-16,
`Alpine:v3.20` 2026-11-05, `Ubuntu:23.10` 2024-06-11, `Ubuntu:24.04:LTS`
2026-12-03. The Ubuntu releases from `Ubuntu:14.04:LTS` on all had 2026-12-03:
records naming these releases are still published, so for Ubuntu the day
does not single out the releases whose standard support has ended.

### Package URLs

| purl | OSV ecosystem | package name looked up |
| --- | --- | --- |
| `pkg:pypi`, `npm`, `golang`, `cargo`, `maven`, `gem`, `nuget`, `composer` | `PyPI`, `npm`, `Go`, `crates.io`, `Maven`, `RubyGems`, `NuGet`, `Packagist` | as api.osv.dev builds it (`group:artifact`, `@scope/name`, `vendor/name`, module path) |
| `pkg:deb/debian/…?distro=debian-12` (also `debian-12.5`, `bookworm`) | `Debian:12` | source package |
| `pkg:deb/ubuntu/…?distro=ubuntu-24.04` | `Ubuntu:24.04:LTS`; `Ubuntu:25.10` for releases without long-term support | source package |
| `pkg:apk/alpine/…?distro=3.20.3` (also `alpine-3.20.3`) | `Alpine:v3.20` | source (origin) package |
| `pkg:rpm/rocky/…?distro=rocky-9.4` | `Rocky Linux:9` | binary package |
| `pkg:rpm/alma/…` or `almalinux/…?distro=alma-9.4` | `AlmaLinux:9` | binary package |
| `pkg:rpm/redhat/…` or `rhel/…?distro=redhat-9.4` | every `Red Hat:enterprise_linux:9::<repository>` ecosystem in the mirror (from release 10 on: `Red Hat:enterprise_linux:10.<minor>`); reported as `Red Hat:enterprise_linux:9` | binary package |
| `pkg:rpm/suse/…` or `sles/…?distro=sles-15.5` | every `SUSE:<product or module> 15 SP5` ecosystem in the mirror; reported as `SUSE:Linux Enterprise Server 15 SP5` | source package |
| `pkg:rpm/opensuse/…?distro=opensuse-leap-15.6` | `openSUSE:Leap 15.6` (and `… NonFree`); `openSUSE:Tumbleweed` | source package |

- The `epoch` qualifier becomes part of the version (`1:3.0.7-25.el9_3`).
- Debian, Ubuntu, Alpine, SUSE and openSUSE file their records under source
  package names. The source package is taken, in this order, from the
  component properties `aquasecurity:trivy:SrcName` / `SrcVersion` /
  `SrcRelease` / `SrcEpoch` (Trivy), from `syft:metadata:source` /
  `sourceVersion` / `originPackage` / `sourceRpm` (Syft), from the `upstream`
  qualifier of the purl (Syft), and otherwise the package's own name is used.
  A binary package whose name differs from its source package is therefore
  only matched when the BOM names the source. `finding.package` always shows
  the package as the request named it.
- Without a `distro` qualifier the `operating-system` component of the BOM is
  used; without that, the ecosystem is queried without release, as api.osv.dev
  does (`Debian`, `Alpine`, …).
- Red Hat extended-support and layered-product ecosystems
  (`Red Hat:rhel_eus:…`, `Red Hat:openshift:…`) and SUSE `-LTSS`, `-ESPOS`,
  `-BCL` products are not selected by a purl. They can be asked for by their
  OSV ecosystem name in the list form or on the OSV endpoints.
- BOM components without `purl` and without `version` (files, lock file
  holders) and the `operating-system` component are not packages and are left
  out. CycloneDX BOMs of any spec version are read; only `components`
  (nested ones included) are used.

### CycloneDX answer

With `Accept: application/vnd.cyclonedx+json` the answer is a CycloneDX 1.6
BOM: `components` holds the packages of the request (with the `bom-ref` of the
request BOM where there was one), `vulnerabilities` one entry per OSV record
with `ratings`, `description`, `recommendation` (fixed versions), `advisories`,
`references` (aliases) and `affects` (the `bom-ref`s of the affected
packages). KEV and EPSS are in `properties` named `advisories:kev:*` and
`advisories:epss:*`; coverage is in `metadata.properties` named
`advisories:coverage:<ecosystem>`, with the value
`source=…; packages=…; updated=…; newest=…` (the last two only when they are
not null).

## `GET /v1/status`

```json
{
  "version": "0.2.0",
  "ready": true,
  "generated": "2026-12-03T10:15:00Z",
  "upstream": false,
  "refresh": {"running": false, "interval_seconds": 21600, "progress": null},
  "ecosystems": [
    {"name": "Debian", "loaded": true, "updated": "2026-12-03T06:00:12Z", "age_seconds": 15288, "records": 78821}
  ],
  "feeds": [
    {"name": "epss", "updated": "2026-12-03T06:01:40Z", "age_seconds": 15200, "data_date": "2026-12-02", "records": 301245},
    {"name": "kev", "updated": "2026-12-03T06:01:38Z", "age_seconds": 15202, "data_date": "2026-12-01", "records": 1480}
  ]
}
```

While a refresh runs, `refresh.progress` says what it is doing:

```json
{"ecosystem": "Ubuntu", "number": 2, "of": 16, "phase": "import", "unit": "records", "done": 39000, "total": 78317}
```

`number` and `of` count the ecosystems of this refresh in the order of the
configuration. `phase` is `download` (unit `bytes`), `import` (unit
`records`) or `index` (the last step of a full load, without figures); `done`
and `total` can be null. The figures are written about once a second. An
incremental update of an ecosystem shows no progress of its own. During the
first load, the share of ecosystems with `loaded: true` together with this
object gives a progress figure; the ecosystems differ much in size (Ubuntu is
two thirds of the download).

With an admin key each ecosystem also has `packages`, `full_load`,
`attempted`, `error`, `object_version` and `ecosystems`; each feed `attempted`
and `error`; and the document has `data_hosts`, `mirror_bytes`, `keys`,
`limits` and the outcome of the last refresh in `refresh.last`.

## `POST /v1/refresh`

Admin scope. Starts a refresh in the background and answers `202`
`{"started": true}`, or `409` when one is running. The optional body
`{"full": true}` loads every archive again instead of updating incrementally.

## `GET /metrics`

Prometheus text format, or OpenMetrics when the `Accept` header asks for it.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `advisories_source_records` | `ecosystem` | records held |
| `advisories_source_last_success_timestamp_seconds` | `ecosystem` | last successful refresh (0: never) |
| `advisories_source_last_attempt_failed` | `ecosystem` | 1 if the last attempt failed |
| `advisories_feed_records` | `feed` | entries of KEV / EPSS |
| `advisories_feed_last_success_timestamp_seconds` | `feed` | last successful refresh (0: never) |
| `advisories_refresh_running` | | 1 while a refresh runs |
| `advisories_http_requests_total` | `route`, `method`, `status` | requests |
| `advisories_http_request_duration_seconds` | `route` | histogram |
| `advisories_packages_total` | `endpoint`, `source` | packages looked up, by answering path |
| `advisories_rejected_requests_total` | `reason` | `unauthorized`, `forbidden`, `rate_limited` |
| `advisories_build_info` | `version` | always 1 |
