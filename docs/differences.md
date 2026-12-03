# Differences from api.osv.dev, and what was not tried

The three OSV endpoints are meant to be usable by clients written for
api.osv.dev. This page lists where the answers differ, what the last
comparison found, and what has not been tested.

## Measured: the differential test

`scripts/differential.py` sends the same `/v1/querybatch` queries to this
service and to api.osv.dev and compares the sets of record ids per package.
The package lists are in `scripts/differential/` (how they were built is in
their first lines and in `scripts/make_differential_fixtures.py`). The full
record of the last run is [differential.md](differential.md).

Result of 2026-12-03, mirror refreshed three minutes before the queries:

| Ecosystem | Packages | Identical id sets |
| --- | ---: | ---: |
| Debian:12 | 3,078 | 100 % |
| Debian:13 | 3,077 | 100 % |
| Ubuntu:24.04:LTS | 1,724 | 99.77 % (4 packages differ) |
| Alpine:v3.20 | 1,500 | 100 % |
| Rocky Linux:9 | 907 | 100 % |
| openSUSE:Leap 15.6 | 1,500 | 100 % |
| PyPI | 852 | 100 % |
| npm | 764 | 100 % |
| Go | 251 | 100 % |
| crates.io | 389 | 100 % |
| Maven | 724 | 100 % |

14,762 of 14,766 packages had identical id sets. The four that differ:

- **Withdrawn Ubuntu records that api.osv.dev still returned.** For `bison`,
  `libxml2`, `lz4` and `openvpn` api.osv.dev listed five records
  (`UBUNTU-CVE-2025-8733`, `-8734`, `-26434`, `-62813`, `-10680`) that carry a
  `withdrawn` date from October and November 2025, both in its own
  `GET /v1/vulns/{id}` answer and in the export. This service never returns
  withdrawn records. In a separate check on the same day, 58 other withdrawn
  records from seven ecosystems were queried at api.osv.dev by a version they
  list as affected, and none was returned; so these five look like leftovers
  in the index of api.osv.dev, not like a rule to copy.

One further difference does not change id sets:

- **`modified` in `/v1/querybatch`.** Of 137,438 record ids both sides
  returned, 7 had a different `modified` value, all of them Ubuntu notices
  (`USN-…`). For these api.osv.dev printed a time about twelve minutes later
  than the `modified` field of the same record in its own `GET /v1/vulns/{id}`
  answer and in the export. This service prints the record's own field.

What the test does not cover: AlmaLinux, Red Hat, SUSE, RubyGems, NuGet and
Packagist have no package list, so their matching was compared with
api.osv.dev only in spot checks during development, not in this run. The
lists hold versions that exist in the named releases and lock files; versions
with unusual spellings are covered by the comparison tables in
`tests/fixtures/versions/`, not by this test. `/v1/query` returns the same
records as `/v1/querybatch` names; its record bodies were compared with
api.osv.dev for the recorded examples in `tests/fixtures/osvdev/` only.

Differences that come and go with time are normal: a record that changes at
api.osv.dev after the last refresh shows up as a difference until the next
refresh. The script recognises these by the modification time and counts them
separately; the run above had none.

## Deliberate differences on the OSV endpoints

| Case | api.osv.dev | This service |
| --- | --- | --- |
| Ecosystem that is not configured | answers from its full database | `501`, gRPC code 12, unless forwarding is on |
| Ecosystem configured but not loaded yet | – | `503`, gRPC code 14, `Retry-After` |
| Query with a package name but no ecosystem | searches all ecosystems | `400` "invalid query": an ecosystem is required |
| Query by `commit` | answered | only by forwarding; `501` otherwise |
| purl of a type without OSV ecosystem (`pkg:generic/…`) | `200` with `{}` | `400`: an empty answer would read as "no findings" |
| Error text of a failed query inside a batch | `error in query at index N: rpc error: code = InvalidArgument desc = …` | `error in query at index N: …` |
| `next_page_token` | its own format | its own format; tokens are not interchangeable |
| Page sizes | undocumented, depend on answer time | fixed: 3,000 records or 32 MiB for `/v1/query`, 1,000 ids per query for `/v1/querybatch` |
| Authentication | none | `Authorization: Bearer <key>` on every call |
| Other endpoints (`/v1experimental/…`, `/v1/vulns:import`) | exist | `404` |
| Extra field in error bodies | – | `error: {code, message}` next to `code` and `message` |
| Extra header | – | `X-Advisories-Source: mirror|upstream` |
| Freshness | live | as old as the last refresh (default every six hours); see `/v1/status` |

Records themselves are not changed: `/v1/query` and `/v1/vulns/{id}` return the
bytes of the export, which were equal to the API's records in every example
that was compared.

## Limits of the matching

- **Source and binary package names.** Debian, Ubuntu, Alpine, SUSE and
  openSUSE file records under source package names; Rocky Linux, AlmaLinux and
  Red Hat under binary names. api.osv.dev behaves the same way. `/v1/report`
  uses the source name when the request names it (see
  [api.md](api.md#package-urls)); a BOM that names only binary packages gets
  no findings for binaries whose source package has another name, and nothing
  in the answer says so.
- **Red Hat and SUSE products.** A purl selects the base product of a release
  (all repositories of `Red Hat:enterprise_linux:<major>`, all modules of
  `SUSE … <version>`). Extended-support and layered products are answered only
  when asked for by their OSV ecosystem name.
- **Releases without records.** A release the mirror holds no record for
  (`Debian:99`, a new point release of SUSE) is reported with coverage `none`
  by `/v1/report`. The OSV endpoints answer `{}` for it, as api.osv.dev does.
- **Unparseable versions.** A version that the ecosystem's ordering cannot
  parse is compared as text against the versions a record lists, as
  api.osv.dev does; ranges cannot match it.
- **Deleted records.** A record removed at the source stays in the mirror
  until the next full load of its ecosystem (weekly by default).

## Severity, KEV and EPSS

These are additions of `/v1/report`; api.osv.dev has no counterpart to compare
with.

- CVSS base scores are computed here. Versions 2 and 3 follow the published
  formulas. Version 4 is a port of the reference calculator of FIRST with its
  lookup table; it was checked against eight vectors with known scores, not
  against the reference implementation as a whole.
- Without a CVSS vector the level comes from words (`database_specific.severity`,
  Ubuntu priority, Debian urgency, an `Important:` style title prefix). The
  mapping of these words to `low|medium|high|critical` is this service's choice.
- KEV and EPSS are joined by CVE id through the record's id, `aliases` and
  `upstream`. A record without a CVE id among them gets neither.

## Not tried

- Running behind OpsTend: the adapter manifest is validated against OpsTend's
  schema and draft rules, but the adapter was not installed on an OpsTend
  system.
- More than one server process on the same data directory.
- Real BOMs written by Syft: the Syft test input is written by hand after
  Syft's source code and test data. The Trivy input is a real Trivy BOM.
- CycloneDX input in XML or Protobuf form (only JSON is read), and SPDX.
- Forwarding to an OSV API other than api.osv.dev.
- Data directories on network file systems.
- Load from many clients at once; the benchmark sends one request at a time.
