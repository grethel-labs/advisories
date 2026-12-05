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

Result of 2026-12-03, mirror refreshed four minutes before the queries:

| Ecosystem | Package list | Packages | With findings | Identical id sets |
| --- | --- | ---: | ---: | ---: |
| Debian:12 | sample of the release | 3,078 | 204 | 100 % |
| Debian:13 | sample of the release | 3,077 | 142 | 100 % |
| Ubuntu:24.04:LTS | sample of the release | 1,724 | 325 | 99.77 % (4 packages differ) |
| Alpine:v3.20 | sample of the release | 1,500 | 1 | 100 % |
| Rocky Linux:9 | BaseOS of 9.2 | 907 | 378 | 100 % |
| AlmaLinux:9 | BaseOS of 9.2 | 1,446 | 1,008 | 100 % |
| Red Hat:enterprise_linux:9::baseos | the Rocky Linux 9.2 packages, asked as Red Hat packages | 907 | 496 | 100 % |
| openSUSE:Leap 15.6 | sample of the release | 1,500 | 102 | 100 % |
| SUSE:Linux Enterprise Module for Basesystem 15 SP6 | the Leap 15.6 packages that come from SUSE Linux Enterprise | 1,500 | 75 | 100 % |
| PyPI | home-assistant 2023.1.0 | 852 | 13 | 100 % |
| npm | npm 8.0.0 | 764 | 47 | 100 % |
| Go | Kubernetes 1.24.0 | 251 | 26 | 100 % |
| crates.io | Rust 1.60.0 | 389 | 48 | 100 % |
| Maven | Elasticsearch 8.5.0 | 724 | 139 | 100 % |
| RubyGems | Mastodon 4.2.0 | 315 | 44 | 100 % |
| NuGet | Jellyfin 10.9.0 | 84 | 2 | 100 % |
| Packagist | Matomo 4.10.0 | 76 | 6 | 100 % |

19,090 of 19,094 packages had identical id sets; api.osv.dev returned 158,341
record ids for them. The four packages that differ:

- **Withdrawn Ubuntu records that api.osv.dev still returned.** For `bison`,
  `libxml2`, `lz4` and `openvpn` api.osv.dev listed five records
  (`UBUNTU-CVE-2025-8733`, `-8734`, `-26434`, `-62813`, `-10680`) that carry a
  `withdrawn` date from October and November 2025, both in its own
  `GET /v1/vulns/{id}` answer and in the export. This service never returns
  withdrawn records. In a separate check on the same day, 58 other withdrawn
  records from seven ecosystems were queried at api.osv.dev by a version they
  list as affected, and none was returned; so these five look like leftovers
  in the index of api.osv.dev, not like a rule to copy.

`modified` in `/v1/querybatch` was equal for every record id both sides
returned. In an earlier run on the same day (11 lists, 21:43 UTC) it differed
for 7 Ubuntu notices (`USN-…`): api.osv.dev printed a time twelve minutes
later than the `modified` field of the same record in its own
`GET /v1/vulns/{id}` answer and in the export, which is what this service
prints. At the next refresh, 25 minutes later, the export had the later time too.

How much the lists prove differs:

- The Red Hat and SUSE lists are not package lists of those products, whose
  indexes are not public. They ask for packages of a rebuild (Rocky Linux) and
  of a sibling distribution (openSUSE Leap) under the Red Hat and SUSE
  ecosystem names. That exercises the matching with real records and
  realistic versions; it does not show what a real host of those products
  would report.
- The NuGet and Packagist lists are small and have few findings (2 and 6
  packages), and the Alpine list has one. Agreement there says little beyond
  "no false findings".
- The lists hold versions that exist in the named releases and lock files;
  versions with unusual spellings are covered by the comparison tables in
  `tests/fixtures/versions/`, not by this test.
- `/v1/query` returns the records that `/v1/querybatch` names; its record
  bodies were compared with api.osv.dev only for the recorded examples in
  `tests/fixtures/osvdev/`.
- purl queries and `/v1/report` are not part of this comparison.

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
- `coverage[].newest` rests on the `published` times of the records. It was
  looked at for the releases named in [api.md](api.md#how-recent-the-records-of-a-release-are),
  not checked against the support dates of the distributions; for Ubuntu it
  does not show which releases are out of standard support.

## Tried by hand only

These work in the automated tests against stand-ins and were tried once
against the real thing, on 2026-12-03:

- Forwarding to the live api.osv.dev for ecosystems that are not mirrored,
  through `/v1/query` and `/v1/report`.
- Loading all sixteen default ecosystems from the real data hosts, and
  incremental refreshes afterwards.

Tried once on 2026-12-04, from a checkout:

- A data directory written by 0.1.0, refreshed by 0.2.0: every ecosystem was
  loaded in full again (4 min 35 s), the refresh after that changed nothing,
  and `/v1/report` answered with `coverage[].newest` 2024-07-01 for
  `Debian:10` and 2026-12-03 for `Debian:12`.

Serving HTTPS with `ADVISORIES_TLS_CERT_FILE` and `ADVISORIES_TLS_KEY_FILE`
was tried by hand with a self-signed certificate on 2026-12-03. Since 0.3.0,
`tests/test_tls.py` starts the service with a certificate of a test authority
on every change (see [operations.md](operations.md#tls)).

The published images of 0.1.0 and 0.2.0 were checked on 2026-12-04 by the
`verify-release` workflow, on linux/amd64 and linux/arm64: signature, SBOM
attestation, provenance attestation, and the image test with fixture data.

Tried on 2026-12-04 and 2026-12-05 on lab machines run by OpsTend, which
pulled the images by digest without a registry login:

- Installed by OpsTend from the 0.2.0 adapter as its vulnerability data
  service: the first load of all default ecosystems, then OpsTend's security
  scan of five hosts and eleven images through the service, every target
  checked.
- Moved by OpsTend to the 0.3.0 adapter (tried on a copy of the data first):
  the service then answered only over HTTPS on 8444 with its own authority,
  OpsTend read the address and the authority with `advisories connection`,
  and the same scan ran over HTTPS. Plain HTTP on 8444 and the old 8080 no
  longer answered.
- Without a way out (its proxy stopped): the scan still checked every target
  from the local data; `advisories refresh` failed per ecosystem and feed,
  kept every record, and `advisories status` named the failure with the age.
  With the proxy back, the next refresh succeeded for all of them.

## Not tried

- A first installation of 0.3.0 by OpsTend (the HTTPS service was reached by
  moving an installed 0.2.0).
- `examples/compose.yaml` was not started anywhere.
- The published image against the real data hosts: the image test uses
  fixture data; the full load was done from a checkout.
- More than one server process on the same data directory.
- Real BOMs written by Syft: the Syft test input is written by hand after
  Syft's source code and test data. The Trivy input is a real Trivy BOM.
- CycloneDX input in XML or Protobuf form (only JSON is read), and SPDX.
- Forwarding to an OSV API other than api.osv.dev.
- Data directories on network file systems.
- Load from many clients at once; the benchmark sends one request at a time.
