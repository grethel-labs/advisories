# Changelog

Releases are published by `.github/workflows/release.yml` on every merge to `main` that
calls for one; the notes of each [GitHub release](https://github.com/grethel-labs/advisories/releases) are the changelog from
then on, written from the Conventional Commit titles of the merged pull requests
([rules](https://github.com/grethel-labs/.github/blob/main/actions/README.md)). This file
keeps the history before that.

Versions follow [Semantic Versioning](https://semver.org/). Releases below 1.0
were pre-releases. What stays the same between releases of one major version
is in [docs/compatibility.md](docs/compatibility.md).

## 1.1.0 - 2026-12-07

The OpsTend adapter (`integration/opstend/adapter.yaml`, version 1.1.0) and
`examples/compose.yaml` name the 1.1.0 image by tag and digest.

A minor release: it adds to the interface in
[docs/compatibility.md](docs/compatibility.md) and changes nothing that was
there; `tests/fixtures/compatibility/1.0.json` still passes. New for an
operator: a default ecosystem (`Arch Linux`, about 1 MB) and three outbound
hosts (`security.archlinux.org`, `api.osv.dev`, `api.github.com`), which the
OpsTend adapter allows.

- Keys for applications that an orchestrator wires to the service:
  `advisories key revoke` takes `--scope` (only a key of that scope is
  revoked, any other is refused) and `--if-exists` (a revoked or unknown key
  is not an error), `key add` flushes the key before it confirms on standard
  error, and the OpsTend adapter has the actions `client-key-add` and
  `client-key-revoke`. Without the new options the commands behave as before.
  The actions need an image later than 1.0.0. See
  `integration/opstend/README.md`.
- The ecosystem `Arch Linux`, mirrored by default: OSV has no Arch Linux data,
  so the service reads the Arch Linux security tracker
  (`ADVISORIES_ARCH_TRACKER_URL`, `security.archlinux.org/issues/all.json`),
  checks its shape strictly (a document it does not know is refused and the
  data held stays, as is a document with fewer than half the records held),
  turns every group that affects a version into an OSV-shaped record (`AVG-…`,
  the CVE ids as aliases, the tracker's severity) and compares versions as
  pacman does (`alpm_pkg_vercmp`). Reports, queries, coverage and bundles
  treat it like every other ecosystem. The OpsTend adapter mirrors it and may
  reach `security.archlinux.org`.
- Questions about source repositories, on by default (`ADVISORIES_REPOSITORIES`):
  `POST /v1/query` with the ecosystem `GIT` gives api.osv.dev's records of a git
  repository at a tag, and `GET /v1/repositories/github/{owner}/{name}/advisories`
  the security advisories GitHub publishes for a repository. Neither is mirrored:
  the service asks api.osv.dev and api.github.com, keeps each answer for
  `ADVISORIES_REPOSITORY_CACHE` (six hours) and gives a kept answer when the source
  cannot be reached. `GET /v1/status` has `repositories`. Two outbound hosts are
  new, `api.osv.dev` and `api.github.com`; the OpsTend adapter allows them. New
  error codes: `invalid_repository` (400), `upstream_limited` (503). Settings,
  routes and answers of 1.0 are unchanged.
- `POST /v1/threats`: KEV and EPSS of up to 1,000 CVE ids from the mirrored feeds,
  for flaws known from elsewhere (the advisories of a source repository).
- The logo is redrawn to the rule set of the Grethel Labs service marks
  (`assets/brand/`, [docs/branding.md](docs/branding.md)). The README has diagrams
  drawn by excaliplant from `docs/diagrams/*.puml`; `scripts/render-diagrams.sh`
  renders them and `tests/test_diagrams.py` checks that they match their sources.
  `integration/opstend/README.md` names OpsTend 0.47.0, which carries the adapter of
  1.0.0.

## 1.0.0 - 2026-12-05

The first stable release. The service is the one of 0.3.0; its answers,
settings, commands and data directory are unchanged.

The OpsTend adapter (`integration/opstend/adapter.yaml`, version 1.0.0) and
`examples/compose.yaml` name the 1.0.0 image by tag and digest.

- [docs/compatibility.md](docs/compatibility.md) states what releases of major
  version 1 keep and what they can change.
  `tests/fixtures/compatibility/1.0.json` lists the routes, fields, error
  codes, settings, commands, the connection data and metrics of 1.0, and
  `tests/test_compatibility.py` fails when one of them is gone. The same test
  checks that every route except `/healthz` and `/readyz` needs a key, that
  every error code the code can give is in the table of `docs/api.md` and that
  every setting is in `docs/operations.md`.
- `SECURITY.md`: fixes are made for the newest release of the newest major
  version.
- The OpsTend adapter runs the service with HTTPS only (`ADVISORIES_TLS_AUTO`,
  port 8444, plain HTTP not published), has the setting `names` for the
  addresses in the certificate and the action `connection`, which prints the
  address and the authority. It needs an OpsTend that fills `names`, reads
  `connection` and trusts its `ca_pem` for the managed service; see
  `integration/opstend/README.md`. The adapter names the image of 0.3.0.

## 0.3.0 - 2026-12-04

The answers keep every field of 0.2.0 and gain one.

- `/v1/report` has a top-level list `feeds`, between `coverage` and
  `generated`, with `name`, `updated` and `data_date` of the KEV catalog and
  of the EPSS scores. `updated` and `data_date` are null when the feed was
  never loaded: `kev.listed: false` then means unknown. The CycloneDX answer
  carries the same in the metadata properties `advisories:feed:kev` and
  `advisories:feed:epss`.
- At most `ADVISORIES_MAX_CONCURRENT_REPORTS` reports (default 2) are built
  at the same time. A further request waits up to 60 seconds for a free place
  and is then refused with 503 `busy` and `Retry-After: 30`. The metric
  `advisories_rejected_requests_total` counts it with `reason="busy"`.
- Records fetched by an incremental update are checked against the MD5 digest
  the storage host states, as whole archives were; a mismatch is fetched again
  and then counts as a failed ecosystem, which keeps its data.
- A KEV or EPSS document with fewer than half the entries held is refused and
  the held entries stay. `advisories refresh --full` or
  `POST /v1/refresh {"full": true}` takes it anyway.
- HTTPS without certificates from elsewhere: with `ADVISORIES_TLS_AUTO=true`
  the service makes an authority of its own and a server certificate it signs
  for the names in `ADVISORIES_TLS_NAMES` (and `localhost`, `127.0.0.1`,
  `::1`), keeps both in `tls/` of the data directory, renews the server
  certificate at start and once a day while it runs, and serves only HTTPS.
  The new command `advisories connection` prints, as JSON, the address and
  the authority (`ca_pem`) a client needs. Any HTTPS is TLS 1.2 or newer. The
  admin view of `/v1/status` has `tls`.
- New runtime dependency `cryptography` (50.0.2), to make these certificates
  without starting other programs.
- Error messages of the service's own errors say what to do, for example
  which setting to raise. The `error.code` values are unchanged; messages on
  the OSV endpoints that api.osv.dev also gives are unchanged.
- Documentation: the standard behind every interface (`docs/api.md`), the
  checks of downloads, what happens while a data host is down and where the
  age of the data shows (`docs/operations.md`), every error code in the table.
- Tests: HTTPS with a certificate of an own authority and with the service's
  own one (`tests/test_tls.py`); the image test also runs the image with
  `ADVISORIES_TLS_AUTO` and checks it with the output of `advisories connection`,
  and the answers OpsTend's slot contract `vulnerability-data` relies on
  (`tests/test_opstend_contract.py`).
- CodeQL looks at the Python code and the workflows on every change.
- `integration/opstend/adapter.yaml` and `examples/compose.yaml` of this
  release name the 0.2.0 image by tag and digest, the newest published when
  the release was made.

## 0.2.0 - 2026-12-04

- `/v1/report`: every coverage entry has the field `newest`, the day
  (`YYYY-MM-DD`) of the newest `published` time among the mirrored records of
  the release that was asked (`Debian:10`), or of the whole ecosystem for a
  name without release (`PyPI`). It is null when no such record has a
  publication time and for the sources `upstream` and `none`. With it a client
  can tell a release that no longer gets advisories from one that has nothing
  open. The CycloneDX answer carries it in the coverage property.
- The day is recorded while the data is loaded. A data directory of 0.1.0 is
  loaded in full once at the first refresh, which starts at once; until then
  `newest` is null.
- `integration/opstend/adapter.yaml` and `examples/compose.yaml` name the
  image by tag and digest.
- Workflow `verify-release`, started by hand: checks the signature, the SBOM
  attestation and the provenance attestation of a published version and runs
  the image test on linux/amd64 and linux/arm64.

## 0.1.0 - 2026-12-03

First pre-release.

- Local mirror of the OSV exports for sixteen ecosystems, the CISA KEV catalog
  and the FIRST EPSS scores, with scheduled incremental refresh and a weekly
  full reload.
- OSV API v1 endpoints `POST /v1/query`, `POST /v1/querybatch` and
  `GET /v1/vulns/{id}`; records are returned as downloaded.
- `POST /v1/report` for a package list or a CycloneDX BOM, with severity, fixed
  versions, KEV and EPSS per finding and a `coverage` section; CycloneDX output
  on request.
- Version ordering for Debian, Ubuntu, Alpine, RPM distributions, PyPI, npm,
  Go, crates.io, Maven, RubyGems, NuGet and Packagist.
- API keys with `read` and `admin` scopes, stored as hashes.
- `GET /v1/status` with the age of the data per ecosystem and feed and the
  progress of a running refresh; `/healthz`, `/readyz`, `/metrics`,
  `/openapi.json`.
- An adapter manifest for OpsTend in `integration/opstend/`.
- Optional forwarding of queries for ecosystems that are not mirrored to
  api.osv.dev (off by default).
- Bundles for hosts without network access: `advisories bundle export` and
  `advisories bundle import`.
- Container image for linux/amd64 and linux/arm64.
