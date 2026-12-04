# Changelog

Versions follow [Semantic Versioning](https://semver.org/). Releases below 1.0
are pre-releases: anything may change between them.

## Unreleased

Changes on `main` after 0.2.0; the service code is unchanged.

- `integration/opstend/adapter.yaml` and `examples/compose.yaml` name the 0.2.0
  image by tag and digest.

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
