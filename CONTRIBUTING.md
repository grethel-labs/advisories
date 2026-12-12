# Contributing

## Set-up

Python 3.13 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest
```

CI runs exactly these, builds the image on amd64 and arm64, and starts it with
the test fixtures (`scripts/image_smoke.sh`). CodeQL (`security-extended`)
looks at the Python code and the workflows. All of it has to pass, and code
scanning has to show no open alert; an alert is fixed in the code, not
dismissed.

`tests/test_tls.py` makes its certificates with the `openssl` command, which
has to be installed.

## Rules

- **Tests need no network.** Anything that talks to a real host belongs in
  `scripts/`. Tests use the fixtures in `tests/fixtures/` and the stand-in for
  the data hosts in `tests/helpers.py`.
- **Version orderings follow osv.dev.** A change in `src/advisories/versions/`
  or in the matching has to keep the tables in `tests/fixtures/versions/`
  passing, and the differential test has to be run again
  (`scripts/differential.py`, see below). Record the new result in
  `docs/differential.md` and explain new differences in `docs/differences.md`.
- **What 1.0 offers stays.** `tests/fixtures/compatibility/1.0.json` lists
  the routes, fields, error codes, settings, commands and metrics of 1.0, and
  `tests/test_compatibility.py` checks the code against it. Add to the
  service freely; do not take entries out of that file. A change that breaks
  [docs/compatibility.md](docs/compatibility.md) needs a new major version and
  a **Breaking** heading in `CHANGELOG.md`.
- **The API is documented in three places** that have to agree:
  `docs/api.md`, the models in `src/advisories/schemas.py`, and
  `docs/openapi.json`. After a change run
  `uv run python scripts/export_openapi.py`; a test compares the file with the
  running application.
- **Few dependencies.** A new runtime dependency needs a reason in the pull
  request. `uv.lock` is committed. `[tool.uv] exclude-newer` in
  `pyproject.toml` keeps releases younger than two weeks out; move the date
  forward on purpose when updating.
- **No shell commands from the service**, no writes outside the data
  directory, no fetching of URLs that came from a request or from data.
- **Pin what CI uses.** Actions by commit with the release in a comment, base
  images by digest. `tests/test_repository.py` checks it.
- **Text.** English. Documentation states what is built and tested, and says
  plainly what was not tried. No announcements of later work.
- **Commits** follow [Conventional Commits](https://www.conventionalcommits.org/).
- Downloaded data, mirrors, bundles and keys are never committed. The data
  directory is ignored by git.

## Scripts

| Script | Purpose | Network |
| --- | --- | --- |
| `scripts/differential.py` | Compare `/v1/querybatch` with api.osv.dev for the lists in `scripts/differential/` | api.osv.dev (cached, one request per second) |
| `scripts/make_differential_fixtures.py` | Rebuild those lists from public package indexes and lock files | distribution mirrors, raw.githubusercontent.com |
| `scripts/benchmark.py` | Time `/v1/report` against a running service | no |
| `scripts/export_openapi.py` | Write `docs/openapi.json` | no |
| `scripts/make_fixture_site.py`, `scripts/smoke.py`, `scripts/image_smoke.sh` | The image test of CI | no |

Running the differential test:

```sh
uv run advisories --data-dir data refresh
uv run python scripts/differential.py --data-dir data --write docs/differential.md
```

## Releases

Versions follow [Semantic Versioning](https://semver.org/) and come from the commits:
every merge to `main` runs `.github/workflows/release.yml` with the shared
[grethel-labs release actions](https://github.com/grethel-labs/.github/blob/main/actions/README.md).
A `feat:` title releases a new minor version, `fix:`, `perf:`, `security:` and
`refactor:` a patch version, a breaking change (`feat!:` or a `BREAKING CHANGE:` footer)
a new major version; other titles release nothing. The label `release:none` holds a
merge back; `release:patch`, `release:minor` and `release:major` ask for at least that
bump. A `Release-As: X.Y.Z` footer names the version.

The workflow runs CI, writes the version into `src/advisories/__init__.py` of the build,
runs the image test, pushes the image for linux/amd64 and linux/arm64 to
`ghcr.io/grethel-labs/advisories:X.Y.Z`, signs it with cosign (keyless), attaches a
CycloneDX SBOM and a provenance attestation, and creates the GitHub release with notes
from the commits (hand-written notes in `docs/releases/X.Y.Z.md` come first) and the
signed SBOM. The Git tag `v1` moves to the newest 1.x.y release. There is no `latest`
image tag. A manual run of the workflow is a dry run: it builds and tests the image and
publishes nothing.

After a release, update the image reference (tag and digest) in
`integration/opstend/adapter.yaml` and `examples/compose.yaml`, then start the
`verify-release` workflow by hand with the version. It reads the image from the
registry, checks the signature, the SBOM attestation and the provenance
attestation, and runs the image test on linux/amd64 and linux/arm64.
