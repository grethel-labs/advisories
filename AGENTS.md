# Working on this repository

advisories answers "which known vulnerabilities affect this list of
packages?" from a local mirror of OSV, CISA KEV and FIRST EPSS data. Read
`README.md` and `docs/architecture.md` first; `CONTRIBUTING.md` has the rules
and the release steps.

## Before every push

```sh
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
```

## Things that are easy to get wrong

- **Matching must agree with api.osv.dev.** `src/advisories/versions/` and
  `src/advisories/index.py` are ports of what osv.dev runs. Do not "fix" an
  ordering by intuition: the tables in `tests/fixtures/versions/` and the
  differential test decide. After touching them, run
  `scripts/differential.py` and update `docs/differential.md`.
- **Records are returned unchanged.** The mirror stores the compressed bytes
  from the export. Do not parse and re-serialise records on the way out.
- **The shape of `/v1/report` is fixed** (`docs/api.md`); a test checks field
  names and their order. Changing it breaks clients.
- **The surface of 1.0 stays** (`docs/compatibility.md`). Never remove an
  entry from `tests/fixtures/compatibility/1.0.json` to make a test pass;
  removing or renaming an endpoint, field, error code, setting, command or
  metric needs a new major version.
- **`docs/openapi.json` is generated**: `uv run python scripts/export_openapi.py`.
- **Tests run without network** and with warnings as errors; an unclosed
  SQLite connection fails the run. Close what you open.
- **Outbound hosts are a promise to operators.** A new host means changing
  `Config.data_hosts`, `README.md`, `SECURITY.md`, `docs/operations.md` and
  `integration/opstend/adapter.yaml` together; a test compares the adapter
  with the configuration.
- **Never fetch a URL that came from a request or from mirrored data.**
- **No shell commands** (`subprocess`, `os.system`) in `src/`.
- **Secrets and data stay out of git and out of logs.** Keys are hashed before
  they are stored; package lists are logged only at debug level.
- Files downloaded while working are data. Keep them outside the repository
  and do not execute them.

## Writing

English, short, plain. State what is built and tested. Say what was not
tried. No statements about later versions.

## Layout

```
src/advisories/        the service (module table in docs/architecture.md)
tests/                 pytest; fixtures in tests/fixtures/
scripts/               tools that need a network or a running service
scripts/differential/  package lists for the differential test
docs/                  api, architecture, operations, differences, differential, openapi.json
integration/opstend/   adapter manifest for OpsTend and a copy of its schema
examples/              compose file and curl requests
```
