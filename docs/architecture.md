# Architecture

## Overview

```
 storage.googleapis.com   www.cisa.gov   epss.empiricalsecurity.com
        │ all.zip, modified_id.csv,   │ KEV JSON      │ EPSS CSV
        │ single records              │               │
        └──────────────┬──────────────┴───────────────┘
                       ▼
              refresh process (starts, loads, ends)
                       │ writes
                       ▼
        data/mirror.db  (SQLite, WAL)      data/keys.db (key hashes)
                       ▲ reads                   ▲
                       │                         │
              server process (uvicorn + FastAPI) ┘
                       ▲
                       │ HTTP, Authorization: Bearer <key>
                    clients
```

Two kinds of processes share one data directory. The server only reads the
mirror. A refresh is a process of its own, started by the server on a schedule
or by `advisories refresh`; a lock file makes sure only one runs.

The code is in `src/advisories/`:

| Module | Task |
| --- | --- |
| `versions/` | Version orderings per ecosystem |
| `ecosystems.py`, `index.py`, `engine.py` | Which records affect a package version |
| `store.py`, `importer.py` | The SQLite mirror and loading archives into it |
| `download.py`, `refresh.py`, `feeds.py` | Fetching from the data hosts; KEV and EPSS parsing |
| `arch.py` | The Arch Linux security tracker (`security.archlinux.org`), checked strictly and turned into OSV-shaped records of the ecosystem `Arch Linux` |
| `bundle.py` | Export and import for hosts without network |
| `purl.py`, `cyclonedx.py`, `report.py`, `severity.py`, `cvss.py`, `summary.py` | `/v1/report` |
| `api.py`, `schemas.py`, `limits.py`, `metrics.py`, `keys.py` | The HTTP interface |
| `upstream.py` | Optional forwarding to api.osv.dev |
| `repositories.py` | Questions about source repositories: OSV's records of a git repository at a tag, and GitHub's repository advisories, asked of api.osv.dev and api.github.com and kept for a while |
| `service.py`, `cli.py`, `config.py`, `log.py` | Running it |
| `tls.py` | The service's own authority and certificate (`ADVISORIES_TLS_AUTO`) |

Runtime dependencies: FastAPI, uvicorn, httpx, `packaging`, `packageurl-python`,
`prometheus-client` and `cryptography` (to make the service's own
certificates without starting other programs), with what they need.
Everything is pinned in `uv.lock`; `pyproject.toml` lets the resolver see only releases that were at
least two weeks old when the lock was made.

## The mirror

`mirror.db` is one SQLite database in WAL mode. Each ecosystem ("source") has
two tables per generation:

- records: id, modification time, withdrawn flag, a short summary used by
  `/v1/report`, and the record itself as the deflate stream that was in the
  downloaded zip file. The stream is copied, not recompressed, and is inflated
  when a record is returned, so the answer has the bytes OSV published.
- groups: one row per package name with everything needed to decide which
  records affect a version: for each record its ranges and listed versions.

A full load writes a new generation next to the current one and then changes
one row that says which generation is current. Readers hold a read transaction
for the length of a request, so a request sees either the old or the new
generation, never a mixture. The old generation is dropped afterwards. An
incremental update changes records and groups of the current generation in one
transaction.

While a large archive is loaded, the entries are staged in a temporary SQLite
file under `data/tmp` instead of in memory; the Ubuntu export alone lists more
than a hundred million affected versions. This is what keeps the refresh
process at about 500 MB.

While the records are read, the load also notes for every OSV ecosystem name
of the source (`Debian:10`, `Debian:12`, …) the newest `published` day among
its records. The result is one small row per source, written in the same
transaction that publishes the generation or applies an incremental update;
`/v1/report` reads it once per coverage entry for `coverage[].newest`.

KEV and EPSS are two plain tables, replaced as a whole.

Withdrawn records are kept, so that `GET /v1/vulns/{id}` can return them, and
are left out of query answers.

## Matching

A query names an ecosystem (`Debian:12`), a package name and usually a
version. The rules follow the query code of the api.osv.dev server:

- An affected entry is found under its full ecosystem name, under the name
  before the first colon, and for Ubuntu under the name without `:Pro` and
  `:LTS`. A query ecosystem must equal one of these.
- A version listed in `affected[].versions` matches by equality. A query for
  `Alpine` or `Ubuntu` without a release uses only these lists.
- For `ECOSYSTEM` and `SEMVER` ranges the events are sorted with the
  ecosystem's version ordering and the last event that is not greater than the
  version decides: `introduced` means affected, `last_affected` means affected
  when equal, `fixed` and `limit` mean not affected.
- Package names are normalised where the ecosystem does it (PyPI).

### Version orderings: library or own code

Version comparison decides every answer, so existing libraries were measured
before anything was written. The reference is the set of comparison tables of
[osv-scalibr](https://github.com/google/osv-scalibr) (`semantic/testdata`),
the library api.osv.dev itself compares versions with. They are in
`tests/fixtures/versions/`.

[univers](https://github.com/aboutcode-org/univers) 32.0.1 (Apache-2.0 with
BSD and MIT parts) against these tables, lines that compare wrongly or cannot
be parsed:

| Ordering | Lines | univers: wrong | univers: not parsed | This repository |
| --- | ---: | ---: | ---: | --- |
| Debian (dpkg) | 14,472 | 0 | 0 | all pass |
| RPM | 165 | 2 | 24 | all pass |
| Alpine (apk) | 14,757 | 0 | 107 | all pass |
| PyPI | 12,413 | 0 | 81 | all pass |
| SemVer (npm, Go, crates.io) | 86 | 0 | 0 | all pass |
| Maven | 14,855 | 10 | 0 | all pass |
| RubyGems | 4,123 | 0 | 2 | all pass |
| NuGet | 35 | 0 | 0 | all pass |
| Packagist | 10,727 | 760 | 4 | all pass; 6 lines with `#` in a version are refused as invalid, as api.osv.dev refuses them |

On real data univers could not parse 51 of the 5,719 distinct Alpine versions
that appear in range events of the Alpine export (for example `1.9.5p2-r0`).
It also depends on `semantic-version`, whose last release was in 2022.

Decision: the orderings in `src/advisories/versions/` are ports of the
osv-scalibr algorithms (Apache-2.0, credited in `NOTICE`), with `packaging`
for valid PEP 440 versions. `packageurl-python` (MIT) is used to parse package
URLs. The tables run as tests on every change. The comparison with univers
was done once, on 2026-12-03, and is not repeated by a script in this
repository.

The differential test ([differential.md](differential.md)) checks the whole
chain against api.osv.dev with real package lists.

## The report

`/v1/report` resolves each entry to an ecosystem, a package name and a
version (see [api.md](api.md#package-urls)), runs the same matching as the OSV
endpoints, and adds per finding: a severity (CVSS base score computed from the
vector, or a rating in words), the fixed versions that apply, the KEV entry
and the EPSS score found through the CVE ids of the record. `coverage` says
for every ecosystem of the request whether it could be answered. What a
record contributes is computed once per request and shared by all packages it
affects; answers with more than 2,000 findings are sent in pieces.

## What the service defends against

The service holds no secrets of other systems and its data is public. What an
attacker can gain is: the package lists of the clients (which show what is
unpatched), false answers, the service as a stepping stone into the network,
and its availability.

| Threat | Measure |
| --- | --- |
| Someone without a key reads or queries | Every endpoint except `/healthz` and `/readyz` needs a key. Keys are 256-bit random values; only SHA-256 hashes are stored; comparison takes constant time. |
| A stolen key | Keys are per client, named in the log, and can be revoked at once. `read` keys cannot start refreshes or see the detailed status. |
| A request makes the service connect somewhere (SSRF) | No URL from a request, a BOM or a record is ever fetched. Outbound connections go only to the configured data hosts; redirects to other hosts are refused. |
| A hostile or damaged archive (zip bomb, path traversal) | Archive members are never written to disk under their own names: they are read into memory one at a time, with limits on member size (256 MiB), total size and member count. Bundles accept only a fixed set of member names, plain files, and check size and SHA-256 of each before use. |
| A broken or tampered download | Size limits, timeouts, the MD5 digest the storage host states for archives and single records, the CRC-32 of zip members and of the EPSS gzip stream, and parsing of every record and feed. A KEV or EPSS document with fewer than half the entries held is refused unless a full refresh is asked for. A failed load leaves the previous data in place. TLS certificates are verified with the certificate store shipped by `certifi`. The checks are listed in [operations.md](operations.md#what-is-checked-before-data-is-used). |
| Oversized or flooding requests | Limits on body size, batch size and packages per report; a rate limit per key; at most `max_concurrent_reports` reports built at once; request bodies are refused while they are still being read. Compressed request bodies are refused. |
| Package lists leaking through logs | At the default level, logs contain counts, not package names. Keys and headers are never logged. |
| A break-in through the service | The image runs as a non-root user with a read-only root file system and needs no capabilities. The service starts no other programs. It writes only below the data directory. |
| A tampered image or dependency | Dependencies are pinned with hashes in `uv.lock`; base images are pinned by digest; GitHub Actions are pinned by commit. Released images are signed with cosign (keyless) and carry an SBOM and a provenance attestation. |

Not covered:

- **Wrong data at the source.** Records, KEV and EPSS are trusted as
  published. The downloads are protected by TLS only; the sources do not sign
  them.
- **Plain HTTP by default.** Without TLS settings the key travels readable.
  `ADVISORIES_TLS_AUTO=true` gives HTTPS without any certificate from
  outside. See [operations.md](operations.md#tls).
- **Failed log-ins are not slowed down or locked out.** The rate limit counts
  per valid key; requests without a valid key are answered with 401 and
  counted in a metric.
- **A client with a key can ask about any package.** Keys are not bound to
  ecosystems or to a quota of packages.
- **Bundles are not signed.** Whoever can replace both the bundle and the
  digest given to `--manifest-sha256` can load other data.
