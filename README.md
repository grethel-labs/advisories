<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" alt="advisories by Grethel Labs" width="361">
  </picture>
</p>

<p align="center"><b>Which known vulnerabilities affect these packages?</b></p>

advisories answers that one question from a local copy of the [OSV](https://osv.dev)
data for the ecosystems you choose, of the CISA Known Exploited Vulnerabilities catalog
(KEV) and of the FIRST EPSS scores. Queries do not leave the host. OpsTend runs it as
its vulnerability data service.

**Status: 1.1.0.** What stays the same between releases:
[docs/compatibility.md](docs/compatibility.md). What was tried:

- **Answers compared with api.osv.dev** on 17 package lists from 16 ecosystems: 19,090
  of 19,094 packages had identical sets of records; the four that differ are withdrawn
  records api.osv.dev still returned ([docs/differences.md](docs/differences.md)).
- **The first load** of all sixteen default ecosystems from the real data hosts, from a
  checkout: 4 min 42 s, 1.4 GB downloaded ([measured](docs/operations.md#measured)).
- **On machines run by OpsTend:** installed as its vulnerability data service, moved to
  HTTPS with its own authority, and OpsTend's security scan of five hosts and eleven
  images through it; without a way out the scan still answered from the local data.
- **Not tried:** a first installation of the HTTPS form by OpsTend, `examples/compose.yaml`,
  the published image against the real data hosts, load from many clients at once, and
  [more](docs/differences.md#not-tried).

[API](docs/api.md) · [Operations](docs/operations.md) · [Architecture](docs/architecture.md) · [Differences](docs/differences.md) · [OpsTend adapter](integration/opstend/README.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## What it is

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/mirror-dark.svg">
  <img src="docs/diagrams/mirror-light.svg" alt="A refresh process downloads OSV exports, the KEV catalog and EPSS scores from three hosts on a schedule, checks them and writes a local SQLite mirror; the server reads the mirror and answers clients that send a key">
</picture>

- **Standard interfaces.** `POST /v1/query`, `POST /v1/querybatch` and
  `GET /v1/vulns/{id}` follow the [OSV API v1](https://google.github.io/osv.dev/api/);
  records are returned as OSV publishes them. `POST /v1/report` takes a package list or
  a CycloneDX BOM and answers with one finding per package and vulnerability, as JSON or
  CycloneDX.
- **A mirror, not a proxy.** Data is downloaded on a schedule from three hosts.
  Forwarding to api.osv.dev exists for ecosystems that are not mirrored and is off by
  default.
- **Sealed.** One container, one data directory, no shell commands, a non-root user and
  a read-only root file system. Every call except the two health endpoints needs an API
  key. HTTPS is one setting: the service makes its own authority and certificate, or
  takes yours ([operations](docs/operations.md#tls)).

## Run it

With the container image (if the registry asks for a login, see
[what was not tried](docs/differences.md#not-tried)):

```sh
mkdir -p secrets && openssl rand -hex 24 > secrets/initial_key && chmod 644 secrets/initial_key
docker compose -f examples/compose.yaml up -d
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/readyz   # 503 until the first load is done
```

From a checkout, with [uv](https://docs.astral.sh/uv/):

```sh
uv sync
export ADVISORIES_DATA_DIR=./data
uv run advisories refresh                       # first load of all default ecosystems
uv run advisories key add me --scope admin      # prints the key once
uv run advisories serve                         # http://127.0.0.1:8080
```

The first load downloads about 1.4 GB and builds a mirror of about 2 GB; it
took under five minutes where it was measured. To try it with less, set for
example `ADVISORIES_ECOSYSTEMS=Alpine,PyPI` first.

Ask it:

```sh
curl -s http://127.0.0.1:8080/v1/report \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"packages": [{"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2"},
                    {"purl": "pkg:npm/lodash@4.17.20"}]}'
```

More requests are in [examples/requests.sh](examples/requests.sh).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/report-dark.svg">
  <img src="docs/diagrams/report-light.svg" alt="A client posts a package list or a CycloneDX BOM to /v1/report; the service looks up the records that affect each package version in the local mirror, with KEV entries and EPSS scores, and answers with one finding per package and vulnerability and the coverage">
</picture>

## What it mirrors

| Data | Source | Host |
| --- | --- | --- |
| OSV records per ecosystem (`all.zip`, `modified_id.csv`, single records) | OSV data exports | `storage.googleapis.com` |
| Known Exploited Vulnerabilities | CISA | `www.cisa.gov` |
| EPSS scores | FIRST | `epss.empiricalsecurity.com` |
| Arch Linux advisory groups (AVG), as the ecosystem `Arch Linux` | Arch Linux security tracker (`issues/all.json`); OSV has no Arch Linux data | `security.archlinux.org` |

These four hosts are what the mirror comes from. For questions about a source
repository (OSV's records of a git repository at a tag, and the security
advisories GitHub publishes for a repository; on by default,
`ADVISORIES_REPOSITORIES`) it asks `api.osv.dev` and `api.github.com` and
keeps each answer for six hours. Those six hosts are everything it connects
to. With `ADVISORIES_UPSTREAM=true` it also forwards queries for ecosystems
that are not mirrored to `api.osv.dev`.

Default ecosystems: Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux, Red Hat,
SUSE, openSUSE, PyPI, npm, Go, crates.io, Maven, RubyGems, NuGet, Packagist, Arch Linux.
`Arch Linux` is not an OSV ecosystem: its records are made from the tracker's
groups and compared the way pacman compares versions.

## In an OpsTend fleet

OpsTend fills its **Vulnerability data** slot (`provides: [vulnerability-data]`) with this
service, its only source of vulnerability data: a new OpsTend installation sets it up by
itself, and without it OpsTend says since when there is no data. The
catalog of OpsTend 1.0 carries the adapter of release 1.0.0 (release 1.1.0 adds the
ecosystem Arch Linux, the questions about source repositories, KEV and EPSS for CVE ids
known from elsewhere, and the actions that make a key for each client). OpsTend installs the
container, puts the address it reaches it at into the setting `names`, reads address and
authority with the action `connection` and trusts only that authority. Its security scan
then sends the package lists of hosts and images to `/v1/report`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/opstend-dark.svg">
  <img src="docs/diagrams/opstend-light.svg" alt="OpsTend installs and updates the advisories container on a node and reads its address and authority with the action connection; the container fills the vulnerability-data slot; OpsTend's security scan posts to /v1/report over HTTPS with the generated key; the container reaches only the three data hosts">
</picture>

The adapter, the key and what a client calls: [integration/opstend](integration/opstend/README.md).

## Documentation

- [docs/api.md](docs/api.md) – endpoints, standards, request and answer shapes, errors, package URLs
- [docs/compatibility.md](docs/compatibility.md) – what stays the same between releases
- [docs/operations.md](docs/operations.md) – configuration, keys, refresh, hosts without network, measurements
- [docs/architecture.md](docs/architecture.md) – how the mirror and the matching work, and what the service defends against
- [docs/differences.md](docs/differences.md) – where answers differ from api.osv.dev, and what was not tried
- [docs/differential.md](docs/differential.md) – the last recorded comparison with api.osv.dev
- [integration/opstend/](integration/opstend/README.md) – adapter manifest for OpsTend
- [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md)
- [docs/branding.md](docs/branding.md) – the logo

## Command line

```
advisories serve                         run the HTTP service and the scheduled refresh
advisories refresh [--full] [--ecosystem NAME]
advisories status [--json]
advisories key add NAME [--scope read|admin] | list | revoke NAME [--force] [--scope read|admin] [--if-exists]
advisories bundle export FILE | import FILE [--manifest-sha256 HEX]
advisories query ECOSYSTEM NAME [VERSION] | --purl PURL [--json]
advisories connection                    address and certificate authority for clients, as JSON
```

## Security

- Every endpoint except `/healthz` and `/readyz` needs an API key; keys are stored as
  SHA-256 hashes.
- The service connects only to its configured data hosts and never fetches a URL that
  came in a request; downloaded archives are treated as untrusted input.
- With `ADVISORIES_TLS_AUTO=true` it serves HTTPS with an authority of its own;
  `advisories connection` prints it for clients.
- Images are signed, with a CycloneDX SBOM and build provenance. How to check them, and
  what the service defends against: [SECURITY.md](SECURITY.md) and
  [docs/architecture.md](docs/architecture.md#what-the-service-defends-against).

## Tests

| Check | What it proves |
| --- | --- |
| `ruff check`, `ruff format --check`, `mypy` | lints, formatting and types |
| `pytest` | mirroring, version matching, reports, keys, TLS, the API, the command line and the OpsTend adapter; the diagrams match their sources |
| The image on amd64 and arm64 | it starts, loads a fixture site and answers queries |
| CodeQL | code scanning |
| `verify-release` | a published release: signature, SBOM, provenance, and the image answering |

The first four run in CI on every pull request.

## Diagrams

PlantUML in [`docs/diagrams/`](docs/diagrams/), drawn with
[excaliplant](https://github.com/grethel-labs/excaliplant) in the Grethel Labs light and
dark themes. After changing a source, run `scripts/render-diagrams.sh` (Node.js 20+) and
commit the result; `tests/test_diagrams.py` checks that the drawings match their sources.

## Related

[inference](https://github.com/grethel-labs/inference) · [OpsTend](https://github.com/grethel-labs/opstend). OpsTend installs this service through the adapter in [integration/opstend](integration/opstend).

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The mirrored data
keeps the licences of its sources; see
[docs/operations.md](docs/operations.md#licences-of-the-data).
