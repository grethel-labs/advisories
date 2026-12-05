<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-dark.svg">
    <img src="assets/brand/logo-light.svg" alt="advisories by Grethel Labs" width="300">
  </picture>
</p>

# advisories

A small service that answers one question: **which known vulnerabilities affect
this list of packages?**

It keeps a local copy of the [OSV](https://osv.dev) data for the ecosystems you
choose, of the CISA Known Exploited Vulnerabilities catalog (KEV) and of the
FIRST EPSS scores, and answers from that copy. Queries do not leave the host.

- **Standard interfaces.** `POST /v1/query`, `POST /v1/querybatch` and
  `GET /v1/vulns/{id}` follow the [OSV API v1](https://google.github.io/osv.dev/api/);
  records are returned as OSV publishes them. `POST /v1/report` takes a package
  list or a CycloneDX BOM and returns one finding per package and
  vulnerability, with severity, fixed versions, KEV and EPSS, either as JSON or
  as CycloneDX.
- **A mirror, not a proxy.** Data is downloaded on a schedule from three hosts
  (below). Forwarding to api.osv.dev exists for ecosystems that are not
  mirrored and is off by default.
- **Sealed.** One container, one data directory, no shell commands. The image
  runs as a non-root user with a read-only root file system. Every call except
  the two health endpoints needs an API key. HTTPS is one setting: the service
  makes its own authority and certificate, or takes yours
  ([operations](docs/operations.md#tls)).

Status: 1.0. What stays the same between releases is in
[docs/compatibility.md](docs/compatibility.md). What was measured and what was
not is written down in [docs/differences.md](docs/differences.md),
[docs/differential.md](docs/differential.md) and
[docs/operations.md](docs/operations.md#measured).

## Quick start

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

## What it mirrors

| Data | Source | Host |
| --- | --- | --- |
| OSV records per ecosystem (`all.zip`, `modified_id.csv`, single records) | OSV data exports | `storage.googleapis.com` |
| Known Exploited Vulnerabilities | CISA | `www.cisa.gov` |
| EPSS scores | FIRST | `epss.empiricalsecurity.com` |

These three hosts are everything the service connects to. With
`ADVISORIES_UPSTREAM=true` it also connects to `api.osv.dev`.

Default ecosystems: Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux, Red Hat,
SUSE, openSUSE, PyPI, npm, Go, crates.io, Maven, RubyGems, NuGet, Packagist.

## Documentation

- [docs/api.md](docs/api.md) – endpoints, standards, request and answer shapes, errors, package URLs
- [docs/compatibility.md](docs/compatibility.md) – what stays the same between releases
- [docs/operations.md](docs/operations.md) – configuration, keys, refresh, hosts without network, measurements
- [docs/architecture.md](docs/architecture.md) – how the mirror and the matching work, and what the service defends against
- [docs/differences.md](docs/differences.md) – where answers differ from api.osv.dev, and what was not tried
- [docs/differential.md](docs/differential.md) – the last recorded comparison with api.osv.dev
- [integration/opstend/](integration/opstend/README.md) – adapter manifest for OpsTend
- [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md)

## Command line

```
advisories serve                         run the HTTP service and the scheduled refresh
advisories refresh [--full] [--ecosystem NAME]
advisories status [--json]
advisories key add NAME [--scope read|admin] | list | revoke NAME [--force]
advisories bundle export FILE | import FILE [--manifest-sha256 HEX]
advisories query ECOSYSTEM NAME [VERSION] | --purl PURL [--json]
advisories connection                    address and certificate authority for clients, as JSON
```

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). The mirrored data
keeps the licences of its sources; see
[docs/operations.md](docs/operations.md#licences-of-the-data).
