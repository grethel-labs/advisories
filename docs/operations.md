# Operations

## Running it

The image `ghcr.io/grethel-labs/advisories` starts `advisories serve` on port
8080 as user 10001. It writes below `/data` only, so the root file system can
be read-only and all capabilities can be dropped; `examples/compose.yaml` runs
it that way. The same command runs from a checkout with `uv run advisories serve`.

One process serves requests. Refreshes run in a second process that the
server starts on a schedule and that ends when the refresh is done, so loading
data neither slows the answers nor stays in the memory of the server.

`/healthz` answers as soon as the process is up. `/readyz` answers 200 once
every configured ecosystem has data and 503 before that; queries for an
ecosystem without data answer 503 with `Retry-After`.

## Configuration

Settings come from environment variables, or from a TOML file named by
`--config` or `ADVISORIES_CONFIG` with the same names in lower case without
the prefix. The environment wins over the file.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADVISORIES_DATA_DIR` | `data` (`/data` in the image) | The only place the service writes: `mirror.db`, `keys.db`, `refresh.lock`, and `tmp/` for downloads and the progress of a running refresh |
| `ADVISORIES_HOST` | `127.0.0.1` (`0.0.0.0` in the image) | Address to listen on |
| `ADVISORIES_PORT` | `8080` | Port to listen on |
| `ADVISORIES_ECOSYSTEMS` | the sixteen listed in the README | OSV ecosystem names, separated by commas |
| `ADVISORIES_REFRESH_INTERVAL` | `6h` | Time between refreshes while serving (`90s`, `30m`, `6h`, `7d` or seconds); `0` switches the schedule off |
| `ADVISORIES_FULL_RELOAD_INTERVAL` | `7d` | Age after which an ecosystem is loaded from its full archive again |
| `ADVISORIES_INCREMENTAL_MAX_RECORDS` | `5000` | More changed records than this turn an incremental update into a full load |
| `ADVISORIES_INITIAL_KEY_FILE` | – | File with a key to install at start as the admin key `initial` |
| `ADVISORIES_INITIAL_KEY` | – | The same as a value. Use one of the two |
| `ADVISORIES_UPSTREAM` | `false` | Forward queries for ecosystems that are not mirrored to `ADVISORIES_UPSTREAM_URL` |
| `ADVISORIES_UPSTREAM_URL` | `https://api.osv.dev` | OSV API used when forwarding is on |
| `ADVISORIES_TLS_CERT_FILE`, `ADVISORIES_TLS_KEY_FILE` | – | Serve HTTPS with this certificate and key (PEM) |
| `ADVISORIES_RATE_LIMIT_PER_MINUTE` | `600` | Requests per minute and key; `0` switches the limit off |
| `ADVISORIES_MAX_BODY_BYTES` | `16777216` | Largest request body |
| `ADVISORIES_MAX_BATCH_QUERIES` | `1000` | Most queries in one `/v1/querybatch` |
| `ADVISORIES_MAX_REPORT_PACKAGES` | `20000` | Most packages or components in one `/v1/report` |
| `ADVISORIES_HTTP_TIMEOUT` | `60` | Seconds for connecting to and reading from a data host |
| `ADVISORIES_MAX_DOWNLOAD_BYTES` | `8589934592` | Largest archive that is downloaded or unpacked |
| `ADVISORIES_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `ADVISORIES_LOG_FORMAT` | `json` | `json` or `text` |
| `ADVISORIES_OSV_BASE_URL`, `ADVISORIES_KEV_URL`, `ADVISORIES_EPSS_URL` | the public sources | Where the data comes from; change them only to point at an own copy |

An ecosystem can be mirrored when its version ordering is implemented;
`advisories serve` names the possible ones when it refuses a name. Removing an
ecosystem from the list removes its data at the next refresh.

### Outbound connections

With the default settings the service connects to exactly these hosts, on
port 443:

```
storage.googleapis.com
www.cisa.gov
epss.empiricalsecurity.com
```

and to `api.osv.dev` when `ADVISORIES_UPSTREAM=true`. Redirects are followed
only to these hosts. An admin key sees the list that applies to the running
configuration as `data_hosts` in `GET /v1/status`. No request can make the
service connect anywhere else: URLs inside requests, BOMs or OSV records are
never fetched.

## Keys

Every client gets its own key:

```sh
advisories key add opstend --scope admin    # prints the key once
advisories key add repo-guard               # scope read
advisories key list
advisories key revoke repo-guard
```

In a container: `docker exec <container> advisories key add NAME`.

- `read` keys can query. `admin` keys can also start a refresh
  (`POST /v1/refresh`) and see the detailed status.
- Only SHA-256 hashes of the keys are stored (`keys.db`, mode 0600). A lost key
  cannot be recovered; revoke it and add a new one.
- The server reads the key store on every request, so adding and revoking keys
  takes effect at once.
- The last active admin key is revoked only with `--force`.

### The first key, without a shell

An orchestrator passes the first key as a secret:

- `ADVISORIES_INITIAL_KEY_FILE=/run/secrets/initial_key` (a mounted secret file), or
- `ADVISORIES_INITIAL_KEY=<value>` (a secret environment variable).

At start the value (at least 24 characters) is installed as the admin key
named `initial`. Starting again with another value replaces that key, so
rotating the secret needs only a restart. Revoking `initial` lasts until the
next start as long as the setting is still there. The log names the key, never
its value.

## TLS

Without TLS settings the service speaks plain HTTP; the key in the
`Authorization` header is then readable on the network path. Either keep the
port on a trusted network or loopback, put a TLS-terminating proxy in front,
or set `ADVISORIES_TLS_CERT_FILE` and `ADVISORIES_TLS_KEY_FILE`. The service
reads both files at start; a renewed certificate needs a restart.

## Refresh

For each ecosystem a refresh does the least that brings it up to date:

- **full**: download `all.zip` and build a new copy of the ecosystem next to
  the old one; readers switch to it in one step. Used for the first load, when
  the last full load is older than `ADVISORIES_FULL_RELOAD_INTERVAL`, and when
  too many records changed.
- **incremental**: read `modified_id.csv` from the top down to the time of the
  last refresh and fetch only the records that changed.
- **current**: nothing changed.

KEV and EPSS are replaced as a whole when their files changed.

A download that breaks off is continued from where it stopped, also by the
next refresh. A failed ecosystem keeps its previous data and is tried again
at the next refresh; the error is in the log, in the admin view of
`/v1/status` and in the metric `advisories_source_last_attempt_failed`.
Records deleted at the source disappear with the next full load, not with an
incremental update.

A data directory written by version 0.1.0 can be used as it is. That version
did not record the newest publication day per release, so the first refresh
after the change of version starts at once and loads every ecosystem in full
again (the same download and time as a first load). Until an ecosystem is
through, its answers come from the old data and `coverage[].newest` is null.

By hand: `advisories refresh`, `advisories refresh --full`,
`advisories refresh --ecosystem Debian`, or `POST /v1/refresh` with an admin
key. Only one refresh runs at a time.

## Hosts without network

On a host with network access:

```sh
advisories bundle export advisories.bundle
# wrote advisories.bundle with 18 files
# manifest sha256: 3f0c…
```

This downloads the current files of every configured ecosystem, KEV and EPSS
and writes them, with a manifest of sizes and SHA-256 digests, into one tar
file. It does not read the local mirror.

On the host without network:

```sh
advisories bundle import advisories.bundle --manifest-sha256 3f0c…
```

The import checks every file against the manifest before loading it, and
loads only ecosystems that are configured. The manifest protects against
damage; `--manifest-sha256` with the digest printed by the export, carried
over another channel, is what protects against a replaced bundle. Set
`ADVISORIES_REFRESH_INTERVAL=0` on such a host; `/v1/status` shows the age of
the data in the bundle, not the time of the import.

## Logs and metrics

One JSON object per line on standard error (or `key="value"` text with
`ADVISORIES_LOG_FORMAT=text`). At the default level a request is logged with
method, route, status, duration and the name of the key; a report with the
number of packages and findings and the coverage per ecosystem. Package names
and versions are logged only at `debug`. Keys and `Authorization` headers are
never logged.

`GET /metrics` (needs a key) gives Prometheus text: records and age per
ecosystem and feed, failed refreshes, requests by route and status, request
durations, packages by answer path, and rejected requests by reason. The names
are listed in [api.md](api.md#get-metrics).

## Backup

Back up the data directory. `keys.db` holds the key hashes; `mirror.db` can be
rebuilt by a refresh at any time. Copy the files while the service is stopped;
copying them while a refresh writes was not tried.

## Measured

All numbers are from one machine (AMD Ryzen AI Max+ 395, NVMe storage, Linux),
on 2026-12-03, with the sixteen default ecosystems. They show the order of
magnitude; they were not repeated on other hardware.

| What | Result |
| --- | --- |
| First load (`advisories refresh` into an empty directory) | 4 min 42 s; 1,447 MB downloaded |
| – of which Ubuntu (919 MB archive, 78,317 records) | 3 min 13 s |
| Processor time of the first load | 222 s on one core |
| Largest memory use of the refresh process | 506 MB |
| Data directory after the first load | 1.9 GB |
| Largest size of the data directory during the first load | 3.0 GB |
| Refresh six minutes later (two ecosystems incremental, the rest current) | 3.6 s |
| Memory of the serving process, idle after start | 54 MB |

`scripts/benchmark.py` measured `POST /v1/report` over HTTP against the
running service, limited to four cores with `taskset` (the machine has more;
the client ran on other cores). Median of ten warm requests:

| Request | Findings | Answer size | List | CycloneDX BOM in | BOM in, CycloneDX out | Server memory, peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,000 source packages of Debian 12 | 888 | 0.8 MB | 0.06 s | 0.09 s | 0.12 s | 87 MB |
| 907 binary packages of Rocky Linux 9.2 | 704 | 0.8 MB | 0.04 s | – | – | 66 MB |
| 1,724 source packages of the Ubuntu 24.04 release, including ten kernel flavours | 133,471 | 241 MB | 5.7 s | 5.9 s | 3.3 s | 554 MB |

The third row is the largest answer that was tried: every kernel flavour of an
unpatched Ubuntu 24.04 release has between 11,000 and 17,000 open records, and
each is one finding. A host has one or two kernels installed, not ten, so its
report is a fraction of this; that case was not measured separately. Memory
and time grow with the number of findings, not with the size of the mirror.

Plan for 2 CPUs, 1 GB of memory and 8 GB of disk for the default ecosystems.
A refresh uses one core. Leaving out Ubuntu removes two thirds of the download
and most of the load time.

## Licences of the data

The service is Apache-2.0. The data it mirrors keeps the terms of its sources:

- OSV records carry the licence of the database they come from; the OSV
  project lists them at <https://google.github.io/osv.dev/data/>.
- The KEV catalog is published by CISA under CC0 1.0
  (<https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>).
- EPSS scores are published by FIRST; its terms are at
  <https://www.first.org/epss/>.

The repository contains no mirrored data.
