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
| `ADVISORIES_DATA_DIR` | `data` (`/data` in the image) | The only place the service writes: `mirror.db`, `keys.db`, `refresh.lock`, `tmp/` for downloads and the progress of a running refresh, and `tls/` with `ADVISORIES_TLS_AUTO` |
| `ADVISORIES_HOST` | `127.0.0.1` (`0.0.0.0` in the image) | Address to listen on |
| `ADVISORIES_PORT` | `8080` | Port to listen on |
| `ADVISORIES_ECOSYSTEMS` | the seventeen listed in the README | OSV ecosystem names, and `Arch Linux` (the Arch Linux security tracker), separated by commas |
| `ADVISORIES_REFRESH_INTERVAL` | `6h` | Time between refreshes while serving (`90s`, `30m`, `6h`, `7d` or seconds); `0` switches the schedule off |
| `ADVISORIES_FULL_RELOAD_INTERVAL` | `7d` | Age after which an ecosystem is loaded from its full archive again |
| `ADVISORIES_INCREMENTAL_MAX_RECORDS` | `5000` | More changed records than this turn an incremental update into a full load |
| `ADVISORIES_INITIAL_KEY_FILE` | – | File with a key to install at start as the admin key `initial` |
| `ADVISORIES_INITIAL_KEY` | – | The same as a value. Use one of the two |
| `ADVISORIES_UPSTREAM` | `false` | Forward queries for ecosystems that are not mirrored to `ADVISORIES_UPSTREAM_URL` |
| `ADVISORIES_UPSTREAM_URL` | `https://api.osv.dev` | OSV API used when forwarding is on, and for questions about git repositories |
| `ADVISORIES_REPOSITORIES` | `true` | Answer questions about source repositories: OSV's records of a git repository at a tag (`POST /v1/query` with the ecosystem `GIT`) and the security advisories GitHub publishes for a repository ([api](api.md#repositories)) |
| `ADVISORIES_GITHUB_API_URL` | `https://api.github.com` | GitHub's REST API, for those advisories |
| `ADVISORIES_REPOSITORY_CACHE` | `6h` | How long an answer about a repository is kept before the source is asked again; when the source cannot be reached, a kept answer is given |
| `ADVISORIES_TLS_CERT_FILE`, `ADVISORIES_TLS_KEY_FILE` | – | Serve HTTPS with this certificate and key (PEM) |
| `ADVISORIES_TLS_AUTO` | `false` | Serve HTTPS with an authority and a certificate the service makes in `tls/` of the data directory; excludes the two settings above |
| `ADVISORIES_TLS_NAMES` | – | Addresses and host names clients use, separated by commas; they go into that certificate, together with `localhost`, `127.0.0.1` and `::1` |
| `ADVISORIES_RATE_LIMIT_PER_MINUTE` | `600` | Requests per minute and key; `0` switches the limit off |
| `ADVISORIES_MAX_BODY_BYTES` | `16777216` | Largest request body |
| `ADVISORIES_MAX_BATCH_QUERIES` | `1000` | Most queries in one `/v1/querybatch` |
| `ADVISORIES_MAX_REPORT_PACKAGES` | `20000` | Most packages or components in one `/v1/report` |
| `ADVISORIES_MAX_CONCURRENT_REPORTS` | `2` | Reports built at the same time; a further one waits up to 60 seconds for a free place, then gets 503 `busy` |
| `ADVISORIES_HTTP_TIMEOUT` | `60` | Seconds for connecting to and reading from a data host |
| `ADVISORIES_MAX_DOWNLOAD_BYTES` | `8589934592` | Largest archive that is downloaded or unpacked |
| `ADVISORIES_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `ADVISORIES_LOG_FORMAT` | `json` | `json` or `text` |
| `ADVISORIES_OSV_BASE_URL`, `ADVISORIES_KEV_URL`, `ADVISORIES_EPSS_URL`, `ADVISORIES_ARCH_TRACKER_URL` | the public sources | Where the data comes from; change them only to point at an own copy |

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
security.archlinux.org
api.osv.dev
api.github.com
```

The first four are where the mirror comes from (`security.archlinux.org` only
while `Arch Linux` is one of the ecosystems). `api.osv.dev` and
`api.github.com` are asked only for questions about source repositories
(`ADVISORIES_REPOSITORIES`, on by default; with it off, `api.osv.dev` is used
only when `ADVISORIES_UPSTREAM=true`). Of such a question only a repository's
owner and name, checked against GitHub's rules for names, become part of a
path, on these fixed hosts. Redirects are followed only to these hosts. An admin key sees the list that applies to the running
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
- Keys are compared by their SHA-256 digests with `hmac.compare_digest`,
  against every active key, so that the time does not tell which key matched.
  A revoked, an unknown and a malformed key get the same 401, which names
  neither the key nor any key name. Keys are not written to the log: requests
  are logged with the key's name.

### Keys for applications

An orchestrator that wires an application to the service makes one key per
application. Three details of the commands are made for that:

```sh
advisories key add --scope read -- NAME
advisories key revoke --scope read --if-exists -- NAME
advisories key list
```

- `key add` prints the key alone on the first line of the standard output
  (the confirmation goes to standard error). `--` ends the options, so that a
  name is never taken for one. A name is 1 to 64 letters, digits, dots, dashes
  or underscores and does not start with a dash.
- `key revoke --scope read` refuses a key of another scope and leaves it as it
  is, so that a client's revoke cannot switch off an operator's key.
  `--if-exists` makes a repeated revoke, and the revoke of a name that does not
  exist, succeed (exit code 0), so that a caller can repeat it until it knows
  that it was heard. Without the two options `key revoke` behaves as before
  and reports both cases with exit code 2.
- `key list` shows name, scope, creation time and state, never a key or a
  digest.

A read key can use every endpoint except `POST /v1/refresh`, which needs the
admin scope. The OpsTend adapter offers the first two commands as the actions
`client-key-add` and `client-key-revoke`; see
[integration/opstend](../integration/opstend/README.md#keys-for-applications).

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
`Authorization` header is then readable on the network path. There are three
ways to avoid that: keep the port on loopback or put a TLS-terminating proxy
in front; let the service make its own certificate (`ADVISORIES_TLS_AUTO`);
or give it a certificate (`ADVISORIES_TLS_CERT_FILE`, `ADVISORIES_TLS_KEY_FILE`).

### Its own certificate

With `ADVISORIES_TLS_AUTO=true` the service needs nothing from outside:

- At the first start it makes an authority of this installation (EC P-256, ten
  years) and a server certificate it signs (825 days) for the names in
  `ADVISORIES_TLS_NAMES` and `localhost`, `127.0.0.1` and `::1`. Both are
  kept in `tls/` of the data directory; all files there have mode 0600, and
  the keys never leave it.
- Clients trust the authority, not the server certificate. `advisories
  connection` prints, as JSON, the address (`url`, from the first of
  `ADVISORIES_TLS_NAMES` and the port), the authority (`ca_pem`), the names in
  the certificate and the days both have left. It prints no key.
- The server certificate is made again at start when the names changed, when
  it has less than 60 days left or when it is not signed by the authority. A
  running server checks once a day and takes a renewed certificate without a
  restart. Clients notice nothing: the authority stays.
- The authority is not renewed by itself: its clients would have to take the
  new one. From a year before its end the admin view of `/v1/status` and the
  log say so. To replace it, delete `tls/ca.crt` and `tls/ca.key` and restart;
  then give every client the new `ca_pem`. The same happens when the data
  directory is lost.
- The admin view of `GET /v1/status` shows `tls` with `mode`, `names` and the
  days left.

### A certificate you give

The certificate can come from an authority of your own: a client then trusts
that authority only (OpsTend takes it as a PEM when a service is connected).
The certificate file holds the server certificate, followed by intermediate
certificates if there are any; the names a client uses (address or host
name) must be in its subject alternative names. The service reads both files
at start; a renewed certificate needs a restart. `advisories connection`
prints the address with `ca_pem: null`: the authority is yours.

`tests/test_tls.py` starts the service in both ways and checks that a client
trusting the authority (for the own certificate: the one `advisories
connection` printed) is served, that the host name is checked, that a client
without it is refused and that plain HTTP gets no data.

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
next refresh. Records deleted at the source disappear with the next full
load, not with an incremental update.

### What is checked before data is used

| Download | Checks |
| --- | --- |
| `all.zip` of an ecosystem | TLS; at most `ADVISORIES_MAX_DOWNLOAD_BYTES`; the MD5 digest the storage host states (`x-goog-hash`) over the whole file; the zip structure, the CRC-32 of every member, limits on member size, total size and member count; every record parsed as JSON; a record without `id` or `modified` time is skipped and counted in the log line `ecosystem loaded` |
| single records of an incremental update | TLS; at most 256 MiB; the stated MD5 digest; parsed as the records of `all.zip` are |
| `modified_id.csv` | TLS; every line a time and an id of the allowed form, at most 1 KiB; more changes than `ADVISORIES_INCREMENTAL_MAX_RECORDS` turn into a full load |
| KEV catalog | TLS; at most 64 MiB; JSON with a `vulnerabilities` list; only entries with a valid CVE id are kept; at least one entry |
| EPSS scores | TLS; at most 64 MiB compressed and 512 MiB unpacked; a complete gzip stream (its CRC); the columns `cve,epss,percentile`; scores and percentiles between 0 and 1; at least one row |
| KEV and EPSS, compared with what is held | a document with fewer than half the entries held is refused, and the held entries stay; both feeds only grow in normal use. `advisories refresh --full` or `POST /v1/refresh {"full": true}` takes such a document anyway |

A digest that does not match leads to the download being tried again (four
attempts); then the ecosystem or feed counts as failed. Neither the OSV
exports nor CISA nor FIRST sign their files, so these checks find damage and
cut-off or malformed files, not data that is wrong at its source.

### When a data host is down

Nothing that is held is given up:

- A failed ecosystem or feed keeps its previous data and is tried again at the
  next refresh (every `ADVISORIES_REFRESH_INTERVAL`). The other ecosystems and
  feeds of the same refresh go on.
- Answers keep coming from the data held. `/readyz` stays 200 once every
  ecosystem has been loaded once; it does not turn to 503 because data ages.
- A failure during the very first load leaves the ecosystem without data:
  `/readyz` answers 503, the OSV endpoints answer 503 `not_loaded` for it and
  `/v1/report` counts its packages with coverage `none`.
- A refresh process that ends in the middle of a load leaves the previous
  data; what it had written is dropped at the next run, and its download is
  continued.

How old the data is, and what failed, can be seen in these places:

| Where | What |
| --- | --- |
| `GET /v1/status` (any key) | per ecosystem and feed `updated` (last success) and `age_seconds` |
| `GET /v1/status` (admin key) | in addition `attempted` (last attempt) and `error` (why it failed, null after a success), and `refresh.last` |
| `POST /v1/report` | `coverage[].updated` per ecosystem asked, `feeds[].updated` and `feeds[].data_date` for KEV and EPSS, `epss.date` per finding |
| `GET /metrics` | `advisories_source_last_success_timestamp_seconds`, `advisories_source_last_attempt_failed`, `advisories_feed_last_success_timestamp_seconds` |
| the log | `ecosystem refresh failed` and `feed refresh failed` at level error, with the reason |

The service does not decide when data counts as too old; a client compares
`updated` with its own limit (OpsTend reports data older than seven days). An
alert on `time() - advisories_source_last_success_timestamp_seconds` above two
or three refresh intervals finds a host that has been unreachable for a while.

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

Back up the data directory. `keys.db` holds the key hashes; `tls/` the
service's own authority and certificate, whose loss means that every client
needs the new authority; `mirror.db` can be rebuilt by a refresh at any time. Copy the files while the service is stopped;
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
A refresh uses one core. With the default of two reports built at a time, two
of the largest answers above would need more than 1 GB; for hosts with very
many findings per report set `ADVISORIES_MAX_CONCURRENT_REPORTS=1` or give
the service more memory. Leaving out Ubuntu removes two thirds of the download
and most of the load time.

## Licences of the data

The service is Apache-2.0. The data it mirrors keeps the terms of its sources:

- OSV records carry the licence of the database they come from; the OSV
  project lists them at <https://google.github.io/osv.dev/data/>.
- The KEV catalog is published by CISA under CC0 1.0
  (<https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>).
- EPSS scores are published by FIRST; its terms are at
  <https://www.first.org/epss/>.
- The Arch Linux security tracker (<https://security.archlinux.org/>) states no
  licence for its data; it is published by the Arch Linux security team for
  anyone to read.

The repository contains no mirrored data.
