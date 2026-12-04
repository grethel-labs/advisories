# Compatibility

Versions follow [Semantic Versioning 2.0.0](https://semver.org/). From 1.0.0
on, the rules below hold between releases of the same major version. A change
that breaks one of them is released only under a new major version and is
listed in [CHANGELOG.md](../CHANGELOG.md) under the heading **Breaking**.

`tests/test_compatibility.py` checks the parts that can be checked by a
program against [`tests/fixtures/compatibility/1.0.json`](../tests/fixtures/compatibility/1.0.json),
the list of what 1.0 offers. A pull request that removes or renames anything
on that list fails.

## What stays

**HTTP API** ([api.md](api.md))

- Every endpoint of 1.0, with its method, path, scope and request forms.
- Every field of the answers of `/v1/report` and `/v1/status`, with its name,
  type and meaning, including whether it can be null. The order of the keys
  in `/v1/report` stays as documented.
- The values of the closed lists: `severity.level`, `severity.source`,
  `coverage[].source`, the `unmapped:` labels, `refresh.progress.phase`.
- Every `error.code` with its HTTP status, the error body
  `{"error": {"code", "message"}}`, and on the OSV endpoints the fields
  `code` and `message` of api.osv.dev.
- The headers `X-Advisories-Source`, `Retry-After` (on 429, and on 503
  `not_loaded` and `busy`) and
  `WWW-Authenticate: Bearer` (on 401).
- `/healthz` and `/readyz` answer without a key; every other endpoint needs one.
- The OSV endpoints follow the OSV API v1. Records are returned as OSV
  publishes them; their content is OSV's, not this service's.
- The CycloneDX answer: CycloneDX 1.6 JSON, with the property names
  `advisories:kev:*`, `advisories:epss:*`, `advisories:coverage:*` and
  `advisories:feed:*`.

**Running it** ([operations.md](operations.md))

- Every `ADVISORIES_*` variable and its TOML name, with its meaning.
- The commands and options of `advisories` listed in the README.
- `advisories connection` prints a JSON object with `url` and `ca_pem` (and
  `tls`, `names`, `certificate_days_left`, `authority_days_left`).
- With `ADVISORIES_TLS_AUTO`, the authority in `tls/` of the data directory
  is kept by every 1.x release: clients that trust it keep trusting the
  service. The admin view of `/v1/status` has `tls` with `mode`, and with
  `auto` also `names` and the days left.
- Without TLS settings the service speaks plain HTTP, as 0.2.0 did.
- The image `ghcr.io/grethel-labs/advisories:<version>`: port 8080 by default, user
  10001, data in `/data`, a read-only root file system, linux/amd64 and
  linux/arm64. There is no `latest` tag.
- A data directory written by an earlier 1.x release (or by 0.2.0 and later)
  is used as it is. When a release needs data that an older one did not
  record, it loads the mirror again by itself at its first refresh, as 0.2.0
  did; `keys.db` is kept.
- The outbound hosts of the default configuration (the three data hosts, and
  `api.osv.dev` only with forwarding).
- The metric names and their labels.

**OpsTend** ([integration/opstend](../integration/opstend/README.md))

- The adapter provides the slot `vulnerability-data` and takes its first key
  from the setting `api_key`.

## What can change in a minor or patch release

- New endpoints, new fields in answers, new optional fields in requests, new
  error codes for situations that had none, new settings, new commands and
  options, new metrics and labels, new ecosystems. Clients ignore fields they
  do not know.
- The text of `error.message` and of log lines. Programs read `error.code`.
- Defaults of limits and intervals (`ADVISORIES_RATE_LIMIT_PER_MINUTE`,
  `ADVISORIES_REFRESH_INTERVAL`, …), with a line in the changelog.
- The format of `next_page_token` (tokens are not kept across restarts of a
  client's paging anyway) and the order of findings within an answer.
- Which records match a package version, when a fix brings the matching
  closer to api.osv.dev ([differences.md](differences.md)), and severity
  levels, when the computation of a score or the mapping of a rating in words
  is corrected. Both are changes of data, not of shape.
- The data itself: OSV, CISA and FIRST change their content every day.

## Before 1.0

Releases 0.1.0 to 0.3.0 were pre-releases. The answers of 1.0.0 have the shape
of 0.3.0; [CHANGELOG.md](../CHANGELOG.md) lists what changed between the
pre-releases.
