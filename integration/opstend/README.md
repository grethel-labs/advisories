# OpsTend adapter

`adapter.yaml` describes advisories as an application for
[OpsTend](https://github.com/grethel-labs/opstend): one container, one volume,
outbound access to the three data hosts only.

What was checked: the file is valid against `adapter.schema.json`, a copy of
`docs/reference/adapter.schema.json` of OpsTend v0.35.2-9-gc0a5391 (a test in
this repository does that on every change), and OpsTend's own check for
adapters written by a person (`opstend.builder.draft.check` of that version)
reported no problems when it was run by hand. What was not done: the adapter
was not installed on an OpsTend system.

## What it sets up

| | |
| --- | --- |
| Image | `ghcr.io/grethel-labs/advisories`, pinned by tag and digest; user 10001, read-only root file system |
| Port | 8080, HTTP, `exposure: lan` |
| Volume | `data` at `/data`, in backups (the mirror can be rebuilt, the key hashes cannot) |
| Outbound | `storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com` |
| Resources | 2 CPUs, 1,024 MB memory, 8 GB disk |
| Tests | `GET /healthz` answers 200 with `ok`; `GET /v1/status` without a key answers 401 |
| Actions | refresh now, show the mirror's state, list keys |
| Updates | `update: minor` |

Measured on one machine with the default ecosystems: the first load took
4 min 42 s, downloaded 1.4 GB and left 1.9 GB on disk (3.0 GB at the largest
point); the refresh process used up to 506 MB, the server between 54 MB idle
and 554 MB for the largest report that was tried. Details are in
[docs/operations.md](../../docs/operations.md#measured).

## The API key

The setting `initial_key` is of type `secret` with `generate: true`: OpsTend
makes up a value when none is given and passes it to the container as the
environment variable `ADVISORIES_INITIAL_KEY`. At start the service installs
it as the admin key named `initial` and stores only its hash. A client sends
it as

```
Authorization: Bearer <value of initial_key>
```

A new value at the next start replaces the key. The value needs at least 24
characters and the service refuses to start with a shorter one; OpsTend
v0.35.2 generates 48. Further keys for
other clients are created inside the container with
`advisories key add NAME [--scope admin]`; there is no adapter action for it,
because actions take no arguments.

## What a client calls

| Call | Use |
| --- | --- |
| `GET /readyz` (no key) | 200 once every configured ecosystem is loaded, 503 before |
| `GET /v1/status` | age of the data per ecosystem and feed |
| `POST /v1/report` | findings for a package list or a CycloneDX BOM; `coverage` says what could not be answered |
| `POST /v1/query`, `POST /v1/querybatch`, `GET /v1/vulns/{id}` | OSV API v1 |
| `POST /v1/refresh` (admin) | start a refresh |
| `GET /metrics` | Prometheus text |

Shapes and errors are in [docs/api.md](../../docs/api.md).

## Points to know

- **Tag and digest.** The image reference has the form `…:0.1.0@sha256:…`.
  OpsTend v0.35.2 keeps only the digest of such a reference when it reads the
  adapter (`image_parts` in `workloads/registry.py`); its update check then
  has no tag to compare and offers no newer versions, whatever `update` says.
  With the tag alone (`ghcr.io/grethel-labs/advisories:0.1.0`) OpsTend finds
  updates and pins the digest itself on deploy.
- **Plain HTTP on the LAN.** The port is opened with `exposure: lan` so that
  OpsTend and other clients can reach it; `internal` would allow only the
  application's own containers. The key then travels unencrypted inside the
  network. The service can serve TLS
  (`ADVISORIES_TLS_CERT_FILE`, `ADVISORIES_TLS_KEY_FILE`), but the adapter
  does not set it up.
- **First start.** Until the first load is done, `/readyz` answers 503 and
  queries answer 503 with `Retry-After`. The two tests of the adapter pass
  before that.
- **Forwarding to api.osv.dev** is off and has no setting here: it would need
  `api.osv.dev` in the outbound list.
- **Fewer ecosystems** (setting `ecosystems`) need less disk and time; without
  Ubuntu the first download is about 0.5 GB.
