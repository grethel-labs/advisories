# OpsTend adapter

`adapter.yaml` describes advisories as an application for
[OpsTend](https://github.com/grethel-labs/opstend): one container, one volume,
outbound access to the three data hosts only.

What was checked: the file is valid against `adapter.schema.json`, a copy of
`docs/reference/adapter.schema.json` of OpsTend v0.42.3 (a test in this
repository does that on every change). OpsTend's own check for adapters
written by a person (`opstend.builder.draft.check`) reported no problems when
it was run by hand with OpsTend v0.37.4-3-gd382f72; it was not run again with
v0.42.3. The conditions of OpsTend's `tests/test_vulnerability_data.py` for a
vendored adapter hold: the slot, the secret setting `api_key` for
`ADVISORIES_INITIAL_KEY`, the three outbound hosts, a volume outside the
backups, an image named by digest and the `Source:` line. OpsTend v0.42.3
carries the adapter of release 0.2.0 unchanged as
`src/opstend/catalog/advisories.yaml`.

What the service answers is held to OpsTend's contract for the slot
(`docs/reference/interfaces.md` of OpsTend) by `tests/test_opstend_contract.py`.
What was not done: the adapter was not installed on an OpsTend system.

## What it sets up

| | |
| --- | --- |
| Slot | `provides: [vulnerability-data]` |
| Image | `ghcr.io/grethel-labs/advisories`, pinned by tag and digest; user 10001, read-only root file system |
| Port | 8080, HTTP, `exposure: lan` |
| Volume | `data` at `/data`, not in backups: the mirror is downloaded again, the first key comes from the secret at every start |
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

The setting `api_key` is of type `secret` with `generate: true`: OpsTend
makes up a value when none is given and passes it to the container as the
environment variable `ADVISORIES_INITIAL_KEY`. At start the service installs
it as the admin key named `initial` and stores only its hash. A client sends
it as

```
Authorization: Bearer <value of api_key>
```

A new value at the next start replaces the key. The value needs at least 24
characters and the service refuses to start with a shorter one; OpsTend
v0.35.2 generates 48. Further keys for
other clients are created inside the container with
`advisories key add NAME [--scope admin]`; there is no adapter action for it,
because actions take no arguments. Such keys live in the volume, which is not
backed up.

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

- **Tag and digest.** The image reference has the form `…:0.2.0@sha256:…`;
  OpsTend runs a system service only from an image named by digest. OpsTend
  v0.35.2 and v0.37.4 kept only the digest of such a reference and offered no
  updates for it. From v0.39.0 on OpsTend keeps the tag as well
  (`image_parts` in `workloads/registry.py`), so its update check compares
  the tag with the tags in the registry and offers newer versions within
  `update: minor`. Read in the code of v0.42.3, not tried: an update it
  installs names the image by the new tag (`…:0.3.0`), without digest. A new
  copy of this file in OpsTend brings the digest of the new release.
- **Plain HTTP on the LAN.** The port is opened with `exposure: lan` so that
  OpsTend and other clients can reach it; `internal` would allow only the
  application's own containers. The key then travels unencrypted inside the
  network. The service of 0.3.0 and later can serve HTTPS with an authority
  and certificate it makes itself (`ADVISORIES_TLS_AUTO`,
  `ADVISORIES_TLS_NAMES`, `advisories connection`), but this adapter, which
  names the 0.2.0 image, does not set it up.
- **First start.** Until the first load is done, `/readyz` answers 503,
  queries answer 503 with `Retry-After`, and `/v1/report` answers with
  coverage `none`. `/healthz` answers 200 from the start, and the two tests of
  the adapter pass before the data is there. `GET /v1/status` shows which
  ecosystems are loaded and, in `refresh.progress`, what the running refresh
  is doing.
- **Package names.** Debian, Ubuntu and Alpine records are filed under source
  package names. A list of installed binary packages (`dpkg-query -W`) finds
  only the findings of packages whose binary and source names are equal;
  `libssl3` is not found under `openssl`. Send the source package and its
  version (`${source:Package}`, `${source:Version}` of dpkg; the origin of
  apk), or a BOM that names them; see [docs/api.md](../../docs/api.md#package-urls).
- **Releases that get no advisories any more.** An end-of-life release such
  as `Debian:10` is covered (`source: "mirror"`) and gets few findings.
  `coverage[].newest` is the day the newest record for the asked release was
  published; an old day means that the short list is not a clean bill. See
  [docs/api.md](../../docs/api.md#how-recent-the-records-of-a-release-are).
- **Large lists.** A request with more packages than the service allows
  (20,000 by default) is refused with 413, like a body that is too large.
- **Forwarding to api.osv.dev** is off and has no setting here: it would need
  `api.osv.dev` in the outbound list.
- **Fewer ecosystems** (setting `ecosystems`) need less disk and time; without
  Ubuntu the first download is about 0.5 GB.
