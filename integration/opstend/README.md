# OpsTend adapter

`adapter.yaml` describes advisories as an application for
[OpsTend](https://github.com/grethel-labs/opstend): one container, one volume,
outbound access to the three data hosts only, and HTTPS only: the service makes
its own certificate authority and certificate in the volume, and the action
`connection` gives a client the address and that authority.

OpsTend 0.47.0 carries this adapter (release 1.0.0) in its catalog and runs
it as its vulnerability data service in this form: it fills the setting
`names`, reads the address and the authority with the action `connection`
and trusts only that authority (`vulndata.py` of OpsTend). What was tried on
machines run by OpsTend, with the adapters of 0.2.0 and 0.3.0, is in
[docs/differences.md](../../docs/differences.md#tried-by-hand-only). Older
OpsTend versions, such as v0.42.3, carry their own copy of the adapter of
release 0.2.0 (plain HTTP on port 8080); the images of 0.3.0 and 1.0.0 run
that copy unchanged: without `ADVISORIES_TLS_AUTO` they serve plain HTTP on
8080 as before. [What OpsTend needs](#what-opstend-needs) lists what a client
of this form has to do.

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

## What it sets up

| | |
| --- | --- |
| Slot | `provides: [vulnerability-data]` |
| Image | `ghcr.io/grethel-labs/advisories`, pinned by tag and digest; user 10001, read-only root file system |
| Port | 8444, HTTPS only, `exposure: lan`; plain HTTP is not published. Not 8443: OpsTend listens there on its own hosts and places no application that publishes it |
| TLS | `ADVISORIES_TLS_AUTO=true`: authority and certificate made at the first start, kept in the volume under `tls/`; the setting `names` (`ADVISORIES_TLS_NAMES`) puts the host's addresses into the certificate |
| Volume | `data` at `/data`, not in backups: the mirror is downloaded again, the first key comes from the secret at every start |
| Outbound | `storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com` |
| Resources | 2 CPUs, 1,024 MB memory, 8 GB disk |
| Health and tests | a TCP connection to 8444: OpsTend's checks speak plain HTTP, which this port does not answer |
| Actions | show the connection data (`advisories connection`), refresh now, show the mirror's state, list keys |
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

- **Tag and digest.** The image reference has the form `…:1.0.0@sha256:…`;
  OpsTend runs a system service only from an image named by digest. OpsTend
  v0.35.2 and v0.37.4 kept only the digest of such a reference and offered no
  updates for it. From v0.39.0 on OpsTend keeps the tag as well
  (`image_parts` in `workloads/registry.py`), so its update check compares
  the tag with the tags in the registry and offers newer versions within
  `update: minor`. Read in the code of v0.42.3, not tried: an update it
  installs names the image by the new tag (`…:0.3.1`), without digest. A new
  copy of this file in OpsTend brings the digest of the new release.
- **HTTPS on the LAN.** The port is opened with `exposure: lan` so that
  OpsTend and other clients can reach it; `internal` would allow only the
  application's own containers. The key travels inside TLS 1.2 or 1.3. A
  client trusts the authority that the action `connection` prints, and uses
  one of the names of the setting `names`. The server certificate is renewed
  by the service (60 days before its end, at start and once a day); the
  authority lasts ten years and is made again only when the volume is lost,
  after which clients take the new one from `connection`. See
  [docs/operations.md](../../docs/operations.md#tls).
- **First start.** Until the first load is done, `/readyz` answers 503,
  queries answer 503 with `Retry-After`, and `/v1/report` answers with
  coverage `none`. `/healthz` answers 200 from the start, and the test of
  the adapter passes before the data is there. `GET /v1/status` shows which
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

## The connection data

`advisories connection`, the action `connection`, prints one JSON object:

```json
{
  "url": "https://192.0.2.10:8444",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n",
  "tls": "auto",
  "names": ["192.0.2.10", "localhost", "127.0.0.1", "::1"],
  "certificate_days_left": 824,
  "authority_days_left": 3649
}
```

`url` is built from the first entry of the setting `names` and the port;
without `names` it is `https://localhost:8444`, which only clients inside the
container can use. `ca_pem` is the authority's certificate, never a key. The
object has the fields `url` and `ca_pem` that OpsTend reads from the action
`connection` of the model service (`model_service.parse_connection`); the
other fields are additional.

## What OpsTend needs

Read in the code of OpsTend v0.42.3; nothing of it was changed or tried
there. For the slot `vulnerability-data`, with the provider `managed`:

1. **Fill the setting `names` at install.** `POST
   /api/vulnerability-data/managed` (`api/vulnerability_api.py`) builds an
   `InstallRequest` with only the key secret. It needs
   `settings={"names": <the address OpsTend calls>}`, the workload's own
   address if it has one, else the host's, as `model_service.settings_for`
   does for the setting `names` of the model service. Several addresses go in
   comma-separated; the first is the one `url` names.
2. **Take address and authority from the action `connection`.** After the
   install and before `vulnerability_data.load`, run the adapter's action
   `connection` (`rt.backend.backup_ops().run_command(workload, command,
   service)`, as `model_service.connect` does) and read `url` and `ca_pem`
   (`model_service.parse_connection` fits). Store both in the slot's
   `Settings` (`address=url`, `ca_pem=ca_pem`), so that `has_ca` in
   `vulndata.overview()` is true for the managed service too.
3. **Stop building `http://` addresses for it.** `vulndata.managed_address()`
   and the preview address in `run_service` hard-code `http://`. With an
   adapter that has the action `connection`, the address is the `url` from
   step 2 (or `https://` with the same host and port).
4. **Pass the authority to every client of the managed path.**
   `wait_until_loaded`, the check `verify:vulnerability_data.load` and `use`
   build `advisories.Client(address, key)` without `ca_pem`; `use` passes
   `wanted.ca_pem`, which is empty for `managed` today. All three need the
   stored `ca_pem`. `security/advisories.Client` already verifies against
   `ca_pem` for `https://` addresses.
5. **When the authority changes** (the volume was lost and the service made a
   new one), the client fails with a certificate error. Running step 2 again
   (for example when the service is checked or after an update) takes the new
   authority.
6. **Contract.** OpsTend's `docs/reference/interfaces.md` for the slot names
   plain HTTP or HTTPS with a given authority; the managed form adds: HTTPS,
   the action `connection`, the setting `names`.

The minimum OpsTend version for this adapter is the first one with steps 1
to 4. An OpsTend without them keeps working with its own copy of the 0.2.0
adapter, also when it updates the image to 0.3.0 or 1.0.0.
