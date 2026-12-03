# Differential test against api.osv.dev

Run on 2026-12-03 21:45 UTC with `scripts/differential.py`. The same `/v1/querybatch` queries went to this service and to api.osv.dev; an answer counts as identical when both name the same set of record ids for the package.

| Package list | Ecosystem | Packages | With findings | Record ids | Identical | Share | Changed after the refresh | Withdrawn at api.osv.dev | Other |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `alpine-3.20` | Alpine:v3.20 | 1500 | 1 | 3 | 1500 | 100.00 % | 0 | 0 | 0 |
| `crates-rust` | crates.io | 389 | 48 | 127 | 389 | 100.00 % | 0 | 0 | 0 |
| `debian-12` | Debian:12 | 3078 | 204 | 987 | 3078 | 100.00 % | 0 | 0 | 0 |
| `debian-13` | Debian:13 | 3077 | 142 | 987 | 3077 | 100.00 % | 0 | 0 | 0 |
| `go-kubernetes` | Go | 251 | 26 | 210 | 251 | 100.00 % | 0 | 0 | 0 |
| `maven-elasticsearch` | Maven | 724 | 139 | 429 | 724 | 100.00 % | 0 | 0 | 0 |
| `npm-npm-cli` | npm | 764 | 47 | 98 | 764 | 100.00 % | 0 | 0 | 0 |
| `opensuse-leap-15.6` | openSUSE:Leap 15.6 | 1500 | 102 | 285 | 1500 | 100.00 % | 0 | 0 | 0 |
| `pypi-home-assistant` | PyPI | 852 | 13 | 132 | 852 | 100.00 % | 0 | 0 | 0 |
| `rocky-9` | Rocky Linux:9 | 907 | 378 | 704 | 907 | 100.00 % | 0 | 0 | 0 |
| `ubuntu-24.04` | Ubuntu:24.04:LTS | 1724 | 325 | 133476 | 1720 | 99.77 % | 0 | 4 | 0 |

The last three columns count the packages with a difference, by what explains it:

- Changed after the refresh: the records in question were changed, added or withdrawn at api.osv.dev after the mirror was last refreshed (times below). The next refresh removes the difference.
- Withdrawn at api.osv.dev: api.osv.dev returns a record that its own copy marks as withdrawn. This service does not return withdrawn records.
- Other: explained one by one in [differences.md](differences.md).

Of the record ids both sides returned, 7 had a different `modified` value.

Package lists:

- `alpine-3.20`: origin packages of Alpine 3.20 main, x86_64 APKINDEX of dl-cdn.alpinelinux.org
- `crates-rust`: Cargo.lock of rust-lang/rust at tag 1.60.0
- `debian-12`: source packages of Debian 12 (bookworm) main, amd64 Packages index of deb.debian.org: every package of priority required, important or standard and an even sample of the rest
- `debian-13`: source packages of Debian 13 (trixie) main, selected as for Debian 12
- `go-kubernetes`: go.sum of kubernetes/kubernetes at tag v1.24.0 (module versions with a source hash)
- `maven-elasticsearch`: gradle/verification-metadata.xml of elastic/elasticsearch at tag v8.5.0
- `npm-npm-cli`: package-lock.json of npm/cli at tag v8.0.0
- `opensuse-leap-15.6`: source packages of openSUSE Leap 15.6 (repo/oss), x86_64 repository metadata of download.opensuse.org, an even sample
- `pypi-home-assistant`: requirements_all.txt of home-assistant/core at tag 2023.1.0
- `rocky-9`: binary packages of Rocky Linux 9.2 BaseOS, x86_64 repository metadata of dl.rockylinux.org/vault
- `ubuntu-24.04`: source packages of Ubuntu 24.04 (noble, release pocket) main, amd64 Packages index of archive.ubuntu.com, selected as for Debian

Last refresh of the mirror before the run:

- Alpine: 2026-12-03T21:40:23Z
- Debian: 2026-12-03T21:40:22Z
- Go: 2026-12-03T21:40:24Z
- Maven: 2026-12-03T21:40:24Z
- PyPI: 2026-12-03T21:40:24Z
- Rocky Linux: 2026-12-03T21:40:23Z
- Ubuntu: 2026-12-03T21:40:23Z
- crates.io: 2026-12-03T21:40:24Z
- npm: 2026-12-03T21:40:24Z
- openSUSE: 2026-12-03T21:40:23Z

## Differences

- `ubuntu-24.04`: bison 2:3.8.2+dfsg-1build2
  - only api.osv.dev: `UBUNTU-CVE-2025-8733` (withdrawn record that api.osv.dev still returns)
  - only api.osv.dev: `UBUNTU-CVE-2025-8734` (withdrawn record that api.osv.dev still returns)
- `ubuntu-24.04`: libxml2 2.9.14+dfsg-1.3ubuntu3
  - only api.osv.dev: `UBUNTU-CVE-2025-26434` (withdrawn record that api.osv.dev still returns)
- `ubuntu-24.04`: lz4 1.9.4-1build1
  - only api.osv.dev: `UBUNTU-CVE-2025-62813` (withdrawn record that api.osv.dev still returns)
- `ubuntu-24.04`: openvpn 2.6.9-1ubuntu4
  - only api.osv.dev: `UBUNTU-CVE-2025-10680` (withdrawn record that api.osv.dev still returns)
