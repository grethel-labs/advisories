"""Build the package lists that scripts/differential.py queries.

Needs network access. Each list is taken from a public package index of a
distribution release or from the lock file of a well-known project at a fixed
tag, and written to scripts/differential/<name>.tsv as
``ecosystem<TAB>name<TAB>version`` with the source in the first lines.

Downloads go to the directory given with --work (they are data, not code:
nothing in them is executed).

    uv run python scripts/make_differential_fixtures.py --work /path/to/scratch
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import lzma
import re
import tarfile
import tomllib
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from xml.etree.ElementTree import iterparse

import httpx

TARGET = Path(__file__).parent / "differential"
AGENT = "advisories-differential/1 (builds test fixtures)"
Row = tuple[str, str]  # name, version


def fetch(client: httpx.Client, url: str, work: Path) -> bytes:
    cached = work / re.sub(r"[^A-Za-z0-9.]+", "_", url)[-180:]
    if cached.exists():
        return cached.read_bytes()
    response = client.get(url, follow_redirects=True)
    response.raise_for_status()
    cached.write_bytes(response.content)
    return response.content


def sample(rows: list[Row], count: int, keep: set[str] | None = None) -> list[Row]:
    """An even sample over the sorted list, plus the names in ``keep``."""
    rows = sorted(set(rows))
    chosen = {row for row in rows if keep and row[0] in keep}
    step = max(1, len(rows) // max(1, count - len(chosen)))
    chosen.update(rows[::step])
    return sorted(chosen)[: count + len(keep or ())]


def _deb_stanzas(text: str) -> Iterator[dict[str, str]]:
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if line[:1] not in (" ", "\t") and ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if fields:
            yield fields


def deb_sources(index: bytes) -> tuple[list[Row], set[str]]:
    """Source packages of a Debian/Ubuntu ``Packages`` index and the base system among them."""
    rows: list[Row] = []
    base: set[str] = set()
    for fields in _deb_stanzas(lzma.decompress(index).decode("utf-8", "replace")):
        name, version = fields.get("Package"), fields.get("Version")
        if not name or not version:
            continue
        source = fields.get("Source", name)
        match = re.fullmatch(r"(\S+)(?: \((.+)\))?", source)
        assert match is not None
        source_name, source_version = match.group(1), match.group(2) or version
        rows.append((source_name, source_version))
        if fields.get("Priority") in ("required", "important", "standard"):
            base.add(source_name)
    return rows, base


def apk_origins(index: bytes) -> list[Row]:
    with tarfile.open(fileobj=io.BytesIO(index), mode="r:gz") as archive:
        member = archive.extractfile("APKINDEX")
        assert member is not None
        text = member.read().decode("utf-8", "replace")
    rows: list[Row] = []
    for block in text.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        if "V" in fields and ("o" in fields or "P" in fields):
            rows.append((fields.get("o") or fields["P"], fields["V"]))
    return rows


def _rpm_primary(client: httpx.Client, base: str, work: Path) -> Iterator[dict[str, str]]:
    """Packages of an rpm repository: name, epoch:version-release and source rpm.

    The metadata is parsed with the standard library; it comes from the
    distribution's own mirror and the parser is not asked to resolve entities.
    """
    repomd = fetch(client, f"{base}/repodata/repomd.xml", work).decode()
    location = re.search(r'<data type="primary">.*?<location href="([^"]+)"', repomd, re.S)
    assert location is not None
    raw = fetch(client, f"{base}/{location.group(1)}", work)
    if location.group(1).endswith(".gz"):
        raw = gzip.decompress(raw)
    elif location.group(1).endswith(".xz"):
        raw = lzma.decompress(raw)
    elif location.group(1).endswith(".zst"):
        raise SystemExit("zstd-compressed repository metadata is not supported")
    current: dict[str, str] = {}
    for _, element in iterparse(io.BytesIO(raw)):
        tag = element.tag.rsplit("}", 1)[-1]
        if tag == "name" and "name" not in current:
            current["name"] = element.text or ""
        elif tag == "arch":
            current["arch"] = element.text or ""
        elif tag == "version" and "ver" in element.attrib:
            epoch, version, release = (element.attrib.get(k, "") for k in ("epoch", "ver", "rel"))
            current["evr"] = (
                f"{epoch}:{version}-{release}"
                if epoch not in ("", "0")
                else (f"{version}-{release}")
            )
            current["vr"] = f"{version}-{release}"
        elif tag == "sourcerpm":
            current["source"] = element.text or ""
        elif tag == "package":
            if current.get("arch") != "src" and current.get("name") and current.get("evr"):
                yield current
            current = {}
            element.clear()


def rpm_binaries(client: httpx.Client, base: str, work: Path) -> list[Row]:
    return [(package["name"], package["evr"]) for package in _rpm_primary(client, base, work)]


def rpm_sources(client: httpx.Client, base: str, work: Path) -> list[Row]:
    rows: list[Row] = []
    for package in _rpm_primary(client, base, work):
        match = re.fullmatch(r"(.+)-([^-]+-[^-]+)\.(?:no)?src\.rpm", package.get("source", ""))
        if match:
            rows.append((match.group(1), match.group(2)))
    return rows


def pip_requirements(text: str) -> list[Row]:
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;#]+).*", line.strip())
        if match:
            rows.append((match.group(1), match.group(2)))
    return rows


def npm_lock(text: str) -> list[Row]:
    rows = []
    for path, entry in json.loads(text).get("packages", {}).items():
        name = entry.get("name") or path.rpartition("node_modules/")[2]
        if name and entry.get("version") and not entry.get("link") and "node_modules/" in path:
            rows.append((name, entry["version"]))
    return rows


def go_sum(text: str) -> list[Row]:
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and not parts[1].endswith("/go.mod"):
            rows.append((parts[0], parts[1]))
    return rows


def cargo_lock(text: str) -> list[Row]:
    return [
        (package["name"], package["version"])
        for package in tomllib.loads(text).get("package", [])
        if "source" in package
    ]


def gemfile_lock(text: str) -> list[Row]:
    return re.findall(r"^    ([A-Za-z0-9_.-]+) \(([0-9][^)\s]*)\)$", text, re.M)


def composer_lock(text: str) -> list[Row]:
    document = json.loads(text)
    packages = document.get("packages", []) + document.get("packages-dev", [])
    return [(package["name"], package["version"]) for package in packages]


def nuget_props(text: str) -> list[Row]:
    return re.findall(r'<PackageVersion Include="([^"]+)" Version="([^"]+)"', text)


def gradle_verification(text: str) -> list[Row]:
    found = re.findall(r'<component group="([^"]+)" name="([^"]+)" version="([^"]+)"', text)
    return [(f"{group}:{name}", version) for group, name, version in found]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", type=Path, required=True, help="directory for downloads")
    parser.add_argument("--only", action="append", help="build only this list (repeatable)")
    arguments = parser.parse_args()
    arguments.work.mkdir(parents=True, exist_ok=True)
    TARGET.mkdir(exist_ok=True)
    client = httpx.Client(headers={"User-Agent": AGENT}, timeout=120)
    work = arguments.work

    def text(url: str) -> str:
        return fetch(client, url, work).decode("utf-8", "replace")

    def debian(release: str) -> list[Row]:
        url = f"https://deb.debian.org/debian/dists/{release}/main/binary-amd64/Packages.xz"
        rows, base = deb_sources(fetch(client, url, work))
        return sample(rows, 3000, base)

    def ubuntu() -> list[Row]:
        url = "http://archive.ubuntu.com/ubuntu/dists/noble/main/binary-amd64/Packages.xz"
        rows, base = deb_sources(fetch(client, url, work))
        return sample(rows, 1500, base)

    raw = "https://raw.githubusercontent.com"
    lists: dict[str, tuple[str, str, Callable[[], list[Row]]]] = {
        "debian-12": (
            "Debian:12",
            "source packages of Debian 12 (bookworm) main, amd64 Packages index of deb.debian.org: "
            "every package of priority required, important or standard and an even sample of the "
            "rest",
            lambda: debian("bookworm"),
        ),
        "debian-13": (
            "Debian:13",
            "source packages of Debian 13 (trixie) main, selected as for Debian 12",
            lambda: debian("trixie"),
        ),
        "ubuntu-24.04": (
            "Ubuntu:24.04:LTS",
            "source packages of Ubuntu 24.04 (noble, release pocket) main, amd64 Packages index of "
            "archive.ubuntu.com, selected as for Debian",
            ubuntu,
        ),
        "alpine-3.20": (
            "Alpine:v3.20",
            "origin packages of Alpine 3.20 main, x86_64 APKINDEX of dl-cdn.alpinelinux.org",
            lambda: sample(
                apk_origins(
                    fetch(
                        client,
                        "https://dl-cdn.alpinelinux.org/alpine/v3.20/main/x86_64/APKINDEX.tar.gz",
                        work,
                    )
                ),
                1500,
            ),
        ),
        "rocky-9": (
            "Rocky Linux:9",
            "binary packages of Rocky Linux 9.2 BaseOS, x86_64 repository metadata of "
            "dl.rockylinux.org/vault",
            lambda: sample(
                rpm_binaries(
                    client, "https://dl.rockylinux.org/vault/rocky/9.2/BaseOS/x86_64/os", work
                ),
                1500,
            ),
        ),
        "almalinux-9": (
            "AlmaLinux:9",
            "binary packages of AlmaLinux 9.2 BaseOS, x86_64 repository metadata of "
            "repo.almalinux.org/vault",
            lambda: sample(
                rpm_binaries(client, "https://repo.almalinux.org/vault/9.2/BaseOS/x86_64/os", work),
                1500,
            ),
        ),
        "redhat-9-as-rocky-9.2": (
            "Red Hat:enterprise_linux:9::baseos",
            "the binary packages of Rocky Linux 9.2 BaseOS (as in rocky-9) asked as Red Hat "
            "Enterprise Linux 9 BaseOS packages; no package index of an old Red Hat release is "
            "public, and Rocky Linux rebuilds the same versions",
            lambda: sample(
                rpm_binaries(
                    client, "https://dl.rockylinux.org/vault/rocky/9.2/BaseOS/x86_64/os", work
                ),
                1500,
            ),
        ),
        "suse-15-sp6-as-leap-15.6": (
            "SUSE:Linux Enterprise Module for Basesystem 15 SP6",
            "the source packages of openSUSE Leap 15.6 (repo/oss) that come from SUSE Linux "
            "Enterprise (release 150xxx), asked as packages of the Basesystem module of SUSE Linux "
            "Enterprise 15 SP6; the package index of SUSE Linux Enterprise itself is not public",
            lambda: sample(
                [
                    row
                    for row in rpm_sources(
                        client,
                        "https://download.opensuse.org/distribution/leap/15.6/repo/oss",
                        work,
                    )
                    if re.search(r"-150\d{3}\.", row[1])
                ],
                1500,
            ),
        ),
        "opensuse-leap-15.6": (
            "openSUSE:Leap 15.6",
            "source packages of openSUSE Leap 15.6 (repo/oss), x86_64 repository metadata of "
            "download.opensuse.org, an even sample",
            lambda: sample(
                rpm_sources(
                    client, "https://download.opensuse.org/distribution/leap/15.6/repo/oss", work
                ),
                1500,
            ),
        ),
        "pypi-home-assistant": (
            "PyPI",
            "requirements_all.txt of home-assistant/core at tag 2023.1.0",
            lambda: pip_requirements(
                text(f"{raw}/home-assistant/core/2023.1.0/requirements_all.txt")
            ),
        ),
        "npm-npm-cli": (
            "npm",
            "package-lock.json of npm/cli at tag v8.0.0",
            lambda: npm_lock(text(f"{raw}/npm/cli/v8.0.0/package-lock.json")),
        ),
        "go-kubernetes": (
            "Go",
            "go.sum of kubernetes/kubernetes at tag v1.24.0 (module versions with a source hash)",
            lambda: go_sum(text(f"{raw}/kubernetes/kubernetes/v1.24.0/go.sum")),
        ),
        "crates-rust": (
            "crates.io",
            "Cargo.lock of rust-lang/rust at tag 1.60.0",
            lambda: cargo_lock(text(f"{raw}/rust-lang/rust/1.60.0/Cargo.lock")),
        ),
        "rubygems-mastodon": (
            "RubyGems",
            "Gemfile.lock of mastodon/mastodon at tag v4.2.0",
            lambda: gemfile_lock(text(f"{raw}/mastodon/mastodon/v4.2.0/Gemfile.lock")),
        ),
        "packagist-matomo": (
            "Packagist",
            "composer.lock of matomo-org/matomo at tag 4.10.0",
            lambda: composer_lock(text(f"{raw}/matomo-org/matomo/4.10.0/composer.lock")),
        ),
        "nuget-jellyfin": (
            "NuGet",
            "Directory.Packages.props of jellyfin/jellyfin at tag v10.9.0",
            lambda: nuget_props(text(f"{raw}/jellyfin/jellyfin/v10.9.0/Directory.Packages.props")),
        ),
        "maven-elasticsearch": (
            "Maven",
            "gradle/verification-metadata.xml of elastic/elasticsearch at tag v8.5.0",
            lambda: gradle_verification(
                text(f"{raw}/elastic/elasticsearch/v8.5.0/gradle/verification-metadata.xml")
            ),
        ),
    }
    today = datetime.now(UTC).date().isoformat()
    for name, (ecosystem, source, build) in lists.items():
        if arguments.only and name not in arguments.only:
            continue
        rows = sorted(set(build()))
        lines = [f"# {source}", f"# built {today}, {len(rows)} packages"]
        lines += [f"{ecosystem}\t{package}\t{version}" for package, version in rows]
        (TARGET / f"{name}.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{name}: {len(rows)} packages")


if __name__ == "__main__":
    main()
