"""From package URLs to OSV ecosystems, with the forms Trivy and Syft write."""

from __future__ import annotations

import pytest

from advisories.engine import PackageQuery
from advisories.purl import InvalidPurl, OsHint, UnmappedPurl, resolve_purl

# The ecosystem spellings below exist in the OSV exports (checked 2026-12-03).
EXISTING = {
    "Debian": ("Debian:10", "Debian:11", "Debian:12", "Debian:13", "Debian:6.0", "Debian:7"),
    "Ubuntu": (
        "Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Ubuntu:25.10", "Ubuntu:Pro:22.04:LTS",
        "Ubuntu:Pro:24.04:LTS",
    ),
    "Red Hat": (
        "Red Hat:enterprise_linux:8::appstream",
        "Red Hat:enterprise_linux:9::appstream",
        "Red Hat:enterprise_linux:9::baseos",
        "Red Hat:enterprise_linux:10.0",
        "Red Hat:enterprise_linux:10.1",
        "Red Hat:rhel_eus:9.4::appstream",
        "Red Hat:openshift:4.9::el8",
    ),
    "SUSE": (
        "SUSE:Linux Enterprise Server 15 SP5",
        "SUSE:Linux Enterprise Server 15 SP5-LTSS",
        "SUSE:Linux Enterprise Module for Basesystem 15 SP5",
        "SUSE:Linux Enterprise Module for Basesystem 15 SP6",
        "SUSE:Linux Enterprise Server 12",
        "SUSE:Linux Enterprise Server 12 SP5",
        "SUSE:Linux Enterprise Server 16.0",
        "SUSE:Linux Enterprise Micro 5.5",
        "SUSE:Linux Micro 6.1",
    ),
    "openSUSE": ("openSUSE:Leap 15.6", "openSUSE:Leap 15.6 NonFree", "openSUSE:Tumbleweed"),
}  # fmt: skip


def existing(base: str) -> tuple[str, ...]:
    return EXISTING.get(base, ())


def query(purl: str, **extra: str) -> PackageQuery:
    return resolve_purl(purl, existing, **extra).query  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("purl", "ecosystem", "name", "version"),
    [
        ("pkg:pypi/Django@4.2.1", "PyPI", "django", "4.2.1"),
        ("pkg:npm/lodash@4.17.21", "npm", "lodash", "4.17.21"),
        ("pkg:npm/%40angular/core@17.0.0", "npm", "@angular/core", "17.0.0"),
        ("pkg:golang/golang.org/x/crypto@v0.30.0", "Go", "golang.org/x/crypto", "v0.30.0"),
        ("pkg:golang/github.com/a/b@v1.0.0#cmd/tool", "Go", "github.com/a/b/cmd/tool", "v1.0.0"),
        ("pkg:golang/stdlib@1.22.1", "Go", "stdlib", "1.22.1"),
        ("pkg:cargo/serde@1.0.197", "crates.io", "serde", "1.0.197"),
        ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "Maven",
         "org.apache.logging.log4j:log4j-core", "2.14.1"),
        ("pkg:gem/rails@7.0.0", "RubyGems", "rails", "7.0.0"),
        ("pkg:nuget/Newtonsoft.Json@12.0.3", "NuGet", "Newtonsoft.Json", "12.0.3"),
        ("pkg:composer/symfony/http-kernel@6.3.0", "Packagist", "symfony/http-kernel", "6.3.0"),
        ("pkg:hex/phoenix@1.7.0", "Hex", "phoenix", "1.7.0"),
        ("pkg:pub/http@0.13.0", "Pub", "http", "0.13.0"),
    ],
)  # fmt: skip
def test_language_packages(purl: str, ecosystem: str, name: str, version: str) -> None:
    assert query(purl) == PackageQuery(ecosystem, name, version)


@pytest.mark.parametrize(
    ("purl", "ecosystem", "version"),
    [
        # Trivy
        ("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12", "Debian:12",
         "3.0.11-1~deb12u2"),
        ("pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12.5", "Debian:12",
         "3.0.11-1~deb12u2"),
        ("pkg:deb/debian/bsdutils@2.33.1-0.1?arch=amd64&distro=debian-10.2&epoch=1", "Debian:10",
         "1:2.33.1-0.1"),
        ("pkg:deb/debian/x@1?distro=debian-6.0.10", "Debian:6.0", "1"),
        ("pkg:deb/debian/x@1?distro=debian-7.11", "Debian:7", "1"),
        ("pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04",
         "Ubuntu:24.04:LTS", "3.0.13-0ubuntu3"),
        ("pkg:deb/ubuntu/openssl@3.5.0-1?distro=ubuntu-25.10", "Ubuntu:25.10", "3.5.0-1"),
        ("pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=3.20.3", "Alpine:v3.20", "1.2.5-r0"),
        ("pkg:rpm/rocky/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=rocky-9.4",
         "Rocky Linux:9", "1:3.0.7-25.el9_3"),
        ("pkg:rpm/alma/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=alma-9.4",
         "AlmaLinux:9", "1:3.0.7-25.el9_3"),
        # Syft
        ("pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
         "Debian:12", "3.0.11-1~deb12u2"),
        ("pkg:deb/debian/x@1?distro=bookworm", "Debian:12", "1"),
        ("pkg:deb/debian/x@1?distro=sid", "Debian", "1"),
        ("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.15?arch=amd64&distro=ubuntu-22.04",
         "Ubuntu:22.04:LTS", "3.0.2-0ubuntu1.15"),
        ("pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.20.3", "Alpine:v3.20",
         "1.2.5-r0"),
        ("pkg:rpm/almalinux/openssl-libs@3.0.7-25.el9_3?arch=x86_64&distro=almalinux-9.4",
         "AlmaLinux:9", "3.0.7-25.el9_3"),
        # no distribution release known: the whole ecosystem, as api.osv.dev does it
        ("pkg:deb/debian/openssl@3.0.11-1~deb12u2", "Debian", "3.0.11-1~deb12u2"),
        ("pkg:apk/alpine/musl@1.2.5-r0", "Alpine", "1.2.5-r0"),
        ("pkg:apk/wolfi/musl@1.2.5-r0", "Wolfi", "1.2.5-r0"),
    ],
)  # fmt: skip
def test_distribution_packages(purl: str, ecosystem: str, version: str) -> None:
    found = query(purl)
    assert (found.ecosystem, found.version, found.expanded) == (ecosystem, version, None)


def test_ubuntu_release_without_data_uses_the_calendar() -> None:
    assert query("pkg:deb/ubuntu/x@1?distro=ubuntu-26.04").ecosystem == "Ubuntu:26.04:LTS"
    assert query("pkg:deb/ubuntu/x@1?distro=ubuntu-26.10").ecosystem == "Ubuntu:26.10"


def test_red_hat_release_covers_its_repositories() -> None:
    found = query(
        "pkg:rpm/redhat/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=redhat-9.4"
    )
    assert found.ecosystem == "Red Hat:enterprise_linux:9"
    assert found.version == "1:3.0.7-25.el9_3"
    assert found.name == "openssl-libs"
    assert found.expanded == (
        "Red Hat:enterprise_linux:9::appstream",
        "Red Hat:enterprise_linux:9::baseos",
    )
    ten = query("pkg:rpm/redhat/openssl-libs@3.2.2-16.el10?distro=rhel-10.1")
    assert ten.expanded == ("Red Hat:enterprise_linux:10.0", "Red Hat:enterprise_linux:10.1")


def test_suse_release_covers_its_modules() -> None:
    found = query("pkg:rpm/suse/libopenssl1_1@1.1.1l-150500.17.25.1?arch=x86_64&distro=sles-15.5")
    assert found.ecosystem == "SUSE:Linux Enterprise Server 15 SP5"
    assert found.expanded == (
        "SUSE:Linux Enterprise Server 15 SP5",
        "SUSE:Linux Enterprise Module for Basesystem 15 SP5",
    )
    assert query("pkg:rpm/suse/x@1?distro=sles-12").expanded == ("SUSE:Linux Enterprise Server 12",)
    assert query("pkg:rpm/suse/x@1?distro=sles-16.0").expanded == (
        "SUSE:Linux Enterprise Server 16.0",
    )
    assert query("pkg:rpm/suse/x@1?distro=slem-5.5").expanded == (
        "SUSE:Linux Enterprise Micro 5.5",
    )
    assert query("pkg:rpm/suse/x@1?distro=sle-micro-6.1").expanded == ("SUSE:Linux Micro 6.1",)
    assert query("pkg:rpm/suse/x@1?distro=sles-15.9").expanded == ()


def test_opensuse_releases() -> None:
    leap = query("pkg:rpm/opensuse/curl@8.6.0-150600.4.3.1?arch=x86_64&distro=opensuse-leap-15.6")
    assert leap.ecosystem == "openSUSE:Leap 15.6"
    assert leap.expanded == ("openSUSE:Leap 15.6", "openSUSE:Leap 15.6 NonFree")
    old = query("pkg:rpm/opensuse/curl@8.0?distro=opensuse.leap-15.6")
    assert old.ecosystem == "openSUSE:Leap 15.6"
    rolling = query("pkg:rpm/opensuse/curl@8.9.0-1.1?distro=opensuse-tumbleweed-20240607")
    assert (rolling.ecosystem, rolling.expanded) == ("openSUSE:Tumbleweed", None)


def test_source_package_from_the_sbom_wins_where_osv_uses_source_names() -> None:
    purl = "pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12"
    resolved = resolve_purl(
        purl, existing, source_name="openssl", source_version="3.0.11-1~deb12u2"
    )
    assert (resolved.name, resolved.version) == ("libssl3", "3.0.11-1~deb12u2")
    assert resolved.query == PackageQuery("Debian:12", "openssl", "3.0.11-1~deb12u2")


def test_source_package_from_the_upstream_qualifier() -> None:
    debian = query("pkg:deb/debian/libgcc-s1@12.2.0-14?arch=amd64&distro=debian-12&upstream=gcc-12")
    assert (debian.name, debian.version) == ("gcc-12", "12.2.0-14")
    versioned = query(
        "pkg:deb/debian/libc6@2.36-9?distro=debian-12&upstream=glibc%402.36-9%2Bdeb12u4"
    )
    assert (versioned.name, versioned.version) == ("glibc", "2.36-9+deb12u4")
    alpine = query(
        "pkg:apk/alpine/libssl3@3.3.2-r0?arch=x86_64&distro=alpine-3.20.3&upstream=openssl"
    )
    assert (alpine.ecosystem, alpine.name) == ("Alpine:v3.20", "openssl")
    suse = query(
        "pkg:rpm/sles/libopenssl1_1@1.1.1l-150500.17.25.1?arch=x86_64&distro=sles-15.5"
        "&upstream=openssl-1_1-1.1.1l-150500.17.25.1.src.rpm"
    )
    assert (suse.name, suse.version) == ("openssl-1_1", "1.1.1l-150500.17.25.1")


def test_binary_names_are_kept_where_osv_uses_them() -> None:
    found = query(
        "pkg:rpm/rhel/openssl-libs@3.0.7-25.el9_3?arch=x86_64&epoch=1&distro=rhel-9.4"
        "&upstream=openssl-3.0.7-25.el9_3.src.rpm"
    )
    assert (found.ecosystem, found.name) == ("Red Hat:enterprise_linux:9", "openssl-libs")
    resolved = resolve_purl(
        "pkg:rpm/rocky/openssl-libs@3.0.7-25.el9_3?distro=rocky-9.4", existing,
        source_name="openssl",
    )  # fmt: skip
    assert resolved.query.name == "openssl-libs"


def test_operating_system_of_the_sbom_fills_a_missing_distro() -> None:
    resolved = resolve_purl(
        "pkg:deb/debian/package-2@2.0.1", existing, os_hint=OsHint("debian", "12.5")
    )
    assert resolved.ecosystem == "Debian:12"
    alpine = resolve_purl(
        "pkg:apk/alpine/musl@1.2.5-r0", existing, os_hint=OsHint("alpine", "3.20.3")
    )
    assert alpine.ecosystem == "Alpine:v3.20"


def test_version_next_to_the_purl() -> None:
    assert query("pkg:pypi/django").version is None
    assert resolve_purl("pkg:pypi/django", existing, version="4.2").query.version == "4.2"


@pytest.mark.parametrize("purl", ["", "django", "pkg:", "pkg:pypi", "http://example.org/x"])
def test_invalid_purls(purl: str) -> None:
    with pytest.raises(InvalidPurl):
        resolve_purl(purl, existing)


@pytest.mark.parametrize(
    ("purl", "label"),
    [
        ("pkg:generic/openssl@3.0.0", "unmapped:generic"),
        ("pkg:deb/raspbian/openssl@3.0.0", "unmapped:deb/raspbian"),
        ("pkg:rpm/fedora/openssl@3.0.0?distro=fedora-40", "unmapped:rpm/fedora"),
        ("pkg:rpm/openssl@3.0.0", "unmapped:rpm"),
        ("pkg:oci/debian@sha256%3Aabc", "unmapped:oci"),
    ],
)
def test_purls_without_an_osv_ecosystem(purl: str, label: str) -> None:
    with pytest.raises(UnmappedPurl) as caught:
        resolve_purl(purl, existing)
    assert caught.value.label == label
