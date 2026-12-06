"""Version orderings: the osv-scalibr comparison tables and the well-known hard cases."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from advisories.versions import (
    InvalidVersion,
    Ordering,
    alpm,
    apk,
    dpkg,
    maven,
    ordering_for,
    packagist,
    pypi,
    rpm,
    rubygems,
    semver,
)

FIXTURES = Path(__file__).parent / "fixtures" / "versions"
TABLES: dict[str, Ordering] = {
    "debian": dpkg.ORDERING,
    "redhat": rpm.ORDERING,
    "alpine": apk.ORDERING,
    "pypi": pypi.ORDERING,
    "semver": semver.SEMVER,
    "maven": maven.ORDERING,
    "rubygems": rubygems.ORDERING,
    "nuget": semver.NUGET,
    "packagist": packagist.ORDERING,
    "alpm": alpm.ORDERING,
}
SIGN = {"<": -1, "=": 0, ">": 1}


def sign(ordering: Ordering, left: str, right: str) -> int:
    result = ordering.compare(ordering.parse(left), ordering.parse(right))
    return (result > 0) - (result < 0)


def table_lines(path: Path) -> list[str]:
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    lines = []
    for line in raw.decode().splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("# ", "// ")):
            lines.append(stripped)
    return lines


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*-versions*.txt*")), ids=lambda p: p.name)
def test_reference_table(path: Path) -> None:
    ordering = TABLES[path.name.split("-")[0]]
    failures = []
    checked = 0
    for line in table_lines(path):
        left, operator, right = line.split(" ")
        if ordering is packagist.ORDERING and "#" in line:
            # osv.dev refuses Packagist versions that contain "#".
            with pytest.raises(InvalidVersion):
                sign(ordering, left, right)
            continue
        checked += 1
        if (
            sign(ordering, left, right) != SIGN[operator]
            or sign(ordering, right, left) != -SIGN[operator]
        ):
            failures.append(line)
    assert checked > 20
    assert failures == []


HARD_CASES: list[tuple[str, str, str, str]] = [
    # dpkg: epochs, tilde, security and backport suffixes, binNMUs
    ("Debian", "1:1.0-1", ">", "2.0-1"),
    ("Debian", "1.0~rc1-1", "<", "1.0-1"),
    ("Debian", "3.0.11-1~deb12u2", "<", "3.0.11-1"),
    ("Debian", "3.0.11-1~deb12u2", "<", "3.0.13-1~deb12u1"),
    ("Debian", "2.36-9+deb12u1", ">", "2.36-9"),
    ("Debian", "2.36-9+deb12u1", "<", "2.36-9+deb12u10"),
    ("Debian", "1.0-1+b1", ">", "1.0-1"),
    ("Debian", "1.0-1~bpo12+1", "<", "1.0-1"),
    ("Debian", "0:1.0-1", "=", "1.0-1"),
    ("Debian", "1.0", "=", "1.0-0"),
    ("Debian", "1.0a", "<", "1.0+"),
    ("Ubuntu:24.04:LTS", "3.0.13-0ubuntu3.4", "<", "3.0.13-0ubuntu3.5"),
    ("Ubuntu:24.04:LTS", "1.2.11.dfsg-2ubuntu9.2", ">", "1.2.11.dfsg-2ubuntu9"),
    ("Ubuntu", "2.4.52-1ubuntu4.6+esm1", ">", "2.4.52-1ubuntu4.6"),
    # rpm: epochs, release tags, tilde and caret
    ("Red Hat", "0:4.18.0-553.32.1.el8_10", "=", "4.18.0-553.32.1.el8_10"),
    ("Rocky Linux:9", "1:1.1.1k-9.el8", ">", "3.0.7-27.el9"),
    ("Rocky Linux:9", "3.0.7-27.el9", "<", "3.0.7-27.el9_4.1"),
    ("AlmaLinux:9", "5.14.0-427.13.1.el9_4", "<", "5.14.0-427.16.1.el9_4"),
    ("SUSE", "1.8.0.402-27.96.1", "<", "1.8.0.412-27.99.1"),
    ("openSUSE:Leap 15.6", "2.38-150600.14.5.1", ">", "2.38-150600.12.1"),
    ("Red Hat", "1.0~rc1-1.el9", "<", "1.0-1.el9"),
    ("Red Hat", "1.0^20240101-1.el9", ">", "1.0-1.el9"),
    ("Red Hat", "1.0.1-1.el9", ">", "1.0^20240101-1.el9"),
    ("Red Hat", "1.01-1", "=", "1.1-1"),
    # apk: letters, _p and other suffixes, -r
    ("Alpine:v3.20", "1.2.5-r0", "<", "1.2.5-r1"),
    ("Alpine:v3.20", "3.3.2-r0", "<", "3.3.2_p1-r0"),
    ("Alpine:v3.20", "1.1.1w-r0", ">", "1.1.1v-r1"),
    ("Alpine:v3.20", "1.0_rc2-r0", "<", "1.0-r0"),
    ("Alpine:v3.20", "1.0_alpha1-r0", "<", "1.0_beta1-r0"),
    ("Alpine:v3.20", "9.6_p1-r0", "<", "9.7_p1-r3"),
    ("Alpine:v3.20", "5.15.3_git20210510-r0", ">", "5.15.3-r0"),
    ("Alpine:v3.20", "1.9.5p2-r0", ">", "1.9.5-r0"),
    # PEP 440: pre, post, dev, epochs, local versions, legacy versions
    ("PyPI", "1.0.dev1", "<", "1.0a1"),
    ("PyPI", "1.0a1", "<", "1.0b1"),
    ("PyPI", "1.0rc1", "<", "1.0"),
    ("PyPI", "1.0", "<", "1.0.post1"),
    ("PyPI", "1.0.post1", "<", "1.1.dev0"),
    ("PyPI", "1!0.5", ">", "2.0"),
    ("PyPI", "1.0", "=", "1.0.0"),
    ("PyPI", "1.0+local.1", ">", "1.0"),
    ("PyPI", "1.0-NA", "<", "0.0.1"),
    ("PyPI", "V1.0", "=", "1.0"),
    # SemVer: pre-releases, build metadata, lenient forms
    ("npm", "1.0.0-alpha", "<", "1.0.0-alpha.1"),
    ("npm", "1.0.0-alpha.1", "<", "1.0.0-alpha.beta"),
    ("npm", "1.0.0-rc.1", "<", "1.0.0"),
    ("npm", "1.0.0-2", "<", "1.0.0-11"),
    ("npm", "1.0.0+build.5", "=", "1.0.0"),
    ("npm", "v1.2.3", "=", "1.2.3"),
    ("crates.io", "0.10.0", ">", "0.9.9"),
    ("crates.io", "1.0.0-beta.2", "<", "1.0.0-beta.11"),
    # Go: pseudo-versions and +incompatible
    ("Go", "0.0.0-20210921155107-089bfa567519", "<", "0.0.0-20220314234659-1baeb1ce4c0b"),
    ("Go", "1.2.4-0.20230101000000-abcdef123456", "<", "1.2.4"),
    ("Go", "1.2.3", "<", "1.2.4-0.20230101000000-abcdef123456"),
    ("Go", "2.0.0+incompatible", "=", "2.0.0"),
    ("Go", "v1.21.0", ">", "1.20.14"),
    # Maven: qualifiers
    ("Maven", "1.0-alpha-1", "<", "1.0-beta-1"),
    ("Maven", "1.0-rc1", "<", "1.0"),
    ("Maven", "1.0-SNAPSHOT", "<", "1.0"),
    ("Maven", "1.0", "<", "1.0-sp1"),
    ("Maven", "1.0.RELEASE", "=", "1.0"),
    ("Maven", "1.0-FINAL", "=", "1.0"),
    ("Maven", "2.0.0.M1", "<", "2.0.0.RC1"),
    ("Maven", "1.0-a1", "=", "1.0-alpha-1"),
    ("Maven", "1.0.0", "=", "1"),
    ("Maven", "2.17.1", ">", "2.17.0-jre"),
    ("Maven", "32.0.0-android", "<", "32.0.0-jre"),
    # RubyGems, NuGet, Composer
    ("RubyGems", "1.0.0.pre", "<", "1.0.0"),
    ("RubyGems", "1.0.0.rc1", "<", "1.0.0.rc2"),
    ("RubyGems", "1.0", "=", "1.0.0"),
    ("NuGet", "1.0.0.1", ">", "1.0.0"),
    ("NuGet", "1.0.0-BETA", "=", "1.0.0-beta"),
    ("NuGet", "1.0.0-beta", "<", "1.0.0"),
    ("Packagist", "v1.2.3", "=", "1.2.3"),
    ("Packagist", "1.0.0-RC1", "<", "1.0.0"),
    ("Packagist", "1.0.0-beta1", "<", "1.0.0-RC1"),
    ("Packagist", "1.0.0", "<", "1.0.0-p1"),
    ("Packagist", "6.3.0.0", "<", "6.3.0.1"),
]


@pytest.mark.parametrize(("ecosystem", "left", "operator", "right"), HARD_CASES)
def test_hard_cases(ecosystem: str, left: str, operator: str, right: str) -> None:
    ordering = ordering_for(ecosystem)
    assert ordering is not None
    assert sign(ordering, left, right) == SIGN[operator]
    assert sign(ordering, right, left) == -SIGN[operator]


def test_invalid_versions_are_reported() -> None:
    with pytest.raises(InvalidVersion):
        dpkg.parse("abc:1.0")
    with pytest.raises(InvalidVersion):
        packagist.parse("1.2.#")


def test_unknown_ecosystems_have_no_ordering() -> None:
    assert ordering_for("Hackage") is None
    assert ordering_for("debian") is None
    assert ordering_for("Debian:12") is dpkg.ORDERING
