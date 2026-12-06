"""Version orderings of the supported ecosystems."""

from __future__ import annotations

from advisories.versions import alpm, apk, dpkg, maven, packagist, pypi, rpm, rubygems, semver
from advisories.versions._base import InvalidVersion, Ordering

__all__ = ["ORDERINGS", "InvalidVersion", "Ordering", "ordering_for"]

# OSV ecosystem name (without suffix) -> ordering. The assignment is the one
# osv.dev makes. Ecosystems that osv.dev orders in a way not implemented here
# are left out on purpose: they cannot be mirrored. "Arch Linux" is not an OSV
# ecosystem: it is this service's copy of the Arch Linux security tracker (advisories.arch).
ORDERINGS: dict[str, Ordering] = {
    "AlmaLinux": rpm.ORDERING,
    "Arch Linux": alpm.ORDERING,
    "Alpaquita": apk.ORDERING,
    "Alpine": apk.ORDERING,
    "Azure Linux": rpm.ORDERING,
    "BellSoft Hardened Containers": apk.ORDERING,
    "Bitnami": semver.SEMVER,
    "Chainguard": apk.ORDERING,
    "CleanStart": apk.ORDERING,
    "crates.io": semver.SEMVER,
    "Debian": dpkg.ORDERING,
    "Go": semver.SEMVER,
    "Julia": semver.SEMVER,
    "Mageia": rpm.ORDERING,
    "Maven": maven.ORDERING,
    "MinimOS": apk.ORDERING,
    "npm": semver.SEMVER,
    "NuGet": semver.NUGET,
    "openEuler": rpm.ORDERING,
    "openSUSE": rpm.ORDERING,
    "Packagist": packagist.ORDERING,
    "PyPI": pypi.ORDERING,
    "Red Hat": rpm.ORDERING,
    "Rocky Linux": rpm.ORDERING,
    "RubyGems": rubygems.ORDERING,
    "SUSE": rpm.ORDERING,
    "SwiftURL": semver.SEMVER,
    "Ubuntu": dpkg.ORDERING,
    "Wolfi": apk.ORDERING,
}


def ordering_for(ecosystem: str) -> Ordering | None:
    """The ordering of an OSV ecosystem; a suffix such as ``:12`` is ignored."""
    return ORDERINGS.get(ecosystem.split(":", 1)[0])
