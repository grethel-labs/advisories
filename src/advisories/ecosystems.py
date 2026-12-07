"""OSV ecosystem names: which exist, which can be mirrored, how names are matched."""

from __future__ import annotations

import re

from advisories.versions import ORDERINGS

# The ecosystem this service fills from the Arch Linux security tracker (advisories.arch).
ARCH_LINUX = "Arch Linux"

# Ecosystem names of the OSV schema (validation/schema.json of ossf/osv-schema,
# read on 2026-12-03). A query for a name outside this list is a client error.
KNOWN_ECOSYSTEMS = frozenset(
    {
        "AlmaLinux", "Alpaquita", "Alpine", "Android", "Azure Linux",
        "BellSoft Hardened Containers", "Bioconductor", "Bitnami", "Chainguard", "CleanStart",
        "ConanCenter", "CRAN", "crates.io", "Debian", "Docker Hardened Images", "Echo", "FreeBSD",
        "GHC", "GitHub Actions", "Go", "Hackage", "Hex", "Homebrew", "Julia", "Kubernetes",
        "Liberica JDK", "Liberica NIK", "Linux", "Mageia", "Maven", "MinimOS", "npm", "NuGet",
        "opam", "openEuler", "openSUSE", "OSS-Fuzz", "Packagist", "Photon OS", "Pub", "PyPI",
        "Raspberry Pi OS", "Red Hat", "Red Hat Lightwell", "Rocky Linux", "Root", "RubyGems",
        "SUSE", "SwiftURL", "TuxCare", "Ubuntu", "vcpkg", "VSCode", "Wolfi", "WordPress", "GIT",
        # Not in the OSV schema: this service's copy of the Arch Linux security tracker
        # (advisories.arch), which OSV does not carry.
        "Arch Linux",
    }
)  # fmt: skip

# Ecosystems this service can mirror: the ones whose version ordering it implements.
SUPPORTED_ECOSYSTEMS = frozenset(ORDERINGS)

DEFAULT_ECOSYSTEMS: tuple[str, ...] = (
    "Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE",
    "PyPI", "npm", "Go", "crates.io", "Maven", "RubyGems", "NuGet", "Packagist", "Arch Linux",
)  # fmt: skip

# osv.dev matches these two only against the enumerated versions of a record
# when the query names no release, because ranges of different releases would
# produce false positives.
VERSION_LIST_ONLY = frozenset({"Alpine", "Ubuntu"})

_PYPI_SEPARATORS = re.compile(r"[-_.]+")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def base_of(ecosystem: str) -> str:
    """``Debian:12`` -> ``Debian``."""
    return ecosystem.split(":", 1)[0]


def is_known(ecosystem: str) -> bool:
    return base_of(ecosystem) in KNOWN_ECOSYSTEMS


def match_name(base: str, name: str) -> str:
    """The spelling under which a package is indexed and looked up.

    PyPI names follow PEP 503, NuGet ignores ASCII case, crates.io ignores
    ASCII case and treats ``_`` as ``-``. Every other name is matched exactly.
    """
    if base == "PyPI":
        return _PYPI_SEPARATORS.sub("-", name).lower()
    if base == "NuGet":
        return name.translate(_ASCII_LOWER)
    if base == "crates.io":
        return name.translate(_ASCII_LOWER).replace("_", "-")
    return name


def ubuntu_plain(ecosystem: str) -> str:
    """``Ubuntu:Pro:22.04:LTS`` -> ``Ubuntu:22.04`` (the way osv.dev folds Ubuntu variants)."""
    if ecosystem.startswith("Ubuntu"):
        return ecosystem.replace(":Pro", "").replace(":LTS", "")
    return ecosystem


def query_selects(query: str, affected: str) -> bool:
    """Whether a query for ecosystem ``query`` covers a record's ecosystem ``affected``.

    osv.dev indexes every affected package under its full ecosystem, under the
    name without suffix, and, for Ubuntu, under the name without ``:Pro`` and
    ``:LTS``. A query matches one of these spellings exactly.
    """
    return query in (affected, base_of(affected), ubuntu_plain(affected))
