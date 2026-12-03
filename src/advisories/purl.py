"""Package URLs: from a purl to the OSV ecosystem, package name and version to look up.

Language ecosystems map the way osv.dev maps them. For distribution packages
the ``distro`` qualifier that SBOM tools (Trivy, Syft) write is used to pick
the OSV ecosystem of the release, and the source package is used where OSV
files records under source package names (Debian, Ubuntu, Alpine, SUSE,
openSUSE).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from packageurl import PackageURL

from advisories.engine import PackageQuery

# The OSV ecosystems that exist in the mirror for a base name ("Ubuntu" ->
# ("Ubuntu:22.04:LTS", ...)); empty when that ecosystem has no data.
type EcosystemLister = Callable[[str], tuple[str, ...]]

_SIMPLE = {
    "bitnami": "Bitnami",
    "cargo": "crates.io",
    "conan": "ConanCenter",
    "cran": "CRAN",
    "gem": "RubyGems",
    "hackage": "Hackage",
    "julia": "Julia",
    "nuget": "NuGet",
    "opam": "opam",
    "pub": "Pub",
    "pypi": "PyPI",
}
_SLASH = {"composer": "Packagist", "hex": "Hex", "npm": "npm", "swift": "SwiftURL"}
_APK = {
    "alpaquita": "Alpaquita",
    "alpine": "Alpine",
    "bellsoft-hardened-containers": "BellSoft Hardened Containers",
    "chainguard": "Chainguard",
    "minimos": "MinimOS",
    "wolfi": "Wolfi",
}
_RPM = {
    "alma": "AlmaLinux",
    "almalinux": "AlmaLinux",
    "azure-linux": "Azure Linux",
    "azurelinux": "Azure Linux",
    "mageia": "Mageia",
    "openeuler": "openEuler",
    "opensuse": "openSUSE",
    "opensuse-leap": "openSUSE",
    "opensuse-tumbleweed": "openSUSE",
    "redhat": "Red Hat",
    "rhel": "Red Hat",
    "rocky": "Rocky Linux",
    "rocky-linux": "Rocky Linux",
    "sled": "SUSE",
    "slem": "SUSE",
    "sles": "SUSE",
    "suse": "SUSE",
}
# Ecosystems whose records name source packages, not the binary packages built from them.
SOURCE_KEYED = frozenset({"Debian", "Ubuntu", "Alpine", "SUSE", "openSUSE"})
_DEBIAN_CODENAMES = {
    "buzz": "1.1", "rex": "1.2", "bo": "1.3", "hamm": "2", "slink": "2.1", "potato": "2.2",
    "woody": "3", "sarge": "3.1", "etch": "4", "lenny": "5", "squeeze": "6", "wheezy": "7",
    "jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12",
    "trixie": "13", "forky": "14", "duke": "15",
}  # fmt: skip
_VERSION = re.compile(r"(\d+)(?:\.(\d+))?")
_SOURCE_RPM = re.compile(r"(?P<name>.+)-(?P<version>[^-]+-[^-]+)\.(?:no)?src\.rpm\Z")


class InvalidPurl(ValueError):
    """The string is not a package URL."""


class UnmappedPurl(Exception):
    """The purl is valid, but no OSV ecosystem corresponds to it."""

    def __init__(self, label: str) -> None:
        super().__init__(label)
        self.label = label


@dataclass(frozen=True)
class OsHint:
    """The operating system an SBOM declares, used when a purl has no ``distro``."""

    name: str
    version: str


@dataclass(frozen=True)
class Resolved:
    query: PackageQuery
    # The package as the purl names it (the binary package for distributions).
    name: str
    version: str | None

    @property
    def ecosystem(self) -> str:
        return self.query.ecosystem


def _join(namespace: str | None, name: str, separator: str) -> str:
    return f"{namespace}{separator}{name}" if namespace else name


def _release(distro: str, *prefixes: str) -> tuple[str, re.Match[str] | None]:
    """The part of a distro qualifier after the distribution's name, and its version."""
    text = distro.strip().lower()
    for prefix in sorted(prefixes, key=len, reverse=True):
        if text.startswith(prefix):
            text = text[len(prefix) :].lstrip("-. ")
            break
    return text, _VERSION.match(text)


def _first_existing(candidates: list[str], existing: tuple[str, ...]) -> str:
    for candidate in candidates:
        if candidate in existing:
            return candidate
    return candidates[0]


def _debian(distro: str, existing: tuple[str, ...]) -> str:
    text, match = _release(distro, "debian")
    codename = text.split("/")[0]
    if codename in _DEBIAN_CODENAMES:
        match = _VERSION.match(_DEBIAN_CODENAMES[codename])
    if match is None:
        return "Debian"
    major, minor = match.group(1), match.group(2)
    candidates = [f"Debian:{major}", f"Debian:{major}.0"]
    if minor is not None and int(major) < 7:
        # Up to Debian 6 the minor number was part of the release.
        candidates.insert(0, f"Debian:{major}.{minor}")
    return _first_existing(candidates, existing)


def _ubuntu(distro: str, existing: tuple[str, ...]) -> str:
    _, match = _release(distro, "ubuntu")
    if match is None or match.group(2) is None:
        return "Ubuntu"
    year, month = match.group(1), match.group(2)
    plain, lts = f"Ubuntu:{year}.{month}", f"Ubuntu:{year}.{month}:LTS"
    if lts in existing:
        return lts
    if plain in existing:
        return plain
    # Without data to look at: long-term releases are the April ones of even years.
    return lts if month == "04" and int(year) % 2 == 0 else plain


def _alpine(distro: str) -> str:
    _, match = _release(distro, "alpine", "v")
    if match is None or match.group(2) is None:
        return "Alpine"
    return f"Alpine:v{match.group(1)}.{match.group(2)}"


def _major(base: str, distro: str, *prefixes: str) -> str:
    _, match = _release(distro, *prefixes)
    return base if match is None else f"{base}:{match.group(1)}"


def _red_hat(distro: str, existing: tuple[str, ...]) -> tuple[str, tuple[str, ...] | None]:
    _, match = _release(distro, "redhat", "rhel", "red hat enterprise linux")
    if match is None:
        return "Red Hat", None
    label = f"Red Hat:enterprise_linux:{match.group(1)}"
    # A release is spread over repositories ("9::appstream") and, from 10 on,
    # over minor releases ("10.1"); all of them belong to the host.
    pattern = re.compile(re.escape(label) + r"(\.\d+)?(::[^:]+)?\Z")
    return label, tuple(e for e in existing if pattern.match(e))


def _suse(distro: str, existing: tuple[str, ...]) -> tuple[str, tuple[str, ...] | None]:
    text = distro.strip().lower()
    micro = "micro" in text or text.startswith("slem")
    _, match = _release(
        distro, "sles", "sled", "slem", "sle-micro", "suse linux enterprise server",
        "suse linux enterprise micro", "suse",
    )  # fmt: skip
    if match is None:
        return "SUSE", None
    major, minor = match.group(1), match.group(2)
    if micro:
        version = f"{major}.{minor or '0'}"
        family = "Linux Micro" if int(major) >= 6 else "Linux Enterprise Micro"
        label = f"SUSE:{family} {version}"
        return label, tuple(e for e in existing if e == label)
    if int(major) >= 16:
        version = f"{major}.{minor or '0'}"
    else:
        version = f"{major} SP{minor}" if minor not in (None, "0") else major
    label = f"SUSE:Linux Enterprise Server {version}"
    # A SUSE release consists of products and modules that each have their own
    # OSV ecosystem ("SUSE:Linux Enterprise Module for Basesystem 15 SP5").
    selected = tuple(e for e in existing if e.endswith(" " + version) and "Micro" not in e)
    return label, selected


def _opensuse(distro: str, existing: tuple[str, ...]) -> tuple[str, tuple[str, ...] | None]:
    text = distro.strip().lower()
    if "tumbleweed" in text:
        return "openSUSE:Tumbleweed", None
    _, match = _release(distro, "opensuse-leap-micro", "opensuse-leap", "opensuse.leap", "opensuse")
    if match is None or match.group(2) is None:
        return "openSUSE", None
    version = f"{match.group(1)}.{match.group(2)}"
    if "micro" in text:
        return f"openSUSE:Leap Micro {version}", None
    label = f"openSUSE:Leap {version}"
    return label, tuple(e for e in existing if e in (label, label + " NonFree")) or None


def source_rpm(file_name: str) -> tuple[str, str] | None:
    """Name and version-release from the file name of a source rpm."""
    match = _SOURCE_RPM.match(file_name)
    return (match.group("name"), match.group("version")) if match else None


def _upstream(base: str, value: str) -> tuple[str | None, str | None]:
    """Source package name and version from the ``upstream`` qualifier Syft writes."""
    if not value:
        return None, None
    if base in ("SUSE", "openSUSE"):
        return source_rpm(value) or (None, None)
    name, _, version = value.partition("@")
    return name or None, version or None


def resolve_purl(
    text: str,
    existing: EcosystemLister,
    *,
    source_name: str | None = None,
    source_version: str | None = None,
    os_hint: OsHint | None = None,
    version: str | None = None,
) -> Resolved:
    """Turn a purl into the query to run. Raises ``InvalidPurl`` or ``UnmappedPurl``.

    ``source_name`` and ``source_version`` are what an SBOM says about the
    source package of a distribution package; ``version`` is a version given
    next to a purl that has none.
    """
    try:
        purl = PackageURL.from_string(text)
    except ValueError as error:
        raise InvalidPurl(str(error)) from error
    kind, namespace, name = purl.type, purl.namespace, purl.name
    qualifiers = purl.qualifiers if isinstance(purl.qualifiers, dict) else {}
    own_version = purl.version or version or None
    if kind in _SIMPLE:
        return Resolved(PackageQuery(_SIMPLE[kind], name, own_version), name, own_version)
    if kind in _SLASH:
        full = _join(namespace, name, "/")
        return Resolved(PackageQuery(_SLASH[kind], full, own_version), full, own_version)
    if kind in ("maven", "gradle"):
        full = _join(namespace, name, ":")
        return Resolved(PackageQuery("Maven", full, own_version), full, own_version)
    if kind == "golang":
        full = _join(namespace, name, "/")
        if purl.subpath:
            full = f"{full}/{purl.subpath}"
        return Resolved(PackageQuery("Go", full, own_version), full, own_version)
    if kind == "deb":
        base = {"debian": "Debian", "ubuntu": "Ubuntu"}.get((namespace or "").lower())
    elif kind == "apk":
        base = _APK.get((namespace or "").lower())
    elif kind == "rpm":
        base = _RPM.get((namespace or "").lower())
    else:
        raise UnmappedPurl(f"unmapped:{kind}")
    if base is None:
        raise UnmappedPurl(f"unmapped:{kind}/{namespace}" if namespace else f"unmapped:{kind}")

    epoch = qualifiers.get("epoch", "")
    if own_version and epoch not in ("", "0") and ":" not in own_version:
        own_version = f"{epoch}:{own_version}"
    distro = qualifiers.get("distro", "")
    if not distro and os_hint is not None:
        distro = f"{os_hint.name}-{os_hint.version}"
    known = existing(base)
    expanded: tuple[str, ...] | None = None
    if base == "Debian":
        ecosystem = _debian(distro, known) if distro else base
    elif base == "Ubuntu":
        ecosystem = _ubuntu(distro, known) if distro else base
    elif base == "Alpine":
        ecosystem = _alpine(distro) if distro else base
    elif base == "Rocky Linux":
        ecosystem = _major(base, distro, "rocky-linux", "rocky") if distro else base
    elif base == "AlmaLinux":
        ecosystem = _major(base, distro, "almalinux", "alma") if distro else base
    elif base == "Red Hat":
        ecosystem, expanded = _red_hat(distro, known) if distro else (base, None)
    elif base == "SUSE":
        ecosystem, expanded = _suse(distro, known) if distro else (base, None)
    elif base == "openSUSE":
        ecosystem, expanded = _opensuse(distro, known) if distro else (base, None)
    else:
        ecosystem = base

    lookup_name, lookup_version = name, own_version
    if base in SOURCE_KEYED:
        from_qualifier = _upstream(base, qualifiers.get("upstream", ""))
        lookup_name = source_name or from_qualifier[0] or name
        lookup_version = source_version or from_qualifier[1] or own_version
        if (
            kind == "rpm"
            and lookup_version
            and epoch not in ("", "0")
            and ":" not in lookup_version
        ):
            lookup_version = f"{epoch}:{lookup_version}"
    query = PackageQuery(ecosystem, lookup_name, lookup_version, expanded)
    return Resolved(query, name, own_version)
