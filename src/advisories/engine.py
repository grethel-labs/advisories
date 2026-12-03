"""Answering "which records affect this package" from the mirror."""

from __future__ import annotations

from dataclasses import dataclass

from advisories.ecosystems import VERSION_LIST_ONLY, base_of, is_known, match_name
from advisories.index import match_group
from advisories.store import Source, View
from advisories.versions import ordering_for


@dataclass(frozen=True)
class PackageQuery:
    """A package to look up.

    ``ecosystem`` is an OSV ecosystem name and is matched the way osv.dev
    matches it. ``expanded`` replaces that rule with an explicit list of OSV
    ecosystems; it is set when a distribution release maps to several of them
    (the repositories of a Red Hat release, the modules of a SUSE release).
    """

    ecosystem: str
    name: str
    version: str | None = None
    expanded: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Hit:
    vuln_id: str
    fixed: tuple[str, ...]


class Unanswerable(Exception):
    """The mirror cannot answer for this ecosystem."""

    def __init__(self, ecosystem: str, reason: str) -> None:
        super().__init__(f"{ecosystem}: {reason}")
        self.ecosystem = ecosystem
        self.reason = reason


class UnknownEcosystem(Unanswerable):
    """The name is not an OSV ecosystem at all."""

    def __init__(self, ecosystem: str) -> None:
        super().__init__(ecosystem, "not an OSV ecosystem name")


class NotMirrored(Unanswerable):
    def __init__(self, ecosystem: str) -> None:
        super().__init__(ecosystem, "ecosystem is not mirrored")


class NotLoaded(Unanswerable):
    def __init__(self, ecosystem: str) -> None:
        super().__init__(ecosystem, "ecosystem is mirrored but has no data yet")


def source_for(view: View, ecosystem: str) -> Source:
    """The mirrored source that answers for an ecosystem, or the reason there is none."""
    if not is_known(ecosystem):
        raise UnknownEcosystem(ecosystem)
    source = view.sources.get(base_of(ecosystem))
    if source is None:
        raise NotMirrored(ecosystem)
    if not source.loaded:
        raise NotLoaded(ecosystem)
    return source


def match_package(view: View, query: PackageQuery) -> list[Hit]:
    """Records that affect the package, ordered by id. Raises ``Unanswerable``."""
    source = source_for(view, query.ecosystem)
    ordering = ordering_for(source.name)
    assert ordering is not None  # only ecosystems with an ordering are mirrored
    name = match_name(source.name, query.name)
    if query.expanded is not None:
        groups = view.groups_in(source, name, query.expanded)
        list_only = False
    else:
        groups = view.groups(source, name, query.ecosystem)
        list_only = query.ecosystem in VERSION_LIST_ONLY
    fixed: dict[str, list[str]] = {}
    for _ecosystem, blob in groups:
        for match in match_group(ordering, blob, query.version, version_list_only=list_only):
            known = fixed.setdefault(match.vuln_id, [])
            known.extend(version for version in match.fixed if version not in known)
    return [Hit(vuln_id, tuple(fixed[vuln_id])) for vuln_id in sorted(fixed)]
