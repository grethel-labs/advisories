"""Range evaluation: which versions an OSV ``affected`` entry covers."""

from __future__ import annotations

from typing import Any

import pytest

from advisories.index import build_group, decode_group, entry_from_affected, match_group
from advisories.versions import ordering_for


def affected(*ranges: list[dict[str, str]], versions: list[str] | None = None,
             kind: str = "ECOSYSTEM") -> dict[str, Any]:  # fmt: skip
    entry: dict[str, Any] = {"ranges": [{"type": kind, "events": events} for events in ranges]}
    if versions is not None:
        entry["versions"] = versions
    return entry


def matches(ecosystem: str, entry: dict[str, Any], version: str | None, **options: bool) -> bool:
    ordering = ordering_for(ecosystem)
    assert ordering is not None
    blob = build_group(ordering, [entry_from_affected("X-1", entry)])
    return bool(match_group(ordering, blob, version, **options))


def fixed(ecosystem: str, entry: dict[str, Any], version: str) -> list[str]:
    ordering = ordering_for(ecosystem)
    assert ordering is not None
    blob = build_group(ordering, [entry_from_affected("X-1", entry)])
    found = match_group(ordering, blob, version)
    return list(found[0].fixed) if found else []


SIMPLE = affected([{"introduced": "1.0.0"}, {"fixed": "1.4.2"}], kind="SEMVER")


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("0.9.9", False), ("1.0.0", True), ("1.0.0-rc.1", False), ("1.4.1", True),
        ("1.4.2-beta", True), ("1.4.2", False), ("1.4.2+build", False), ("2.0.0", False),
    ],
)  # fmt: skip
def test_introduced_and_fixed(version: str, expected: bool) -> None:
    assert matches("npm", SIMPLE, version) is expected


def test_introduced_zero_covers_everything_below_the_fix() -> None:
    entry = affected([{"introduced": "0"}, {"fixed": "2.0"}])
    assert matches("PyPI", entry, "0.0.1")
    assert matches("PyPI", entry, "0")
    assert matches("PyPI", entry, "2.0rc1")
    assert not matches("PyPI", entry, "2.0")
    assert not matches("PyPI", entry, "2.0.0")


def test_no_fix_means_still_affected() -> None:
    entry = affected([{"introduced": "1.2.0"}])
    assert matches("Go", entry, "v99.0.0")
    assert not matches("Go", entry, "v1.1.9")


def test_last_affected_is_inclusive() -> None:
    entry = affected([{"introduced": "2.0.0"}, {"last_affected": "2.1.0"}], kind="SEMVER")
    assert matches("npm", entry, "2.1.0")
    assert matches("npm", entry, "2.0.5")
    assert not matches("npm", entry, "2.1.1")
    assert not matches("npm", entry, "1.9.9")


def test_limit_ends_a_range_like_a_fix() -> None:
    entry = affected([{"introduced": "1.0.0"}, {"limit": "2.0.0"}], kind="SEMVER")
    assert matches("crates.io", entry, "1.9.9")
    assert not matches("crates.io", entry, "2.0.0")


def test_several_introduced_and_fixed_events_in_one_range() -> None:
    entry = affected(
        [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.0"}],
        kind="SEMVER",
    )
    results = {v: matches("npm", entry, v) for v in ("0.5.0", "1.1.0", "1.2.0", "1.5.0", "2.0.0",
                                                     "2.2.9", "2.3.0")}  # fmt: skip
    assert results == {
        "0.5.0": False, "1.1.0": True, "1.2.0": False, "1.5.0": False, "2.0.0": True,
        "2.2.9": True, "2.3.0": False,
    }  # fmt: skip
    assert fixed("npm", entry, "1.1.0") == ["1.2.0"]
    assert fixed("npm", entry, "2.1.0") == ["2.3.0"]


def test_events_are_evaluated_in_version_order_not_in_file_order() -> None:
    entry = affected([{"fixed": "1.4.2"}, {"introduced": "1.0.0"}], kind="SEMVER")
    assert matches("npm", entry, "1.2.0")
    assert not matches("npm", entry, "1.4.2")


def test_several_ranges_any_one_is_enough() -> None:
    entry = affected(
        [{"introduced": "0"}, {"fixed": "1.0.5"}], [{"introduced": "2.0.0"}, {"fixed": "2.0.3"}]
    )
    assert matches("Maven", entry, "1.0.4")
    assert matches("Maven", entry, "2.0.2")
    assert not matches("Maven", entry, "1.5")
    assert fixed("Maven", entry, "2.0.2") == ["2.0.3"]


def test_listed_versions_match_without_a_range() -> None:
    entry = {"versions": ["1.0", "1.1", "3.0b1"]}
    assert matches("PyPI", entry, "1.1")
    assert matches("PyPI", entry, "1.1.0")  # equal under the ordering of the ecosystem
    assert matches("PyPI", entry, "3.0.beta1")
    assert not matches("PyPI", entry, "1.2")


def test_listed_version_matches_outside_the_range() -> None:
    entry = affected([{"introduced": "2.0"}, {"fixed": "2.5"}], versions=["1.0"])
    assert matches("PyPI", entry, "1.0")
    assert not matches("PyPI", entry, "1.5")


def test_git_ranges_are_ignored() -> None:
    entry = affected([{"introduced": "0"}, {"fixed": "abc123"}], kind="GIT")
    assert not matches("PyPI", entry, "1.0")


def test_without_a_version_every_entry_matches() -> None:
    assert matches("npm", SIMPLE, None)


def test_distribution_versions() -> None:
    debian = affected([{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}])
    assert matches("Debian", debian, "3.0.11-1~deb12u2")
    assert matches("Debian", debian, "3.0.13-1~deb12u1~bpo1")
    assert not matches("Debian", debian, "3.0.13-1~deb12u1")
    assert not matches("Debian", debian, "1:1.0")
    rpm = affected([{"introduced": "0"}, {"fixed": "1:3.0.7-27.el9"}])
    assert matches("Red Hat", rpm, "1:3.0.7-25.el9_3")
    assert matches("Red Hat", rpm, "3.5.0-1.el9")  # no epoch sorts below epoch 1
    assert not matches("Red Hat", rpm, "1:3.0.7-27.el9_4")
    alpine = affected([{"introduced": "0"}, {"fixed": "1.2.5-r1"}])
    assert matches("Alpine", alpine, "1.2.5-r0")
    assert matches("Alpine", alpine, "1.2.5_rc1-r9")
    assert not matches("Alpine", alpine, "1.2.5-r1")


def test_bare_alpine_and_ubuntu_queries_use_listed_versions_only() -> None:
    entry = affected([{"introduced": "0"}, {"fixed": "1.2.5-r1"}], versions=["1.2.4-r0"])
    assert matches("Alpine", entry, "1.2.5-r0")
    assert not matches("Alpine", entry, "1.2.5-r0", version_list_only=True)
    assert matches("Alpine", entry, "1.2.4-r0", version_list_only=True)


def test_version_that_cannot_be_parsed_matches_listed_versions_as_text() -> None:
    # "#" makes a Packagist version unreadable. api.osv.dev then compares the
    # numbers and pre-release words of the version with the listed versions
    # and ignores ranges.
    entry = affected([{"introduced": "0"}, {"fixed": "2.0"}], versions=["release-1.0", "v1.1"])
    assert matches("Packagist", entry, "release-1.0#weird")
    assert matches("Packagist", entry, "1.1#x")
    assert not matches("Packagist", entry, "1.5#x")


def test_range_with_an_unparseable_event_does_not_break_the_group() -> None:
    ordering = ordering_for("Packagist")
    assert ordering is not None
    bad = entry_from_affected("BAD-1", affected([{"introduced": "0"}, {"fixed": "1.0#x"}]))
    good = entry_from_affected("GOOD-1", affected([{"introduced": "0"}, {"fixed": "2.0"}]))
    blob = build_group(ordering, [bad, good])
    assert "GOOD-1" in [match.vuln_id for match in match_group(ordering, blob, "1.5")]


def test_fixed_versions_are_those_above_the_queried_one() -> None:
    entry = affected(
        [{"introduced": "0"}, {"fixed": "1.0.5"}], [{"introduced": "0"}, {"fixed": "2.0.3"}]
    )
    assert fixed("Maven", entry, "1.0.4") == ["1.0.5", "2.0.3"]
    assert fixed("Maven", entry, "1.5") == ["2.0.3"]
    assert fixed("Maven", affected([{"introduced": "0"}]), "1.0") == []


def test_group_survives_encoding() -> None:
    ordering = ordering_for("Debian")
    assert ordering is not None
    first = entry_from_affected(
        "A-1", affected([{"introduced": "0"}, {"fixed": "1.2-3"}], versions=["1.0-1", "1.1-1"])
    )
    second = entry_from_affected("B-2", affected([{"introduced": "1:0.5"}]))
    decoded = decode_group(build_group(ordering, [first, second]))
    assert [entry.vuln_id for entry in decoded] == ["A-1", "B-2"]
    assert sorted(decoded[0].versions) == ["1.0-1", "1.1-1"]
    assert decoded[0].ranges == first.ranges
    assert decoded[1].ranges == second.ranges
    again = build_group(ordering, decoded)
    assert [m.vuln_id for m in match_group(ordering, again, "1.1-1")] == ["A-1"]
    assert [m.vuln_id for m in match_group(ordering, again, "1:1.0")] == ["B-2"]


def test_many_entries_in_one_group() -> None:
    ordering = ordering_for("npm")
    assert ordering is not None
    entries = [
        entry_from_affected(
            f"X-{n}", affected([{"introduced": f"{n}.0.0"}, {"fixed": f"{n}.5.0"}], kind="SEMVER")
        )
        for n in range(200)
    ]
    blob = build_group(ordering, entries)
    assert [m.vuln_id for m in match_group(ordering, blob, "57.4.9")] == ["X-57"]
    assert match_group(ordering, blob, "57.5.0") == []
