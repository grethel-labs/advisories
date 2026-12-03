"""The ``advisories`` command."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from advisories import __version__
from advisories.cli import main
from advisories.keys import KeyStore
from helpers import build_mirror


def run(capsys: pytest.CaptureFixture[str], data: Path, *arguments: str) -> tuple[int, str, str]:
    code = main(["--data-dir", str(data), *arguments])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.fixture
def data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("ADVISORIES_CONFIG", "ADVISORIES_DATA_DIR", "ADVISORIES_ECOSYSTEMS"):
        monkeypatch.delenv(name, raising=False)
    build_mirror(tmp_path).close()
    return tmp_path


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out.strip() == f"advisories {__version__}"


def test_key_add_prints_the_key_once(capsys: pytest.CaptureFixture[str], data: Path) -> None:
    code, out, err = run(capsys, data, "key", "add", "opstend", "--scope", "admin")
    assert code == 0
    token = out.strip()
    assert token.startswith("adv_")
    assert "cannot be shown again" in err
    assert token not in err
    store = KeyStore(data / "keys.db")
    found = store.authenticate(token)
    store.close()
    assert found is not None
    assert (found.name, found.scope) == ("opstend", "admin")


def test_key_list_shows_no_keys(capsys: pytest.CaptureFixture[str], data: Path) -> None:
    _, token, _ = run(capsys, data, "key", "add", "reader")
    run(capsys, data, "key", "add", "ops", "--scope", "admin")
    run(capsys, data, "key", "revoke", "reader")
    code, out, _ = run(capsys, data, "key", "list")
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split() == ["name", "scope", "created", "state"]
    assert lines[1].split()[:2] == ["ops", "admin"]
    assert lines[1].split()[-1] == "active"
    assert "revoked" in lines[2]
    assert token.strip() not in out
    assert "adv_" not in out


def test_key_revoke_protects_the_last_admin_key(
    capsys: pytest.CaptureFixture[str], data: Path
) -> None:
    run(capsys, data, "key", "add", "ops", "--scope", "admin")
    code, _, err = run(capsys, data, "key", "revoke", "ops")
    assert code == 2
    assert "last admin key" in err
    assert "--force" in err
    assert run(capsys, data, "key", "revoke", "ops", "--force")[0] == 0
    code, _, err = run(capsys, data, "key", "add", "ops")
    assert code == 2
    assert "exists already" in err
    assert run(capsys, data, "key", "revoke", "nobody")[0] == 2


def test_status(capsys: pytest.CaptureFixture[str], data: Path) -> None:
    code, out, _ = run(capsys, data, "status")
    assert code == 0
    rows = {line.split("  ")[0].strip(): line for line in out.splitlines()}
    assert "Debian" in rows
    assert "min ago" in rows["Debian"]
    assert "data of 2026-12-02" in rows["epss"]
    code, out, _ = run(capsys, data, "status", "--json")
    document = json.loads(out)
    assert {entry["name"] for entry in document["feeds"]} == {"kev", "epss"}
    assert all(entry["loaded"] for entry in document["ecosystems"])


def test_status_without_a_mirror(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, _, err = run(capsys, tmp_path / "empty", "status")
    assert code == 2
    assert "does not exist" in err


def test_query(capsys: pytest.CaptureFixture[str], data: Path) -> None:
    code, out, err = run(capsys, data, "query", "npm", "@scope/widget", "1.2.0")
    assert code == 0
    assert out.split() == ["GHSA-0000-test-0008", "critical", "9.3", "KEV", "fixed", "in", "1.4.2"]
    assert "1 finding(s) for @scope/widget 1.2.0 in npm" in err
    code, out, _ = run(capsys, data, "query", "--purl", "pkg:pypi/jinja2@3.1.4", "--json")
    assert code == 0
    assert len(json.loads(out)["findings"]) == 6
    code, out, _ = run(capsys, data, "query", "PyPI", "jinja2")
    assert len(out.split()) == 6
    code, out, err = run(capsys, data, "query", "npm", "left-pad", "1.0.0")
    assert (code, out) == (0, "")
    assert "0 finding(s)" in err


def test_query_that_cannot_be_answered(capsys: pytest.CaptureFixture[str], data: Path) -> None:
    code, _, err = run(capsys, data, "query", "Hex", "phoenix", "1.0.0")
    assert code == 1
    assert "findings unknown" in err
    assert run(capsys, data, "query", "--purl", "pkg:generic/x@1")[0] == 1
    assert run(capsys, data, "query", "--purl", "nonsense")[0] == 1
    assert run(capsys, data, "query", "npm")[0] == 2
    assert run(capsys, data, "query", "npm", "x", "1", "--purl", "pkg:npm/x@1")[0] == 2


def test_refresh_of_an_ecosystem_that_is_not_configured(
    capsys: pytest.CaptureFixture[str], data: Path
) -> None:
    code, _, err = run(capsys, data, "refresh", "--ecosystem", "Hex")
    assert code == 2
    assert "not a configured ecosystem" in err


def test_bundle_import_of_a_file_that_is_no_bundle(
    capsys: pytest.CaptureFixture[str], data: Path, tmp_path: Path
) -> None:
    junk = tmp_path / "junk.bundle"
    junk.write_bytes(b"junk")
    code, _, err = run(capsys, data, "bundle", "import", str(junk))
    assert code == 1
    assert err.startswith("bundle: ")


def test_configuration_errors_are_reported(
    capsys: pytest.CaptureFixture[str], data: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ADVISORIES_ECOSYSTEMS", "Nope")
    code, _, err = run(capsys, data, "status")
    assert code == 2
    assert "not an OSV ecosystem name" in err


def test_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    for arguments in ([], ["key"], ["key", "add"], ["nonsense"], ["bundle", "export"]):
        with pytest.raises(SystemExit) as stopped:
            main(arguments)
        assert stopped.value.code == 2
    capsys.readouterr()
