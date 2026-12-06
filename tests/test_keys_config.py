"""API keys and configuration."""

from __future__ import annotations

import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from advisories.config import ConfigError, load_config, parse_duration, read_initial_key
from advisories.ecosystems import DEFAULT_ECOSYSTEMS
from advisories.keys import KeyError_, KeyStore, digest_of


@pytest.fixture
def keys(tmp_path: Path) -> Iterator[KeyStore]:
    store = KeyStore(tmp_path / "keys.db")
    yield store
    store.close()


def test_key_is_shown_once_and_stored_as_a_digest(keys: KeyStore, tmp_path: Path) -> None:
    token = keys.add("opstend")
    assert token.startswith("adv_")
    assert len(token) >= 40
    assert keys.add("other") != token
    stored = (tmp_path / "keys.db").read_bytes()
    assert token.encode() not in stored
    assert token[4:].encode() not in stored
    assert digest_of(token).encode() in stored
    assert stat.S_IMODE((tmp_path / "keys.db").stat().st_mode) == 0o600
    found = keys.authenticate(token)
    assert found is not None
    assert (found.name, found.scope, found.is_admin) == ("opstend", "read", False)


def test_wrong_keys(keys: KeyStore) -> None:
    token = keys.add("opstend")
    for candidate in (
        "",
        "adv_",
        token[:-1],
        token + "x",
        token.upper(),
        "opstend",
        digest_of(token),
    ):
        assert keys.authenticate(candidate) is None


def test_scopes_and_names(keys: KeyStore) -> None:
    admin = keys.authenticate(keys.add("ops", "admin"))
    assert admin is not None
    assert admin.is_admin
    with pytest.raises(KeyError_, match="exists already"):
        keys.add("ops")
    with pytest.raises(KeyError_, match="scope"):
        keys.add("x", "root")
    for name in ("", "a b", "../x", "x" * 65, "-x"):
        with pytest.raises(KeyError_, match="key name"):
            keys.add(name)


def test_revoke(keys: KeyStore) -> None:
    token = keys.add("reader")
    keys.revoke("reader")
    assert keys.authenticate(token) is None
    listed = {key.name: key for key in keys.list()}
    assert listed["reader"].revoked is not None
    with pytest.raises(KeyError_, match="revoked already"):
        keys.revoke("reader")
    with pytest.raises(KeyError_, match="no key named"):
        keys.revoke("nobody")


def test_last_admin_key_is_protected(keys: KeyStore) -> None:
    first, second = keys.add("first", "admin"), keys.add("second", "admin")
    keys.add("reader")
    keys.revoke("first")
    with pytest.raises(KeyError_, match="last admin key"):
        keys.revoke("second")
    assert keys.authenticate(second) is not None
    assert keys.authenticate(first) is None
    keys.revoke("second", force=True)
    assert keys.authenticate(second) is None


def test_initial_key(keys: KeyStore) -> None:
    supplied = "0123456789abcdef0123456789abcdef0123456789abcdef"
    assert keys.ensure_initial(supplied) is True
    assert keys.ensure_initial(supplied) is False
    found = keys.authenticate(supplied)
    assert found is not None
    assert (found.name, found.scope) == ("initial", "admin")
    rotated = "f" * 48
    assert keys.ensure_initial(rotated) is True
    assert keys.authenticate(supplied) is None
    assert keys.authenticate(rotated) is not None
    with pytest.raises(KeyError_, match="at least 24"):
        keys.ensure_initial("short")
    keys.add("ops", "admin")
    keys.revoke("initial")
    assert keys.ensure_initial(rotated) is True  # supplying it again switches it back on


def test_keys_survive_reopening(tmp_path: Path) -> None:
    store = KeyStore(tmp_path / "keys.db")
    token = store.add("reader")
    store.close()
    again = KeyStore(tmp_path / "keys.db")
    assert again.authenticate(token) is not None
    again.close()
    raw = sqlite3.connect(tmp_path / "keys.db")
    rows = raw.execute("SELECT name, digest FROM keys").fetchall()
    raw.close()
    assert rows == [("reader", digest_of(token))]


# --- configuration ---


def test_defaults() -> None:
    config = load_config(env={})
    assert config.ecosystems == DEFAULT_ECOSYSTEMS
    assert len(config.ecosystems) == 17
    assert config.ecosystems[-1] == "Arch Linux"
    assert (config.host, config.port, config.upstream) == ("127.0.0.1", 8080, False)
    assert (config.repositories, config.repository_cache) == (True, 6 * 3600)
    assert config.data_hosts() == [
        "storage.googleapis.com", "www.cisa.gov", "epss.empiricalsecurity.com",
        "security.archlinux.org", "api.osv.dev", "api.github.com",
    ]  # fmt: skip
    closed = load_config(env={"ADVISORIES_REPOSITORIES": "false"})
    assert closed.data_hosts() == [
        "storage.googleapis.com", "www.cisa.gov", "epss.empiricalsecurity.com",
        "security.archlinux.org",
    ]  # fmt: skip
    assert config.mirror_path == Path("data/mirror.db")
    assert "initial_key=" not in repr(config)


def test_environment(tmp_path: Path) -> None:
    config = load_config(
        env={
            "ADVISORIES_DATA_DIR": str(tmp_path),
            "ADVISORIES_ECOSYSTEMS": "Debian, PyPI,npm",
            "ADVISORIES_PORT": "9000",
            "ADVISORIES_UPSTREAM": "true",
            "ADVISORIES_REFRESH_INTERVAL": "30m",
            "ADVISORIES_RATE_LIMIT_PER_MINUTE": "0",
            "ADVISORIES_INITIAL_KEY": "k" * 48,
            "UNRELATED": "x",
        }
    )
    assert config.ecosystems == ("Debian", "PyPI", "npm")
    assert (config.port, config.upstream, config.refresh_interval) == (9000, True, 1800)
    assert config.data_dir == tmp_path
    assert "api.osv.dev" in config.data_hosts()
    assert read_initial_key(config) == "k" * 48
    assert "kkkk" not in repr(config)


def test_file_then_environment_then_arguments(tmp_path: Path) -> None:
    path = tmp_path / "advisories.toml"
    path.write_text('port = 1111\nhost = "0.0.0.0"\necosystems = ["Go", "Maven"]\n')
    config = load_config(env={"ADVISORIES_CONFIG": str(path), "ADVISORIES_PORT": "2222"})
    assert (config.host, config.port, config.ecosystems) == ("0.0.0.0", 2222, ("Go", "Maven"))
    assert load_config(env={}, file=path, port=3333).port == 3333


def test_initial_key_file(tmp_path: Path) -> None:
    secret = tmp_path / "key"
    secret.write_text("s" * 48 + "\n")
    config = load_config(env={"ADVISORIES_INITIAL_KEY_FILE": str(secret)})
    assert read_initial_key(config) == "s" * 48
    assert read_initial_key(load_config(env={})) is None
    missing = load_config(env={"ADVISORIES_INITIAL_KEY_FILE": str(tmp_path / "none")})
    with pytest.raises(ConfigError):
        read_initial_key(missing)


@pytest.mark.parametrize(
    "env",
    [
        {"ADVISORIES_ECOSYSTEMS": ""},
        {"ADVISORIES_ECOSYSTEMS": "Debian,Nope"},
        {"ADVISORIES_ECOSYSTEMS": "Hex"},
        {"ADVISORIES_PORT": "0"},
        {"ADVISORIES_PORT": "http"},
        {"ADVISORIES_OSV_BASE_URL": "ftp://example.org/osv"},
        {"ADVISORIES_KEV_URL": "/etc/passwd"},
        {"ADVISORIES_TLS_CERT_FILE": "/tmp/cert.pem"},
        {"ADVISORIES_LOG_LEVEL": "chatty"},
        {"ADVISORIES_UPSTREAM": "maybe"},
        {"ADVISORIES_REFRESH_INTERVAL": "soon"},
        {"ADVISORIES_MAX_BODY_BYTES": "0"},
        {"ADVISORIES_INITIAL_KEY": "a" * 48, "ADVISORIES_INITIAL_KEY_FILE": "/run/secrets/key"},
    ],
)
def test_invalid_settings(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        load_config(env=env)


def test_invalid_file(tmp_path: Path) -> None:
    path = tmp_path / "advisories.toml"
    path.write_text("prot = 8080\n")
    with pytest.raises(ConfigError, match="unknown setting"):
        load_config(env={}, file=path)
    path.write_text("port = [")
    with pytest.raises(ConfigError):
        load_config(env={}, file=path)
    with pytest.raises(ConfigError):
        load_config(env={}, file=tmp_path / "missing.toml")


def test_durations() -> None:
    assert [parse_duration(text) for text in ("90", "90s", "30m", "6h", "7d", 45)] == [
        90, 90, 1800, 21600, 604800, 45,
    ]  # fmt: skip
    for text in ("", "h", "-5m", "1.5h", "5 minutes"):
        with pytest.raises(ConfigError):
            parse_duration(text)
