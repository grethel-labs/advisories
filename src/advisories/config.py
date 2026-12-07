"""Configuration: defaults, an optional TOML file, then environment variables."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from advisories.ecosystems import (
    ARCH_LINUX,
    DEFAULT_ECOSYSTEMS,
    KNOWN_ECOSYSTEMS,
    SUPPORTED_ECOSYSTEMS,
)
from advisories.tls import TlsError, check_name

ENV_PREFIX = "ADVISORIES_"
_DURATION = re.compile(r"(\d+)\s*([smhd]?)\Z")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


class ConfigError(ValueError):
    """The configuration is not usable."""


@dataclass(frozen=True)
class Config:
    # Where the mirror, the keys and temporary files live. The only writable place.
    data_dir: Path = Path("data")
    host: str = "127.0.0.1"
    port: int = 8080
    # OSV ecosystems to mirror (names without suffix).
    ecosystems: tuple[str, ...] = DEFAULT_ECOSYSTEMS
    # Seconds between refreshes while serving; 0 switches the schedule off.
    refresh_interval: int = 6 * 3600
    # Seconds after which an ecosystem is loaded from its full archive again.
    full_reload_interval: int = 7 * 86400
    # More changed records than this turn an incremental update into a full load.
    incremental_max_records: int = 5000
    osv_base_url: str = "https://storage.googleapis.com/osv-vulnerabilities"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    epss_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    # The Arch Linux security tracker, for the ecosystem "Arch Linux" (advisories.arch).
    arch_tracker_url: str = "https://security.archlinux.org/issues/all.json"
    # Forward queries for ecosystems that are not mirrored to the OSV API.
    upstream: bool = False
    upstream_url: str = "https://api.osv.dev"
    # Answer questions about source repositories: OSV's records of a git repository at
    # a tag (ecosystem GIT) from upstream_url, and the security advisories GitHub
    # publishes for a repository, each kept for repository_cache seconds.
    repositories: bool = True
    github_api_url: str = "https://api.github.com"
    repository_cache: int = 6 * 3600
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    # Serve HTTPS with an authority and a certificate the service makes in data_dir/tls.
    tls_auto: bool = False
    # Addresses and names clients use; they go into that certificate.
    tls_names: tuple[str, ...] = ()
    # A key installed at start, for unattended set-up. Prefer the file form.
    initial_key: str | None = field(default=None, repr=False)
    initial_key_file: Path | None = None
    max_body_bytes: int = 16 * 1024 * 1024
    max_batch_queries: int = 1000
    max_report_packages: int = 20000
    # Reports built at the same time; more wait for a free place (memory grows with findings).
    max_concurrent_reports: int = 2
    # Requests per minute and key; 0 switches the limit off.
    rate_limit_per_minute: int = 600
    http_timeout: int = 60
    max_download_bytes: int = 8 * 1024 * 1024 * 1024
    log_level: str = "info"
    log_format: str = "json"

    @property
    def mirror_path(self) -> Path:
        return self.data_dir / "mirror.db"

    @property
    def keys_path(self) -> Path:
        return self.data_dir / "keys.db"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "tmp"

    @property
    def tls_dir(self) -> Path:
        return self.data_dir / "tls"

    @property
    def tls_mode(self) -> str:
        """``auto`` (own authority), ``files`` (certificate given) or ``off`` (plain HTTP)."""
        if self.tls_auto:
            return "auto"
        return "files" if self.tls_cert_file else "off"

    def data_hosts(self) -> list[str]:
        """Every host this configuration makes the service connect to."""
        urls = [self.osv_base_url, self.kev_url, self.epss_url]
        if ARCH_LINUX in self.ecosystems:
            urls.append(self.arch_tracker_url)
        if self.upstream or self.repositories:
            urls.append(self.upstream_url)
        if self.repositories:
            urls.append(self.github_api_url)
        hosts: list[str] = []
        for url in urls:
            host = urlsplit(url).hostname
            if host and host not in hosts:
                hosts.append(host)
        return hosts


def parse_duration(value: str | int) -> int:
    """``3600``, ``"90s"``, ``"30m"``, ``"6h"`` or ``"7d"`` as seconds."""
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 0:
            raise ConfigError(f"negative duration: {value}")
        return value
    match = _DURATION.match(str(value).strip().lower())
    if match is None:
        raise ConfigError(f"not a duration: {value!r} (use for example 90s, 30m, 6h or 7d)")
    return int(match.group(1)) * _UNITS[match.group(2)]


def _parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ConfigError(f"not a boolean: {value!r}")


def _parse_list(value: Any) -> tuple[str, ...]:
    items = value if isinstance(value, (list, tuple)) else str(value).split(",")
    return tuple(item.strip() for item in items if str(item).strip())


def _convert(name: str, kind: str, value: Any) -> Any:
    try:
        if name in ("refresh_interval", "full_reload_interval", "repository_cache"):
            return parse_duration(value)
        if kind == "bool":
            return _parse_bool(value)
        if kind == "int":
            if isinstance(value, bool):
                raise ConfigError("not a number")
            return int(value)
        if kind.startswith("tuple"):
            return _parse_list(value)
        if kind.startswith("Path"):
            return Path(str(value)) if str(value) else None
        if kind.startswith("str"):
            return str(value) if str(value) or kind == "str" else None
    except (TypeError, ValueError) as error:
        raise ConfigError(f"{name}: {error}") from error
    raise ConfigError(f"{name}: unsupported setting type {kind}")


def _check(config: Config) -> None:
    if not config.ecosystems:
        raise ConfigError("ecosystems: at least one ecosystem is needed")
    for ecosystem in config.ecosystems:
        if ecosystem not in KNOWN_ECOSYSTEMS:
            raise ConfigError(
                f"ecosystems: {ecosystem!r} is not an OSV ecosystem name, nor {ARCH_LINUX!r}"
            )
        if ecosystem not in SUPPORTED_ECOSYSTEMS:
            raise ConfigError(
                f"ecosystems: {ecosystem!r} cannot be mirrored, its version ordering is not "
                f"implemented (possible: {', '.join(sorted(SUPPORTED_ECOSYSTEMS))})"
            )
    for name in (
        "osv_base_url", "kev_url", "epss_url", "arch_tracker_url", "upstream_url",
        "github_api_url",
    ):  # fmt: skip
        parts = urlsplit(getattr(config, name))
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ConfigError(f"{name}: not an http(s) URL")
    if bool(config.tls_cert_file) != bool(config.tls_key_file):
        raise ConfigError("tls_cert_file and tls_key_file must be set together")
    if config.tls_auto and config.tls_cert_file:
        raise ConfigError(
            "tls_auto and tls_cert_file exclude each other: either the service makes its "
            "certificate or it uses the one given"
        )
    for name in config.tls_names:
        try:
            check_name(name)
        except TlsError as error:
            raise ConfigError(f"tls_names: {error}") from error
    if not 0 < config.port < 65536:
        raise ConfigError("port: out of range")
    for name in (
        "max_body_bytes", "max_batch_queries", "max_report_packages", "max_concurrent_reports",
        "http_timeout",
    ):  # fmt: skip
        if getattr(config, name) <= 0:
            raise ConfigError(f"{name}: must be positive")
    if config.rate_limit_per_minute < 0 or config.incremental_max_records < 0:
        raise ConfigError("limits must not be negative")
    if config.log_level.lower() not in ("debug", "info", "warning", "error"):
        raise ConfigError("log_level: use debug, info, warning or error")
    if config.log_format not in ("json", "text"):
        raise ConfigError("log_format: use json or text")
    if config.initial_key and config.initial_key_file:
        raise ConfigError("initial_key and initial_key_file exclude each other")


def load_config(
    env: Mapping[str, str] | None = None, file: Path | None = None, **overrides: Any
) -> Config:
    """Build the configuration. Later sources win: file, environment, ``overrides``."""
    env = os.environ if env is None else env
    kinds = {f.name: str(f.type) for f in fields(Config)}
    values: dict[str, Any] = {}
    path = file or (Path(env[ENV_PREFIX + "CONFIG"]) if env.get(ENV_PREFIX + "CONFIG") else None)
    if path is not None:
        try:
            document = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise ConfigError(f"{path}: {error}") from error
        for name, value in document.items():
            if name not in kinds:
                raise ConfigError(f"{path}: unknown setting {name!r}")
            values[name] = _convert(name, kinds[name], value)
    for name, kind in kinds.items():
        raw = env.get(ENV_PREFIX + name.upper())
        if raw is not None:
            values[name] = _convert(name, kind, raw)
    for name, value in overrides.items():
        if value is not None:
            values[name] = _convert(name, kinds[name], value)
    config = replace(Config(), **values)
    _check(config)
    return config


def read_initial_key(config: Config) -> str | None:
    """The key the orchestrator supplied, from the file or the variable."""
    if config.initial_key_file is not None:
        try:
            return config.initial_key_file.read_text(encoding="utf-8").strip() or None
        except OSError as error:
            raise ConfigError(f"initial_key_file: {error}") from error
    return config.initial_key.strip() if config.initial_key else None
