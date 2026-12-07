from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest
from fastapi.testclient import TestClient

from advisories.api import create_app
from advisories.config import Config, load_config
from advisories.keys import KeyStore
from advisories.repositories import Repositories
from advisories.store import Mirror
from advisories.upstream import Upstream
from helpers import build_mirror


class FakeRefresher:
    def __init__(self) -> None:
        self.busy = False
        self.calls: list[bool] = []

    def trigger(self, *, full: bool = False) -> bool:
        if self.busy:
            return False
        self.calls.append(full)
        return True

    def running(self) -> bool:
        return self.busy

    def describe(self) -> dict[str, Any]:
        return {"last": None}


@dataclass
class Api:
    """A running application with one key of each scope."""

    client: TestClient
    config: Config
    mirror: Mirror
    keys: KeyStore
    read_key: str
    admin_key: str
    refresher: FakeRefresher = field(default_factory=FakeRefresher)

    def close(self) -> None:
        self.client.close()
        self.keys.close()
        service = self.client.app.state.service  # type: ignore[attr-defined]
        if service.upstream is not None:
            service.upstream.close()
        if service.repositories is not None:
            service.repositories.close()

    @property
    def read(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.read_key}"}

    @property
    def admin(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.admin_key}"}


@pytest.fixture(scope="session")
def shared_mirror(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Mirror]:
    mirror = build_mirror(tmp_path_factory.mktemp("mirror"))
    yield mirror
    mirror.close()


def _make_api(
    directory: Path, mirror: Mirror, *, upstream: Upstream | None = None,
    repositories: Repositories | None = None, **settings: Any,
) -> Api:  # fmt: skip
    config = load_config(env={}, data_dir=directory, **settings)
    keys = KeyStore(directory / "keys.db")
    read_key, admin_key = keys.add("reader", "read"), keys.add("operator", "admin")
    refresher = FakeRefresher()
    app = create_app(
        config, mirror, keys, upstream=upstream, refresher=refresher, repositories=repositories
    )
    return Api(TestClient(app), config, mirror, keys, read_key, admin_key, refresher)


class ApiFactory(Protocol):
    def __call__(
        self, mirror: Mirror | None = None, *, upstream: Upstream | None = None,
        repositories: Repositories | None = None, **settings: Any,
    ) -> Api: ...  # fmt: skip


@pytest.fixture
def make_api(tmp_path: Path, shared_mirror: Mirror) -> Iterator[ApiFactory]:
    """Builds applications with other settings; they are closed after the test."""
    made: list[Api] = []

    def make(
        mirror: Mirror | None = None, *, upstream: Upstream | None = None,
        repositories: Repositories | None = None, **settings: Any,
    ) -> Api:  # fmt: skip
        directory = tmp_path / f"api{len(made)}"
        settings.setdefault("ecosystems", tuple(sorted(shared_mirror.sources())))
        api = _make_api(
            directory, mirror or shared_mirror, upstream=upstream, repositories=repositories,
            **settings,
        )  # fmt: skip
        made.append(api)
        return api

    yield make
    for api in made:
        api.close()


@pytest.fixture
def api(make_api: ApiFactory) -> Api:
    return make_api()
