"""The OpsTend adapter manifest and the examples match the service."""

from __future__ import annotations

import json
import re
from dataclasses import fields
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from advisories.config import Config, load_config

ROOT = Path(__file__).parent.parent
OPSTEND = ROOT / "integration" / "opstend"
DATA_HOSTS = ["storage.googleapis.com", "www.cisa.gov", "epss.empiricalsecurity.com"]
IMAGE = re.compile(r"ghcr\.io/grethel-labs/advisories:\d+\.\d+\.\d+(@sha256:[0-9a-f]{64})?")


def adapter() -> dict[str, Any]:
    document: dict[str, Any] = yaml.safe_load((OPSTEND / "adapter.yaml").read_text("utf-8"))
    return document


def test_adapter_matches_the_schema_of_opstend() -> None:
    # adapter.schema.json is a copy of docs/reference/adapter.schema.json of OpsTend
    # v0.35.2-9-gc0a5391.
    schema = json.loads((OPSTEND / "adapter.schema.json").read_text("utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.validate(adapter(), schema, cls=jsonschema.Draft202012Validator)


def test_adapter_allows_exactly_the_data_hosts() -> None:
    document = adapter()
    assert Config().data_hosts() == DATA_HOSTS
    assert document["network"] == {"egress": "allowlist", "egress_hosts": DATA_HOSTS}


def test_adapter_settings_are_settings_of_the_service() -> None:
    document = adapter()
    known = {f"ADVISORIES_{field.name.upper()}" for field in fields(Config)}
    environment = {}
    for setting in document["settings"]:
        assert setting["env"] in known, setting
        assert setting["service"] == "api"
        if setting["type"] == "secret":
            assert "default" not in setting
        else:
            environment[setting["env"]] = str(setting["default"])
    # the defaults of the adapter are a configuration the service accepts, and its own defaults
    assert load_config(env=environment) == Config()
    secrets = [setting for setting in document["settings"] if setting["type"] == "secret"]
    assert [setting["env"] for setting in secrets] == ["ADVISORIES_INITIAL_KEY"]


def test_adapter_describes_how_the_image_runs() -> None:
    document = adapter()
    (service,) = document["services"]
    assert IMAGE.fullmatch(service["image"]), service["image"]
    assert service["read_only"] is True
    assert service["volumes"] == [{"name": "data", "path": "/data", "backup": True}]
    assert service["ports"] == [{"container": 8080, "exposure": "lan"}]
    assert document["update"] == "minor"
    assert document["architectures"] == ["amd64", "arm64"]
    dockerfile = (ROOT / "Dockerfile").read_text("utf-8")
    assert f"USER {service['user']}:" in dockerfile
    assert "ADVISORIES_DATA_DIR=/data" in dockerfile
    assert "EXPOSE 8080" in dockerfile
    paths = {test["path"]: test["expect_status"] for test in document["tests"]}
    assert paths == {"/healthz": [200], "/v1/status": [401]}
    for action in document["actions"]:
        assert action["command"][0] == "advisories"


def test_compose_example_runs_the_same_image_sealed() -> None:
    compose = yaml.safe_load((ROOT / "examples" / "compose.yaml").read_text("utf-8"))
    service = compose["services"]["advisories"]
    assert service["image"] == adapter()["services"][0]["image"]
    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["user"] == "10001:10001"
    assert service["volumes"] == ["advisories-data:/data"]
    assert service["environment"]["ADVISORIES_INITIAL_KEY_FILE"] == "/run/secrets/initial_key"
