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
# pinned by tag and digest: OpsTend runs a system service only from an image named by digest
IMAGE = re.compile(r"ghcr\.io/grethel-labs/advisories:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}")


def adapter() -> dict[str, Any]:
    document: dict[str, Any] = yaml.safe_load((OPSTEND / "adapter.yaml").read_text("utf-8"))
    return document


def test_adapter_matches_the_schema_of_opstend() -> None:
    # adapter.schema.json is a copy of docs/reference/adapter.schema.json of OpsTend at
    # v0.37.4-3-gd382f72, the branch that adds the slot "vulnerability-data". It differs
    # from the schema of v0.35.2-9-gc0a5391 only by that slot.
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
        assert setting["service"] == "server"
        if setting["type"] == "secret":
            assert "default" not in setting
        else:
            environment[setting["env"]] = str(setting["default"])
    # the defaults of the adapter are a configuration the service accepts, and its own defaults
    assert load_config(env=environment) == Config()
    secrets = [setting for setting in document["settings"] if setting["type"] == "secret"]
    # OpsTend looks the first key up under this setting name.
    assert [(setting["name"], setting["env"]) for setting in secrets] == [
        ("api_key", "ADVISORIES_INITIAL_KEY")
    ]
    assert secrets[0]["generate"] is True


def test_adapter_describes_how_the_image_runs() -> None:
    document = adapter()
    (service,) = document["services"]
    image = IMAGE.fullmatch(service["image"])
    assert image, service["image"]
    assert document["version"] == image.group(1)  # the adapter is numbered like its image
    assert service["read_only"] is True
    # not in backups: the mirror can be downloaded again
    assert service["volumes"] == [{"name": "data", "path": "/data", "backup": False}]
    assert document["provides"] == ["vulnerability-data"]
    text = (OPSTEND / "adapter.yaml").read_text("utf-8")
    assert "Source: https://github.com/grethel-labs/advisories" in text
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
