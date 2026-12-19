"""The release asset ``opstend-advisories.yaml`` is the adapter with the built image."""

from __future__ import annotations

import difflib
import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).parent.parent
OPSTEND = ROOT / "integration" / "opstend"
DIGEST = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "adapter_asset", ROOT / "scripts" / "adapter_asset.py"
    )
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = load_script()
TEMPLATE = (OPSTEND / "adapter.yaml").read_text("utf-8")


def test_render_changes_only_the_version_and_the_image() -> None:
    asset = script.render(TEMPLATE, "1.1.1", DIGEST)
    changed = [
        line
        for line in difflib.unified_diff(
            TEMPLATE.splitlines(), asset.splitlines(), lineterm="", n=0
        )
        if line[0] in "+-" and not line.startswith(("+++", "---"))
    ]
    assert len(changed) == 4, changed  # two lines out, two lines in
    document: dict[str, Any] = yaml.safe_load(asset)
    assert document["version"] == "1.1.1"
    (service,) = document["services"]
    assert service["image"] == f"ghcr.io/grethel-labs/advisories:1.1.1@{DIGEST}"
    assert "program" not in document  # older OpsTend versions reject the key
    template = yaml.safe_load(TEMPLATE)
    for key in ("services", "settings", "actions", "tests", "provides", "update"):
        expected = template[key]
        if key == "services":
            expected = [{**expected[0], "image": service["image"]}]
        assert document[key] == expected, key  # no other right changes


def test_asset_is_valid_against_the_schema() -> None:
    schema = json.loads((OPSTEND / "adapter.schema.json").read_text("utf-8"))
    jsonschema.validate(
        yaml.safe_load(script.render(TEMPLATE, "1.1.1", DIGEST)),
        schema,
        cls=jsonschema.Draft202012Validator,
    )


@pytest.mark.parametrize("version", ["v1.1.1", "1.1", "1.1.1-rc1", "", "1.1.1\nx"])
def test_render_rejects_a_bad_version(version: str) -> None:
    with pytest.raises(ValueError, match="version"):
        script.render(TEMPLATE, version, DIGEST)


@pytest.mark.parametrize(
    "digest", ["sha256:abc", "ab" * 32, "sha256:" + "AB" * 32, "sha256:" + "ab" * 32 + "\n"]
)
def test_render_rejects_a_bad_digest(digest: str) -> None:
    with pytest.raises(ValueError, match="digest"):
        script.render(TEMPLATE, "1.1.1", digest)


def test_check_accepts_the_asset_for_the_attested_digest(tmp_path: Path) -> None:
    path = tmp_path / "opstend-advisories.yaml"
    path.write_text(script.render(TEMPLATE, "1.1.1", DIGEST), "utf-8")
    script.check(path, "1.1.1", DIGEST)


def test_check_refuses_another_digest(tmp_path: Path) -> None:
    path = tmp_path / "opstend-advisories.yaml"
    path.write_text(script.render(TEMPLATE, "1.1.1", DIGEST), "utf-8")
    with pytest.raises(ValueError, match="digest"):
        script.check(path, "1.1.1", OTHER)


def test_check_refuses_another_version(tmp_path: Path) -> None:
    path = tmp_path / "opstend-advisories.yaml"
    path.write_text(script.render(TEMPLATE, "1.1.1", DIGEST), "utf-8")
    with pytest.raises(ValueError, match="version"):
        script.check(path, "1.1.2", DIGEST)


def test_check_refuses_a_program_key_and_a_wrong_file_name(tmp_path: Path) -> None:
    path = tmp_path / "opstend-advisories.yaml"
    path.write_text(script.render(TEMPLATE, "1.1.1", DIGEST) + "program: {}\n", "utf-8")
    with pytest.raises(ValueError, match="program"):
        script.check(path, "1.1.1", DIGEST)
    wrong = tmp_path / "adapter.yaml"
    wrong.write_text(script.render(TEMPLATE, "1.1.1", DIGEST), "utf-8")
    with pytest.raises(ValueError, match="name"):
        script.check(wrong, "1.1.1", DIGEST)
