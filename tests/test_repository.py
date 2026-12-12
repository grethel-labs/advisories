"""Rules the repository itself has to keep: workflows, image, release notes."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def steps(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    # a job that calls a reusable workflow has no steps of its own
    return [step for job in workflow["jobs"].values() for step in job.get("steps", [])]


def test_there_are_workflows() -> None:
    assert {path.name for path in WORKFLOWS} == {
        "ci.yml", "codeql.yml", "release.yml", "verify-release.yml",
    }  # fmt: skip


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_actions_are_pinned_by_commit(path: Path) -> None:
    workflow = yaml.safe_load(path.read_text("utf-8"))
    used = [step["uses"] for step in steps(workflow) if "uses" in step]
    assert used
    for reference in used:
        assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", reference), reference
    # every pin names the release it stands for
    for line in path.read_text("utf-8").splitlines():
        if "uses:" in line and "uses: ./" not in line:
            assert re.search(r"@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line), line


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda path: path.name)
def test_workflows_start_without_rights(path: Path) -> None:
    text = path.read_text("utf-8")
    workflow = yaml.safe_load(text)
    assert workflow["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in text
    # PyYAML reads the key `on` as the boolean true
    assert "pull_request_target" not in workflow[True]
    for step in steps(workflow):
        if step.get("uses", "").startswith("actions/checkout@"):
            assert step["with"]["persist-credentials"] is False


def test_only_the_release_job_can_write_releases() -> None:
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
    assert all("permissions" not in job for job in ci["jobs"].values())
    release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text("utf-8"))
    assert release[True] == {"push": {"branches": ["main"]}, "workflow_dispatch": None}
    writers = {
        name
        for name, job in release["jobs"].items()
        if job.get("permissions", {}).get("contents") == "write"
    }
    assert writers == {"publish"}
    assert release["jobs"]["image"]["permissions"]["packages"] == "write"
    verify = yaml.safe_load((ROOT / ".github/workflows/verify-release.yml").read_text("utf-8"))
    assert list(verify[True]) == ["workflow_dispatch"]
    for job in verify["jobs"].values():
        assert set(job["permissions"].values()) == {"read"}
    # code scanning may only upload its results
    codeql = yaml.safe_load((ROOT / ".github/workflows/codeql.yml").read_text("utf-8"))
    for job in codeql["jobs"].values():
        assert job["permissions"] == {"contents": "read", "security-events": "write"}


def test_inputs_reach_shell_commands_only_through_the_environment() -> None:
    # `${{ inputs.x }}` inside a `run:` text would be pasted into the script.
    for path in WORKFLOWS:
        workflow = yaml.safe_load(path.read_text("utf-8"))
        for step in steps(workflow):
            assert "${{" not in step.get("run", ""), (path.name, step.get("name"))


def test_base_images_are_pinned_by_digest() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text("utf-8")
    images = re.findall(r"^ARG \w+_IMAGE=(\S+)$", dockerfile, re.M)
    assert len(images) == 2
    for image in images:
        assert re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", image), image
    for line in dockerfile.splitlines():
        if line.startswith("FROM "):
            assert line.split()[1] in ("${UV_IMAGE}", "${PYTHON_IMAGE}"), line
    assert "\nUSER 10001:10001\n" in dockerfile


def test_releases_come_from_main_with_the_shared_actions() -> None:
    # The version comes from the commits on main (grethel-labs/.github release-plan);
    # nothing is pushed or published on a manual run, and only after CI.
    release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text("utf-8"))
    jobs = release["jobs"]
    assert jobs["checks"]["uses"] == "./.github/workflows/ci.yml"
    assert jobs["plan"]["needs"] == "checks"
    plan = [s["uses"] for s in jobs["plan"]["steps"] if "uses" in s]
    assert any(u.startswith("grethel-labs/.github/actions/release-plan@") for u in plan)
    publish = [s["uses"] for s in jobs["publish"]["steps"] if "uses" in s]
    assert any(u.startswith("grethel-labs/.github/actions/release-publish@") for u in publish)
    assert "github.event_name == 'push'" in jobs["publish"]["if"]
    assert jobs["image"]["env"]["PUBLISH"].count("github.event_name == 'push'") == 1
