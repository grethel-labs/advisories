"""Make and check the release asset ``opstend-advisories.yaml``.

OpsTend follows a service release by its adapter asset. The asset is the adapter
of ``integration/opstend/adapter.yaml`` with exactly two lines changed: the
``version`` and the ``image``, named by tag and digest of the image just built.
Nothing else changes, so a release never widens a right by this step.

    adapter_asset.py render VERSION DIGEST OUTPUT
    adapter_asset.py check  VERSION DIGEST ASSET

``check`` fails unless the asset has the file name ``opstend-advisories.yaml``,
its ``version`` is VERSION, every image is ``IMAGE:VERSION@DIGEST``, and it has
no key ``program`` (older OpsTend versions reject it).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).parent.parent
TEMPLATE = ROOT / "integration" / "opstend" / "adapter.yaml"
IMAGE = "ghcr.io/grethel-labs/advisories"
NAME = "opstend-advisories.yaml"
VERSION = re.compile(r"\d+\.\d+\.\d+")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
VERSION_LINE = re.compile(r'^version: "[^"\n]*"$', re.MULTILINE)
IMAGE_LINE = re.compile(r"^(\s+image: )\S+$", re.MULTILINE)


def _validate(version: str, digest: str) -> None:
    if not VERSION.fullmatch(version):
        raise ValueError(f"not a release version: {version!r}")
    if not DIGEST.fullmatch(digest):
        raise ValueError(f"not an image digest: {digest!r}")


def render(template: str, version: str, digest: str) -> str:
    """Return the template with its version and its one image line replaced."""
    _validate(version, digest)
    text, versions = VERSION_LINE.subn(f'version: "{version}"', template)
    text, images = IMAGE_LINE.subn(lambda m: f"{m.group(1)}{IMAGE}:{version}@{digest}", text)
    if versions != 1 or images != 1:
        raise ValueError(
            f"template has {versions} version lines and {images} image lines, expected 1 each"
        )
    return text


def check(path: Path, version: str, digest: str) -> None:
    """Raise ValueError unless the asset names exactly this version and digest."""
    _validate(version, digest)
    if path.name != NAME:
        raise ValueError(f"asset name is {path.name!r}, expected {NAME!r}")
    document: Any = yaml.safe_load(path.read_text("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("asset is not a mapping")
    if "program" in document:
        raise ValueError("asset carries the key program")
    if document.get("version") != version:
        raise ValueError(f"asset version is {document.get('version')!r}, expected {version!r}")
    expected = f"{IMAGE}:{version}@{digest}"
    images = [service.get("image") for service in document.get("services", [])]
    if not images or any(image != expected for image in images):
        raise ValueError(f"asset digest differs: images {images!r}, expected {expected!r}")


def main(argv: list[str]) -> int:
    if len(argv) != 4 or argv[0] not in {"render", "check"}:
        print(__doc__, file=sys.stderr)
        return 2
    command, version, digest, target = argv
    try:
        if command == "render":
            Path(target).write_text(render(TEMPLATE.read_text("utf-8"), version, digest), "utf-8")
        else:
            check(Path(target), version, digest)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
