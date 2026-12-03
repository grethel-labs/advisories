"""Write the OpenAPI description to docs/openapi.json.

Run after changing the HTTP interface: ``uv run python scripts/export_openapi.py``.
A test compares the file with what the application serves.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from advisories.api import create_app
from advisories.config import load_config
from advisories.keys import KeyStore
from advisories.store import Mirror

TARGET = Path(__file__).parent.parent / "docs" / "openapi.json"


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        data = Path(directory)
        mirror, keys = Mirror(data / "mirror.db"), KeyStore(data / "keys.db")
        document = create_app(load_config(env={}, data_dir=data), mirror, keys).openapi()
        keys.close()
        mirror.close()
    TARGET.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {TARGET}")


if __name__ == "__main__":
    main()
