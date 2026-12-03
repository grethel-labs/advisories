"""Write the test fixtures as a small copy of the data hosts.

The image smoke test in CI serves the directory with a plain HTTP server and
points the service at it, so that the first load runs the same code as a load
from the real hosts, without leaving the test network.

    PYTHONPATH=tests uv run python scripts/make_fixture_site.py SITE

Afterwards SITE holds ``osv/<ecosystem>/all.zip``, ``modified_id.csv`` and one
JSON file per record, ``kev.json`` and ``epss.csv.gz``. The script prints the
names of the ecosystems, separated by commas, for ADVISORIES_ECOSYSTEMS.
"""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path
from urllib.parse import unquote

from helpers import FakeHosts, fixture_records


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("site", type=Path)
    site: Path = parser.parse_args().site
    hosts = FakeHosts()
    hosts.put_feeds()
    records = fixture_records()
    with tempfile.TemporaryDirectory() as scratch:
        for name, found in records.items():
            hosts.put_ecosystem(name, found, Path(scratch))
    for url, content in hosts.files.items():
        if url.startswith(hosts.OSV + "/"):
            target = site / "osv" / unquote(url.removeprefix(hosts.OSV + "/"))
        elif url == hosts.KEV:
            target = site / "kev.json"
        else:
            target = site / "epss.csv.gz"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    print(",".join(records))


if __name__ == "__main__":
    main()
