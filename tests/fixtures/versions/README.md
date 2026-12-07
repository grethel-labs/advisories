# Version comparison tables

These files are copied unchanged from the `semantic/testdata` directory of
[osv-scalibr](https://github.com/google/osv-scalibr) at commit
`abfb9652f8093cf8d92e374d9fa6c928a352dbf3` (Apache-2.0, Copyright Google LLC).
The `*-generated.txt` files are stored gzip-compressed.

Each line is `<version> <operator> <version>` with `<`, `>` or `=`. Lines that
start with `#` or `//` are comments. osv.dev matches versions with this
library, so these tables define the behaviour this service has to reproduce.

`alpm-versions.txt` is not from osv-scalibr: it holds the cases of pacman's
`test/util/vercmptest.sh` and a few versions from the Arch Linux security
tracker, for the ordering of the ecosystem `Arch Linux` (`versions/alpm.py`).
