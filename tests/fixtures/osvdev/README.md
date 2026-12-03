# Recorded answers of api.osv.dev

Recorded on 2026-12-03 with `curl`, unchanged. The tests build a mirror from
the records in these answers and check that this service gives the same
answers.

| File | Request |
| --- | --- |
| `query_pypi.json` | `POST /v1/query` `{"package":{"name":"jinja2","ecosystem":"PyPI"},"version":"3.1.4"}`; the same answer came for `{"package":{"purl":"pkg:pypi/jinja2@3.1.4"}}` |
| `query_debian.json` | `POST /v1/query` `{"package":{"name":"zlib","ecosystem":"Debian:12"},"version":"1:1.2.13.dfsg-1"}` |
| `query_empty.json` | `POST /v1/query` `{"package":{"name":"left-pad","ecosystem":"npm"},"version":"1.3.0"}` |
| `query_bad_ecosystem.json` | `POST /v1/query` `{"package":{"name":"x","ecosystem":"Nope"},"version":"1"}` (status 400) |
| `query_no_package.json` | `POST /v1/query` `{"version":"1"}` (status 400) |
| `query_purl_and_name.json` | `POST /v1/query` `{"package":{"purl":"pkg:pypi/jinja2@3.1.4","name":"jinja2"}}` (status 400) |
| `query_purl_two_versions.json` | `POST /v1/query` `{"package":{"purl":"pkg:pypi/jinja2@3.1.4"},"version":"3.1.4"}` (status 400) |
| `batch.json` | `POST /v1/querybatch` with the PyPI, Debian and npm queries above and `{"package":{"purl":"pkg:golang/golang.org/x/crypto@v0.30.0"}}` |
| `batch_bad.json` | `POST /v1/querybatch` `{"queries":[{"package":{"name":"x","ecosystem":"Nope"},"version":"1"}]}` (status 400) |
| `vuln.json` | `GET /v1/vulns/GHSA-q2x7-8rv6-6q7h` |
| `vuln_missing.json` | `GET /v1/vulns/NOPE-0000` (status 404) |
