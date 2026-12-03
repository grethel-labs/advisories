#!/bin/sh
# Example requests with curl.
#
#   ADVISORIES_URL=http://127.0.0.1:8080 ADVISORIES_KEY=... sh examples/requests.sh
#
# Every call except /healthz and /readyz needs the key.
set -eu
url=${ADVISORIES_URL:-http://127.0.0.1:8080}
auth="Authorization: Bearer ${ADVISORIES_KEY:?set ADVISORIES_KEY}"

echo "# Is the process up, and is every configured ecosystem loaded?"
curl -sS "$url/healthz"; echo
curl -sS -o /dev/null -w '%{http_code}\n' "$url/readyz"

echo "# How old is the data?"
curl -sS -H "$auth" "$url/v1/status"; echo

echo "# OSV API: one package version (full records)"
curl -sS -H "$auth" -H 'Content-Type: application/json' "$url/v1/query" \
  -d '{"package": {"ecosystem": "PyPI", "name": "jinja2"}, "version": "3.1.4"}'; echo

echo "# OSV API: the same by package URL"
curl -sS -H "$auth" -H 'Content-Type: application/json' "$url/v1/query" \
  -d '{"package": {"purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12"}}'; echo

echo "# OSV API: many queries, ids and modification times only"
curl -sS -H "$auth" -H 'Content-Type: application/json' "$url/v1/querybatch" \
  -d '{"queries": [
        {"package": {"ecosystem": "Debian:12", "name": "openssl"}, "version": "3.0.11-1~deb12u2"},
        {"package": {"ecosystem": "npm", "name": "lodash"}, "version": "4.17.20"}
      ]}'; echo

echo "# OSV API: one record"
curl -sS -H "$auth" "$url/v1/vulns/GHSA-35jh-r3h4-6jhm"; echo

echo "# Report: findings with severity, fixed versions, KEV and EPSS"
curl -sS -H "$auth" -H 'Content-Type: application/json' "$url/v1/report" \
  -d '{"packages": [
        {"ecosystem": "Debian:12", "name": "openssl", "version": "3.0.11-1~deb12u2"},
        {"purl": "pkg:npm/lodash@4.17.20"}
      ]}'; echo

echo "# Report for a CycloneDX BOM, answered as CycloneDX with vulnerabilities"
if [ -f "${BOM:-bom.cdx.json}" ]; then
  curl -sS -H "$auth" -H 'Content-Type: application/json' \
    -H 'Accept: application/vnd.cyclonedx+json' \
    --data-binary "@${BOM:-bom.cdx.json}" "$url/v1/report"; echo
else
  echo "(set BOM to a CycloneDX JSON file, for example one written by Trivy or Syft)"
fi
