#!/usr/bin/env bash
# Start the image the way it is meant to run and query it.
#
#   scripts/image_smoke.sh IMAGE SITE
#
# IMAGE is a local image reference, SITE a directory written by
# scripts/make_fixture_site.py. Three containers share a network without a
# route to the outside: one serves the fixtures over HTTP, one runs the service
# with a read-only root file system, without capabilities and with one volume,
# and one runs scripts/smoke.py against it. The service loads the fixtures with
# the same code that loads the real data.
#
# The fixtures appear only after a first look at the service: its first
# refresh finds nothing, so it must be up and say that it is not ready; a
# later refresh loads the data.
set -euo pipefail

image=$1
site=$(cd "$2" && pwd)
scripts=$(cd "$(dirname "$0")" && pwd)
ecosystems=${ECOSYSTEMS:?set ECOSYSTEMS to the output of make_fixture_site.py}
key="smoke-$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')"
net=advisories-smoke
hardening=(--read-only --cap-drop ALL --security-opt no-new-privileges --network "$net")

live=""

cleanup() {
  if [ -n "$live" ]; then rm -rf "$live"; fi
  docker rm -f advisories-smoke-site advisories-smoke advisories-smoke-tls >/dev/null 2>&1 || true
  docker volume rm advisories-smoke-data advisories-smoke-tls >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
live=$(mktemp -d)
chmod 755 "$live"

docker network create --internal "$net" >/dev/null
docker run -d --name advisories-smoke-site --network-alias site "${hardening[@]}" \
  -v "$live":/site:ro --entrypoint python "$image" \
  -m http.server 8000 --directory /site >/dev/null
docker run -d --name advisories-smoke --network-alias advisories "${hardening[@]}" \
  -v advisories-smoke-data:/data \
  -e ADVISORIES_INITIAL_KEY="$key" \
  -e ADVISORIES_ECOSYSTEMS="$ecosystems" \
  -e ADVISORIES_REFRESH_INTERVAL=3s \
  -e ADVISORIES_OSV_BASE_URL=http://site:8000/osv \
  -e ADVISORIES_KEV_URL=http://site:8000/kev.json \
  -e ADVISORIES_EPSS_URL=http://site:8000/epss.csv.gz \
  "$image" >/dev/null

smoke() {
  docker run --rm "${hardening[@]}" -v "$scripts":/scripts:ro -v "$live":/site:ro \
    --entrypoint python "$image" /scripts/smoke.py --key "$key" "$@"
}

status=0
smoke --url http://advisories:8080 --loading || status=$?
if [ "$status" -eq 0 ]; then
  cp -R "$site"/. "$live"/
  chmod -R a+rX "$live"
  smoke --url http://advisories:8080 || status=$?
fi

echo "--- log of the service ---"
docker logs advisories-smoke 2>&1 | tail -n 60
if [ "$status" -ne 0 ]; then
  exit "$status"
fi

user=$(docker exec advisories-smoke id -u)
if [ "$user" != "10001" ]; then
  echo "FAILED: the service runs as user $user, not 10001" >&2
  exit 1
fi
echo "ok: the service runs as user 10001"
if docker logs advisories-smoke 2>&1 | grep -qF "$key"; then
  echo "FAILED: the API key appears in the log" >&2
  exit 1
fi
echo "ok: the API key does not appear in the log"
if docker exec advisories-smoke sh -c 'touch /opt/advisories/x 2>/dev/null || touch /tmp/x 2>/dev/null'; then
  echo "FAILED: the root file system is writable" >&2
  exit 1
fi
echo "ok: nothing outside /data is writable"
docker stop --time 20 advisories-smoke >/dev/null
code=$(docker inspect --format '{{.State.ExitCode}}' advisories-smoke)
if [ "$code" != "0" ]; then
  echo "FAILED: the service ended with exit code $code after SIGTERM" >&2
  exit 1
fi
echo "ok: the service stops cleanly on SIGTERM"

# The way the OpsTend adapter runs it: HTTPS only, with the authority and the
# certificate the service makes itself, and the address the clients use.
docker run -d --name advisories-smoke-tls --network-alias advisories-tls "${hardening[@]}" \
  -v advisories-smoke-tls:/data \
  -e ADVISORIES_INITIAL_KEY="$key" \
  -e ADVISORIES_ECOSYSTEMS=npm \
  -e ADVISORIES_REFRESH_INTERVAL=0 \
  -e ADVISORIES_PORT=8443 \
  -e ADVISORIES_TLS_AUTO=true \
  -e ADVISORIES_TLS_NAMES=advisories-tls \
  "$image" >/dev/null
docker exec advisories-smoke-tls advisories connection > "$live/connection.json"
chmod a+r "$live/connection.json"
if ! smoke --connection /site/connection.json --loading; then
  docker logs advisories-smoke-tls 2>&1 | tail -n 30
  exit 1
fi
echo "ok: HTTPS with the service's own authority"
