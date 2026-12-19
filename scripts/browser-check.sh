#!/bin/sh
# Drives headless Chrome through hsadmin against a real headscale.
# Everything runs offline: headscale and hsadmin in a container with
# --network none; Chrome and the driver join that container's network
# namespace, so the browser reaches the UI on 127.0.0.1:47800 as on a desktop.
#
# Usage: scripts/browser-check.sh [hsadmin linux/amd64 binary] [headscale binary]
#   Defaults: the newest dist/hsadmin_*_linux_amd64 (scripts/build.sh)
#   and $HEADSCALE_BIN, else .cache/headscale/headscale (scripts/fetch-headscale.sh).
#   Screenshots and logs are written to .cache/browser-check/<time>/.
set -eu

ALPINE_IMAGE="alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"
CHROME_IMAGE="chromedp/headless-shell@sha256:61b560cea3966a0a935563cc1c4a17b92541bde7b75901301aef75576644d496"

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The Go image pinned in the Dockerfile (Dependabot keeps it current).
GO_IMAGE=$(sed -n 's/^FROM .*\(golang:[^ ]*\) AS build$/\1/p' "$REPO_ROOT/Dockerfile")
[ -n "$GO_IMAGE" ] || { echo "$0: no golang image in Dockerfile" >&2; exit 1; }
CACHE="${HSADMIN_GO_CACHE:-$HOME/.cache/hsadmin-go}"
HSD="${1:-$(ls -t "$REPO_ROOT"/dist/hsadmin_*_linux_amd64 2>/dev/null | head -1)}"
HS="${2:-${HEADSCALE_BIN:-$REPO_ROOT/.cache/headscale/headscale}}"
[ -x "$HSD" ] || { echo "browser-check: no hsadmin binary (run scripts/build.sh)" >&2; exit 1; }
[ -x "$HS" ] || { echo "browser-check: no headscale binary (run scripts/fetch-headscale.sh)" >&2; exit 1; }
abs() { echo "$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; }
HSD=$(abs "$HSD")
HS=$(abs "$HS")

OUT="$REPO_ROOT/.cache/browser-check/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT" "$CACHE/mod" "$CACHE/build" "$REPO_ROOT/.cache/bin"

# Build the driver (network needed only to fill the module cache).
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e GOMODCACHE=/cache/mod \
	-e GOCACHE=/cache/build -e GOTOOLCHAIN=local -e CGO_ENABLED=0 \
	-v "$CACHE:/cache" -v "$REPO_ROOT:/src" -w /src/test/browser \
	"$GO_IMAGE" go build -o /src/.cache/bin/browser-check .

stack="hsd-stack-$$"
chrome="hsd-chrome-$$"
trap 'docker rm -f "$stack" "$chrome" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$stack" --network none --user "$(id -u):$(id -g)" \
	-v "$REPO_ROOT/test/browser:/stack:ro" -v "$OUT:/out" \
	-v "$HSD:/hsd:ro" -v "$HS:/headscale:ro" \
	"$ALPINE_IMAGE" /stack/stack.sh >/dev/null
for _ in $(seq 1 100); do [ -s "$OUT/launch.url" ] && break; sleep 0.2; done
[ -s "$OUT/launch.url" ] || { echo "browser-check: stack did not start" >&2; docker logs "$stack" >&2; exit 1; }

docker run -d --name "$chrome" --network "container:$stack" "$CHROME_IMAGE" >/dev/null
for _ in $(seq 1 50); do
	docker exec "$stack" wget -qO /dev/null http://127.0.0.1:9222/json/version 2>/dev/null && break
	sleep 0.2
done

# The driver asks for a node to be added on the server (live-update check).
(
	for _ in $(seq 1 900); do [ -e "$OUT/add-node" ] && break; sleep 0.1; done
	[ -e "$OUT/add-node" ] || exit 0
	sleep 2
	docker exec "$stack" sh -c '
		hs="/headscale -c /tmp/hs/config.yaml"
		$hs debug create-node --name phone --user anna --key hskey-authreq-browsertest0000000000002 &&
		$hs auth register --auth-id hskey-authreq-browsertest0000000000002 --user anna' >/dev/null
) &
adder=$!

# The driver asks for a device waiting for registration (pasted by link).
(
	for _ in $(seq 1 1200); do [ -e "$OUT/add-pending" ] && break; sleep 0.1; done
	[ -e "$OUT/add-pending" ] || exit 0
	docker exec "$stack" /headscale -c /tmp/hs/config.yaml debug create-node \
		--name tablet --user anna --key hskey-authreq-browsertest0000000000003 >/dev/null
	touch "$OUT/pending-ready"
) &
pender=$!

status=0
docker run --rm --network "container:$stack" \
	-v "$REPO_ROOT/.cache/bin/browser-check:/browser-check:ro" -v "$OUT:/out" \
	"$ALPINE_IMAGE" /browser-check 2>"$OUT/driver-stderr.log" || status=$?
kill "$adder" "$pender" 2>/dev/null || true
echo "browser-check: screenshots and logs in $OUT"
exit $status
