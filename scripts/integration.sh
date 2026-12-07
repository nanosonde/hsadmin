#!/bin/sh
# Runs the integration tests against a real headscale binary, inside the
# pinned Go container with no network access.
#
# Usage: scripts/integration.sh [path/to/headscale]
#   The binary defaults to $HEADSCALE_BIN, then .cache/headscale/headscale
#   (see scripts/fetch-headscale.sh).
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The Go image pinned in the Dockerfile (Dependabot keeps it current).
IMAGE=$(sed -n 's/^FROM .*\(golang:[^ ]*\) AS build$/\1/p' "$REPO_ROOT/Dockerfile")
[ -n "$IMAGE" ] || { echo "$0: no golang image in Dockerfile" >&2; exit 1; }
CACHE="${HSADMIN_GO_CACHE:-$HOME/.cache/hsadmin-go}"
BIN="${1:-${HEADSCALE_BIN:-$REPO_ROOT/.cache/headscale/headscale}}"

if [ ! -x "$BIN" ]; then
	echo "integration: no headscale binary at $BIN (run scripts/fetch-headscale.sh)" >&2
	exit 1
fi
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

# Fill the module cache first; the test itself runs offline.
"$REPO_ROOT/scripts/go.sh" mod download

exec docker run --rm \
	--network none \
	--user "$(id -u):$(id -g)" \
	-e HOME=/tmp \
	-e GOMODCACHE=/cache/mod \
	-e GOCACHE=/cache/build \
	-e CGO_ENABLED=0 \
	-e GOTOOLCHAIN=local \
	-e HEADSCALE_BIN=/headscale \
	-v "$CACHE:/cache" \
	-v "$REPO_ROOT:/src" \
	-v "$BIN:/headscale:ro" \
	-w /src \
	"$IMAGE" go test -tags integration -count=1 -v ./test/integration/
