#!/bin/sh
# Runs the Go toolchain in a pinned container, because Go is not installed
# locally. Caches live under ~/.cache/hsadmin-go; the container runs as
# the calling user so files it writes stay owned by them.
#
# Usage: scripts/go.sh test ./...
#        GOOS=windows scripts/go.sh build ./cmd/hsadmin
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The Go image pinned in the Dockerfile (Dependabot keeps it current).
IMAGE=$(sed -n 's/^FROM .*\(golang:[^ ]*\) AS build$/\1/p' "$REPO_ROOT/Dockerfile")
[ -n "$IMAGE" ] || { echo "$0: no golang image in Dockerfile" >&2; exit 1; }
CACHE="${HSADMIN_GO_CACHE:-$HOME/.cache/hsadmin-go}"
mkdir -p "$CACHE/mod" "$CACHE/build"

# Interactive terminal only when there is one.
tty=""
[ -t 0 ] && [ -t 1 ] && tty="-it"

# Network is needed only to download modules; pass GO_NETWORK=none to forbid it.
exec docker run --rm $tty \
	--network "${GO_NETWORK:-bridge}" \
	--user "$(id -u):$(id -g)" \
	-e HOME=/tmp \
	-e GOMODCACHE=/cache/mod \
	-e GOCACHE=/cache/build \
	-e GOFLAGS="${GOFLAGS:-}" \
	-e GOOS="${GOOS:-}" \
	-e GOARCH="${GOARCH:-}" \
	-e CGO_ENABLED="${CGO_ENABLED:-0}" \
	-e GOTOOLCHAIN=local \
	-v "$CACHE:/cache" \
	-v "$REPO_ROOT:/src" \
	-w /src \
	"$IMAGE" go "$@"
