#!/bin/sh
# Runs the Go toolchain in a pinned container, because Go is not installed
# locally. Caches live under ~/.cache/hsadmin-go; the container runs as
# the calling user so files it writes stay owned by them.
#
# Usage: scripts/go.sh test ./...
#        GOOS=windows scripts/go.sh build ./cmd/hsadmin
set -eu

IMAGE="golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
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
