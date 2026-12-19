#!/bin/sh
# Downloads the official headscale release binary for the integration tests
# and verifies it against the release's checksums.txt.
#
# Usage: scripts/fetch-headscale.sh [version] [arch]
#   Writes .cache/headscale/headscale (default version 0.30.0-alpha.1, arch amd64).
set -eu

VERSION="${1:-0.30.0-alpha.1}"
ARCH="${2:-amd64}"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$REPO_ROOT/.cache/headscale"
NAME="headscale_${VERSION}_linux_${ARCH}"
BASE="https://github.com/juanfont/headscale/releases/download/v${VERSION}"

mkdir -p "$OUT"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL -o "$work/checksums.txt" "$BASE/checksums.txt"
want=$(awk -v n="$NAME" '$2 == n || $2 == "*" n {print $1}' "$work/checksums.txt")
if [ -z "$want" ]; then
	echo "fetch-headscale: $NAME is not listed in checksums.txt" >&2
	exit 1
fi

if [ -f "$OUT/headscale" ] && [ "$(sha256sum "$OUT/headscale" | cut -d' ' -f1)" = "$want" ]; then
	echo "fetch-headscale: $OUT/headscale is already $NAME"
	exit 0
fi

curl -fsSL -o "$work/$NAME" "$BASE/$NAME"
got=$(sha256sum "$work/$NAME" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
	echo "fetch-headscale: checksum mismatch for $NAME: got $got, want $want" >&2
	exit 1
fi
chmod 0755 "$work/$NAME"
mv "$work/$NAME" "$OUT/headscale"
echo "fetch-headscale: $NAME verified ($got)"
