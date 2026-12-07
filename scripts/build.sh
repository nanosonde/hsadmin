#!/bin/sh
# Builds release binaries for all platforms in Docker and writes them, with
# SHA256SUMS and THIRD_PARTY_LICENSES.txt, to dist/.
#
# Usage: scripts/build.sh [version]   (default: git describe, else "dev")
#   Env: CHANNEL=release|prerelease|dev (default dev), what the UI shows.
#   A release takes its version from the tag v1.2.3 on the commit.
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${CHANNEL:-dev}" = release ] && [ $# -eq 0 ]; then
	set -- "$("$REPO_ROOT/scripts/release-version.sh")"
fi
VERSION="${1:-$(git -C "$REPO_ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)}"
COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
if [ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ]; then
	COMMIT="$COMMIT-dirty"
fi
case "$VERSION" in
	*[!A-Za-z0-9._+-]*) echo "build: invalid version $VERSION" >&2; exit 1 ;;
esac

rm -rf "$REPO_ROOT/dist"
docker buildx build \
	--target dist \
	--build-arg "VERSION=$VERSION" \
	--build-arg "COMMIT=$COMMIT" \
	--build-arg "CHANNEL=${CHANNEL:-dev}" \
	--output "type=local,dest=$REPO_ROOT/dist" \
	"$REPO_ROOT"
echo "build: wrote $REPO_ROOT/dist"
