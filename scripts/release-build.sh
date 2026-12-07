#!/bin/sh
# Cross-compiles hsadmin for every release target and collects the
# third-party licenses. Runs inside the Go build container (see Dockerfile).
# timetzdata embeds the time zone database: the container image has none,
# and dates should follow TZ there too.
#
# Usage: scripts/release-build.sh <version> <output dir> [<source commit> [<channel>]]
#   channel: release (shows the version), prerelease or dev (show the commit)
set -eu

VERSION="$1"
OUT="$2"
COMMIT="${3:-unknown}"
CHANNEL="${4:-dev}"
case "$CHANNEL" in
	release|prerelease|dev) ;;
	*) echo "release-build: unknown channel $CHANNEL" >&2; exit 1 ;;
esac
SERIES=$(sed -n 's/^const SupportedSeries = "\(.*\)"$/\1/p' internal/headscale/client.go)
if [ -z "$SERIES" ]; then
	echo "release-build: SupportedSeries not found in internal/headscale/client.go" >&2
	exit 1
fi
TARGETS="windows/amd64 windows/arm64 darwin/amd64 darwin/arm64 linux/amd64 linux/arm64"
export CGO_ENABLED=0

mkdir -p "$OUT"
mods=$(mktemp)
for t in $TARGETS; do
	os=${t%/*}
	arch=${t#*/}
	ext=""
	[ "$os" = windows ] && ext=".exe"
	name="hsadmin_${VERSION}_${os}_${arch}${ext}"
	GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -tags timetzdata \
		-ldflags "-s -w -buildid= -X main.version=$VERSION -X main.commit=$COMMIT -X main.channel=$CHANNEL" \
		-o "$OUT/$name" ./cmd/hsadmin
	echo "built $name"
	# Every module linked into this target, with its directory.
	GOOS=$os GOARCH=$arch go list -deps \
		-f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' \
		./cmd/hsadmin >> "$mods"
done

lic="$OUT/THIRD_PARTY_LICENSES.txt"
{
	echo "hsadmin $VERSION includes the following third-party software."
	echo
	echo "================================================================"
	echo "The Go programming language (standard library and runtime) $(go env GOVERSION)"
	echo "================================================================"
	cat "$(go env GOROOT)/LICENSE"
	sort -u "$mods" | while read -r path ver dir; do
		echo
		echo "================================================================"
		echo "$path $ver"
		echo "================================================================"
		found=""
		for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
			[ -f "$f" ] || continue
			cat "$f"
			found=1
		done
		if [ -z "$found" ]; then
			echo "release-build: no license file in $path $ver" >&2
			exit 1
		fi
	done
	for f in web/static/vendor/*.LICENSE.txt; do
		echo
		echo "================================================================"
		echo "$(basename "$f" .LICENSE.txt) (web/static/vendor, see VERSIONS)"
		echo "================================================================"
		cat "$f"
	done
} > "$lic"
rm -f "$mods"

# What went into this build; the release notes compare it with the previous release.
cat > "$OUT/build-info.env" <<INFO
HSADMIN_VERSION=$VERSION
SOURCE_COMMIT=$COMMIT
CHANNEL=$CHANNEL
GO_VERSION=$(go env GOVERSION)
HEADSCALE_SERIES=$SERIES
BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
INFO
cat "$OUT/build-info.env"

cd "$OUT"
sha256sum hsadmin_* THIRD_PARTY_LICENSES.txt build-info.env > SHA256SUMS
cat SHA256SUMS
