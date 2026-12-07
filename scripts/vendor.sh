#!/bin/sh
# Downloads the pinned frontend libraries from the npm registry, verifies each
# tarball against the registry's sha512 integrity value, and copies the few
# files hsadmin serves into web/static/vendor/. The result is committed,
# so normal builds never touch the network or Node.js.
#
# Usage: scripts/vendor.sh            re-vendor and rewrite SHA256SUMS
#        scripts/vendor.sh --check    verify the committed files against SHA256SUMS
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
VENDOR="$REPO_ROOT/web/static/vendor"

# package  version  file-in-tarball -> served-name
PINS="
htmx.org 2.0.11 package/dist/htmx.min.js htmx.min.js
htmx.org 2.0.11 package/LICENSE htmx.LICENSE.txt
htmx-ext-sse 2.2.4 package/dist/sse.min.js htmx-sse.min.js
htmx-ext-sse 2.2.4 package/LICENSE htmx-sse.LICENSE.txt
bootstrap 5.3.9 package/dist/css/bootstrap.min.css bootstrap.min.css
bootstrap 5.3.9 package/LICENSE bootstrap.LICENSE.txt
codemirror 5.65.21 package/lib/codemirror.js codemirror.js
codemirror 5.65.21 package/lib/codemirror.css codemirror.css
codemirror 5.65.21 package/mode/javascript/javascript.js codemirror-javascript.js
codemirror 5.65.21 package/addon/edit/matchbrackets.js codemirror-matchbrackets.js
codemirror 5.65.21 package/LICENSE codemirror.LICENSE.txt
"

if [ "${1:-}" = "--check" ]; then
	cd "$VENDOR" && sha256sum -c SHA256SUMS >/dev/null && echo "vendor: all files match SHA256SUMS"
	exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

echo "$PINS" | while read -r pkg ver src dst; do
	[ -n "$pkg" ] || continue
	tgz="$work/$pkg-$ver.tgz"
	if [ ! -f "$tgz" ]; then
		meta=$(curl -fsS "https://registry.npmjs.org/$pkg/$ver")
		url=$(printf '%s' "$meta" | python3 -c 'import sys,json;print(json.load(sys.stdin)["dist"]["tarball"])')
		integrity=$(printf '%s' "$meta" | python3 -c 'import sys,json;print(json.load(sys.stdin)["dist"]["integrity"])')
		case "$integrity" in sha512-*) ;; *) echo "vendor: $pkg@$ver has no sha512 integrity" >&2; exit 1 ;; esac
		curl -fsSL -o "$tgz" "$url"
		actual="sha512-$(openssl dgst -sha512 -binary "$tgz" | base64 -w0)"
		if [ "$actual" != "$integrity" ]; then
			echo "vendor: integrity mismatch for $pkg@$ver" >&2
			exit 1
		fi
		mkdir -p "$work/$pkg"
		tar -xzf "$tgz" -C "$work/$pkg"
		echo "vendor: $pkg@$ver verified ($integrity)"
	fi
	cp "$work/$pkg/$src" "$VENDOR/$dst"
done

# Record what was vendored, so reviews can see every version change.
{
	echo "$PINS" | awk 'NF {print "# " $1 "@" $2 " " $3 " -> " $4}'
	cd "$VENDOR" && sha256sum $(echo "$PINS" | awk 'NF {print $4}')
} > "$VENDOR/SHA256SUMS.tmp"
grep -v '^#' "$VENDOR/SHA256SUMS.tmp" > "$VENDOR/SHA256SUMS"
grep '^#' "$VENDOR/SHA256SUMS.tmp" > "$VENDOR/VERSIONS"
rm "$VENDOR/SHA256SUMS.tmp"
echo "vendor: wrote web/static/vendor/SHA256SUMS and VERSIONS"
