#!/bin/sh
# Prints the version of a full release: the number in the git tag "v1.2.3"
# on the checked-out commit, without the "v" (the highest, if there are
# several). Fails if there is none.
set -eu

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
version=$(git -C "$REPO_ROOT" tag --points-at HEAD --sort=v:refname |
	sed -nE 's/^v((0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$/\1/p' | tail -n 1)
if [ -z "$version" ]; then
	echo "release-version: no tag like v1.2.3 on commit $(git -C "$REPO_ROOT" rev-parse --short=7 HEAD)." >&2
	echo "release-version: create one first: git tag v1.2.3 && git push origin v1.2.3" >&2
	exit 1
fi
echo "$version"
