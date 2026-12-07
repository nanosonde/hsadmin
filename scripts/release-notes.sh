#!/usr/bin/env bash
# Print the "what changed" part of a GitHub Release's notes, in Markdown.
#   release-notes.sh <build-info.env of this build> [<commit> [<tag of this release>]]
# The previous release is the newest release tag that is an ancestor of
# <commit> (default HEAD): for a full release (tag v1.2.3) the previous full
# release, else any release ("v*" or the pre-releases' "hsadmin-*"). The notes list the conventional-commit subjects
# since that tag, grouped by type, and changes of the supported headscale
# series and the Go version (from the previous release's build-info.env).
# Needs the full history and tags (actions/checkout with fetch-depth: 0).
# Env: GITHUB_REPOSITORY (owner/repo) turns commit ids into links and lets
# `gh` fetch the previous release's build-info.env.
set -euo pipefail

info="${1:?build-info.env}"
head="$(git rev-parse --verify "${2:-HEAD}^{commit}")"
tag="${3:-}"
repo="${GITHUB_REPOSITORY:-}"

# Reads KEY from a build-info.env text on stdin (parsed, never sourced).
field() { sed -n "s/^$1=//p" | head -n1; }

series="$(field HEADSCALE_SERIES <"$info")"
gover="$(field GO_VERSION <"$info")"

link() { # <sha>
	if [ -n "$repo" ]; then
		printf '[%s](https://github.com/%s/commit/%s)' "${1::7}" "$repo" "$1"
	else
		printf '%s' "${1::7}"
	fi
}

# newest first; a tag on <commit> itself (a rebuild) gives "no source changes"
patterns=("v[0-9]*" "hsadmin-*")
[[ "$tag" == v* ]] && patterns=("v[0-9]*")
prev="$(git tag --list "${patterns[@]}" --merged "$head" --sort=-creatordate | { grep -vxF -- "${tag:-none}" || true; } | sed -n 1p)"

if [ -z "$prev" ]; then
	echo "First release: all changes up to this commit."
	range="$head"
else
	if [ -n "$repo" ]; then
		echo "Changes since [\`$prev\`](https://github.com/$repo/compare/$prev...${head})."
	else
		echo "Changes since \`$prev\`."
	fi
	range="$prev..$head"
	prev_info=""
	if [ -n "$repo" ] && command -v gh >/dev/null; then
		prev_info="$(gh release download "$prev" --repo "$repo" --pattern build-info.env --output - 2>/dev/null || true)"
	fi
	if [ -n "$prev_info" ]; then
		prev_series="$(field HEADSCALE_SERIES <<<"$prev_info")"
		prev_go="$(field GO_VERSION <<<"$prev_info")"
		vers=""
		[ -n "$prev_series" ] && [ "$prev_series" != "$series" ] &&
			vers+="- Supported headscale ${prev_series}.x → ${series}.x"$'\n'
		[ -n "$prev_go" ] && [ "$prev_go" != "$gover" ] &&
			vers+="- Go ${prev_go#go} → ${gover#go} (standard library and runtime are built in)"$'\n'
		if [ -n "$vers" ]; then
			printf '\n### Component updates\n\n%s' "$vers"
		fi
	fi
fi

declare -A sections=()
order=(feat fix other)
declare -A titles=([feat]="Features" [fix]="Fixes" [other]="Other changes")
re='^([a-z]+)(\([^)]*\))?(!)?: (.*)$'

while IFS=$'\x1f' read -r -d $'\x1e' sha subject body; do
	sha="${sha#$'\n'}"
	[ -n "$sha" ] || continue
	type=other text="$subject" bang=""
	if [[ "$subject" =~ $re ]]; then
		case "${BASH_REMATCH[1]}" in
			feat) type=feat ;;
			fix) type=fix ;;
		esac
		bang="${BASH_REMATCH[3]}"
		text="${BASH_REMATCH[1]}${BASH_REMATCH[2]}: ${BASH_REMATCH[4]}"
		if [ "$type" != other ]; then
			scope="${BASH_REMATCH[2]#(}"
			text="${scope:+**${scope%)}:** }${BASH_REMATCH[4]}"
		fi
	fi
	if [ -n "$bang" ] || grep -q '^BREAKING[ -]CHANGE:' <<<"$body"; then
		text="**BREAKING:** $text"
	fi
	sections[$type]+="- $text ($(link "$sha"))"$'\n'
done < <(git log --no-merges --format='%H%x1f%s%x1f%b%x1e' "$range")

any=""
for t in "${order[@]}"; do
	[ -n "${sections[$t]:-}" ] || continue
	any=1
	printf '\n### %s\n\n%s' "${titles[$t]}" "${sections[$t]}"
done
[ -n "$any" ] || printf '\nNo source changes (rebuild, see the versions above).\n'

if [ -n "$repo" ]; then
	printf '\nFull history: [CHANGELOG.md](https://github.com/%s/blob/%s/CHANGELOG.md)\n' "$repo" "$head"
fi
