#!/bin/sh
# Builds the container image and checks it as a NAS would run it, offline:
# headscale runs in one container with --network none, the hsadmin image
# joins its network namespace (as Unraid's user, 99:100, with an anonymous
# /config volume). busybox wget plays the browser.
#
# Usage: scripts/container-check.sh [headscale binary]
#   Default: $HEADSCALE_BIN, else .cache/headscale/headscale (scripts/fetch-headscale.sh).
#   Set IMAGE=<ref> to check an image that is already built instead.
set -eu

ALPINE_IMAGE="alpine:3@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc"
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
HS="${1:-${HEADSCALE_BIN:-$REPO_ROOT/.cache/headscale/headscale}}"
[ -x "$HS" ] || { echo "container-check: no headscale binary (run scripts/fetch-headscale.sh)" >&2; exit 1; }
HS=$(cd "$(dirname "$HS")" && pwd)/$(basename "$HS")

if [ -z "${IMAGE:-}" ]; then
	IMAGE="hsadmin:check"
	docker buildx build --target image --build-arg VERSION=check --load -t "$IMAGE" "$REPO_ROOT"
fi

stack="hsa-cstack-$$"
app="hsa-capp-$$"
trap 'docker rm -f "$app" "$stack" >/dev/null 2>&1 || true' EXIT
fail() { echo "container-check: FAIL: $*" >&2; docker logs "$app" >&2 2>&1 || true; exit 1; }
ok() { echo "container-check: ok: $*"; }

# headscale with one user and one machine, plus an API key for hsadmin.
docker run -d --name "$stack" --network none --user "$(id -u):$(id -g)" \
	-v "$REPO_ROOT/test/browser:/stack:ro" -v "$HS:/headscale:ro" \
	"$ALPINE_IMAGE" sh -c '
		set -e
		mkdir -p /tmp/hs
		cp /stack/headscale.yaml /tmp/hs/config.yaml
		cp /stack/derp.yaml /tmp/hs/derp.yaml
		hs="/headscale -c /tmp/hs/config.yaml"
		$hs serve > /tmp/hs/log 2>&1 &
		for _ in $(seq 1 100); do [ -S /tmp/hs/headscale.sock ] && break; sleep 0.1; done
		$hs users create anna >/dev/null
		$hs debug create-node --name laptop --user anna --key hskey-authreq-containerchk000000000001 >/dev/null
		$hs auth register --auth-id hskey-authreq-containerchk000000000001 --user anna >/dev/null
		$hs apikeys create --expiration 30d > /tmp/hs/apikey
		exec sleep infinity' >/dev/null
for _ in $(seq 1 100); do docker exec "$stack" test -s /tmp/hs/apikey 2>/dev/null && break; sleep 0.2; done
key=$(docker exec "$stack" cat /tmp/hs/apikey) || fail "headscale did not start"

# The image as an Unraid template would start it (its default user 99:100).
docker run -d --name "$app" --network "container:$stack" \
	-e HSADMIN_SERVER=http://127.0.0.1:18080 -e HSADMIN_API_KEY="$key" -e TZ=Europe/Berlin \
	--health-interval 1s --health-start-period 1s "$IMAGE" >/dev/null

base=http://127.0.0.1:47800
get() { docker exec "$stack" wget -qO- "$@"; }
# post <path> <data> [cookie]: prints the raw response (headers and body).
# Raw HTTP through busybox nc: busybox wget stops reading headers at
# Location (so it never shows Set-Cookie) and re-posts on redirects.
post() {
	printf 'POST %s HTTP/1.0\r\nHost: 127.0.0.1:47800\r\nOrigin: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n%b\r\n%s' \
		"$1" "$base" "${#2}" "${3:+Cookie: $3\r\n}" "$2" |
		docker exec -i "$stack" nc -w 5 127.0.0.1 47800 || true
}

# rawget <path>: the raw response, also for error statuses (wget hides those).
rawget() {
	printf 'GET %s HTTP/1.0\r\nHost: 127.0.0.1:47800\r\n\r\n' "$1" |
		docker exec -i "$stack" nc -w 5 127.0.0.1 47800 || true
}

for _ in $(seq 1 50); do
	[ "$(docker inspect -f '{{.State.Health.Status}}' "$app")" = healthy ] && break
	sleep 0.2
done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$app")" = healthy ] || fail "health check"
ok "health check (hsadmin healthcheck in a scratch image)"

[ "$(docker inspect -f '{{.Config.User}}' "$app")" = "99:100" ] || fail "image user"
get "$base/__hsa/ping" | grep -q '"hsadmin"' || fail "ping"

link=$(docker logs "$app" 2>&1 | sed -n 's|^  http://<address>:47800\(/setup-password?t=[A-Za-z0-9_-]*\)$|\1|p' | tail -1)
[ -n "$link" ] || fail "no setup link in the log"
ok "setup link in the log"

get "$base/machines" | grep -q 'No password is set yet' || fail "signed-out request does not end on the login page"
ok "signed out: redirected to the login page"

token=${link#*t=}
pw="container check password"
out=$(post /setup-password "t=$token&new=container+check+password&repeat=container+check+password")
echo "$out" | grep -q 'Set-Cookie: hsa_session=' || fail "setting the password: $out"
rawget "$link" | grep -q 'already used' || fail "setup link works twice"
ok "password set through the link (once only)"

out=$(post /login "password=wrong+password+here")
echo "$out" | grep -q 'Wrong password' || fail "wrong password: $out"
out=$(post /login "password=container+check+password")
cookie=$(echo "$out" | sed -n 's/.*Set-Cookie: \(hsa_session=[^;]*\);.*/\1/p' | head -1)
[ -n "$cookie" ] || fail "login: $out"
ok "login"

for _ in $(seq 1 50); do
	page=$(docker exec "$stack" wget -qO- --header "Cookie: $cookie" "$base/machines")
	echo "$page" | grep -q 'laptop' && break
	sleep 0.2
done
echo "$page" | grep -q 'laptop' || fail "machine list (API key and server from the environment)"
echo "$page" | grep -q 'action="/logout"' || fail "no sign-out button"
ok "machine list with the key from HSADMIN_API_KEY"

# Sessions and the password live in /config and survive a restart.
docker restart "$app" >/dev/null
for _ in $(seq 1 50); do get "$base/__hsa/ping" >/dev/null 2>&1 && break; sleep 0.2; done
# Signed in at once (sign-out button); the machines follow the first poll.
docker exec "$stack" wget -qO- --header "Cookie: $cookie" "$base/machines" | grep -q 'action="/logout"' || fail "session lost on restart"
for _ in $(seq 1 50); do
	docker exec "$stack" wget -qO- --header "Cookie: $cookie" "$base/machines" | grep -q 'laptop' && break
	sleep 0.2
done
docker exec "$stack" wget -qO- --header "Cookie: $cookie" "$base/machines" | grep -q 'laptop' || fail "no machines after restart"
ok "session kept across a restart"

docker exec "$app" /hsadmin reset-password | grep -q 'Password removed' || fail "reset-password"
docker restart "$app" >/dev/null
for _ in $(seq 1 50); do get "$base/__hsa/ping" >/dev/null 2>&1 && break; sleep 0.2; done
docker logs "$app" 2>&1 | grep -c '/setup-password?t=' | grep -q '^2$' || fail "no new setup link after reset"
docker exec "$stack" wget -qO- --header "Cookie: $cookie" "$base/machines" | grep -q 'No password is set yet' || fail "session kept after reset"
ok "reset-password: sessions ended, new setup link"

echo "container-check: all checks passed"
