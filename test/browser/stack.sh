#!/bin/sh
# Starts headscale and hsadmin for scripts/browser-check.sh (in-container).
set -e
mkdir -p /tmp/hs
cp /stack/headscale.yaml /tmp/hs/config.yaml
cp /stack/derp.yaml /tmp/hs/derp.yaml
hs="/headscale -c /tmp/hs/config.yaml"
$hs serve > /out/headscale.log 2>&1 &
for _ in $(seq 1 100); do [ -S /tmp/hs/headscale.sock ] && break; sleep 0.1; done
$hs users create anna >/dev/null
# A 10-day key, so the UI shows its expiry warning. Only this container sees it.
HSADMIN_API_KEY=$($hs apikeys create --expiration 10d)
export HSADMIN_API_KEY
$hs debug create-node --name laptop --user anna --key hskey-authreq-browsertest0000000000001 >/dev/null
$hs auth register --auth-id hskey-authreq-browsertest0000000000001 --user anna >/dev/null
/hsd -no-browser -config-dir /tmp/c > /out/hsd.log 2>&1 &
for _ in $(seq 1 50); do grep -q 'Sign-in link' /out/hsd.log 2>/dev/null && break; sleep 0.1; done
sed -n 's/^Sign-in link.*: //p' /out/hsd.log > /out/launch.url
# The same binary in server mode (as in the NAS container) on another port.
HSADMIN_SERVER=http://127.0.0.1:18080 /hsd -mode server -listen 127.0.0.1:47801 -config-dir /tmp/s > /out/hsd-server.log 2>&1 &
for _ in $(seq 1 50); do grep -q 'setup-password' /out/hsd-server.log 2>/dev/null && break; sleep 0.1; done
sed -n 's|^  http://<address>:47801\(/setup-password?t=.*\)$|http://127.0.0.1:47801\1|p' /out/hsd-server.log > /out/setup.url
echo "stack ready"
# The driver stops and starts headscale through these files.
while sleep 0.1; do
	if [ -e /out/hs-stop ]; then
		pkill -f 'config.yaml serve' || true
		while pgrep -f 'config.yaml serve' >/dev/null; do sleep 0.1; done
		rm -f /out/hs-stop
	fi
	if [ -e /out/hs-start ]; then
		rm -f /out/hs-start
		$hs serve >> /out/headscale.log 2>&1 &
	fi
done
