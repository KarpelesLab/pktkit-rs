#!/bin/sh
# The L2TP/IPsec + SOCKS scenario of examples/topology/l2tp-socks.toml, end
# to end against the servers of server.sh: `pktkit run` on that example,
# pointed at the server namespace, then curl through the SOCKS proxy to the
# HTTP server behind the PPP link, by address and by a name only the
# tunnel's DNS server knows. Then the server drops the PPP session and the
# same must work again once the VPN has reconnected by itself.
#
#   interop/l2tp/socks-e2e.sh target/debug/pktkit
#
# Runs unprivileged except for `sudo -n server.sh kick-ppp`. Needs the
# servers (setup, services, xl2tpd, ipsec) running.
set -eu

PKTKIT=$1
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${RUNNER_TEMP:-/tmp}/pktkit-socks-e2e
SERVER_IP=10.99.0.2
PSK=${PKTKIT_IPSEC_PSK:-pktkit-interop-psk}
SERVICE_IP=10.99.0.80
SERVICE_NAME=service.pktkit.test
SERVICE_BODY="pktkit interop: hello through the tunnel"
PROXY=127.0.0.1:1080

mkdir -p "$WORK"
SPEC=$WORK/spec.toml
LOG=$WORK/pktkit.log
: >"$LOG"

# The example as shipped, with the placeholders replaced: what a user who
# copied it would run. Its secrets stay where the example keeps them: the
# PSK in vpn.psk beside the spec, the password in $VPN_PASSWORD.
sed -e "s|^server = .*|server = \"$SERVER_IP\"|" \
	-e 's|^username = .*|username = "msuser"|' \
	-e 's|^reconnect_max = .*|reconnect_max = "4s"|' \
	"$HERE/../../examples/topology/l2tp-socks.toml" >"$SPEC"
for want in "server = \"$SERVER_IP\"" 'username = "msuser"' \
	'psk = { file = "vpn.psk" }' 'password = { env = "VPN_PASSWORD" }'; do
	grep -qF "$want" "$SPEC" || {
		echo "the example's layout changed: no '$want' in the spec" >&2
		exit 1
	}
done
(umask 077 && printf '%s\n' "$PSK" >"$WORK/vpn.psk")
export VPN_PASSWORD=mspass
echo "===== spec"
cat "$SPEC"
"$PKTKIT" check --strict "$SPEC" || {
	echo "pktkit check --strict rejected the spec" >&2
	exit 1
}

"$PKTKIT" run -v "$SPEC" >>"$LOG" 2>&1 &
PID=$!

fail() {
	echo "FAILED: $*" >&2
	echo "===== pktkit log" >&2
	cat "$LOG" >&2
	exit 1
}

cleanup() {
	if kill -0 "$PID" 2>/dev/null; then
		kill -INT "$PID" 2>/dev/null || true
		sleep 1
		kill -KILL "$PID" 2>/dev/null || true
	fi
}
trap cleanup EXIT

# GET $1 through the proxy until the body is right, for up to $2 seconds.
fetch() {
	url=$1
	limit=$2
	start=$(date +%s)
	while :; do
		kill -0 "$PID" 2>/dev/null || fail "pktkit exited"
		if body=$(curl -fsS --max-time 10 --socks5-hostname "$PROXY" "$url" 2>"$WORK/curl.err"); then
			case $body in
			*"$SERVICE_BODY"*)
				echo "GET $url through the proxy: $body"
				return 0
				;;
			*) fail "GET $url: unexpected body: $body" ;;
			esac
		fi
		if [ $(($(date +%s) - start)) -ge "$limit" ]; then
			cat "$WORK/curl.err" >&2
			fail "GET $url through the proxy did not succeed in ${limit}s"
		fi
		sleep 1
	done
}

check_all() {
	fetch "http://$SERVICE_IP/" "$1"
	fetch "http://$SERVICE_NAME/" 30
}

# Count the VPN's "up" / "down" lines in the log.
ups() { grep -c 'pktkit: vpn: up, address' "$LOG" || true; }
downs() { grep -c 'pktkit: vpn: down:' "$LOG" || true; }

# wait_log <what> <command> <at least>: up to 60 s.
wait_log() {
	i=0
	while [ "$($2)" -lt "$3" ]; do
		i=$((i + 1))
		[ "$i" -le 60 ] || fail "no $1 line in the log after 60s"
		sleep 1
	done
}

check_all 90
[ "$(ups)" -ge 1 ] || fail "traffic flowed, but no link-up line in the log"

echo "===== server drops the PPP session"
sudo -n "$HERE/server.sh" kick-ppp
# The VPN backs off and reconnects; the NAT takes the new address and the
# vclient the DNS servers again.
wait_log "link-down" downs 1
wait_log "second link-up" ups 2
check_all 60

echo "===== pktkit log"
cat "$LOG"
echo "socks e2e: ok"
