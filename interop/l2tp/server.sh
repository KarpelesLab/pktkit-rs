#!/bin/sh
# Real L2TP/IPsec servers for tests/l2tp_interop.rs and the ipsec interop
# test: strongSwan, xl2tpd and pppd, run as root inside a network namespace.
#
# The namespace matters for IPsec: charon installs xfrm policies for the
# client's address, and on a shared stack they would also catch the
# client's own userspace ESP-in-UDP traffic. Inside the namespace they
# apply only to the server side of a veth pair; the unprivileged client
# talks to it from the host side.
#
#   sudo interop/l2tp/server.sh setup        # namespace, veth, configs
#   sudo interop/l2tp/server.sh xl2tpd       # (re)start xl2tpd + pppd
#   sudo interop/l2tp/server.sh ipsec        # (re)start charon
#   sudo interop/l2tp/server.sh echo         # UDP echo on 1701 (no xl2tpd)
#   sudo interop/l2tp/server.sh services     # HTTP + DNS behind the PPP link
#   sudo interop/l2tp/server.sh kick-ppp     # end every PPP session (pppd)
#   sudo interop/l2tp/server.sh stop <xl2tpd|ipsec|echo|services>
#   sudo interop/l2tp/server.sh logs         # print every server log
#
# Debian/Ubuntu packages: strongswan strongswan-starter
# libstrongswan-standard-plugins (3DES, via openssl) xl2tpd ppp
# dnsmasq-base.
set -eu

NS=pktkit
HOST_IP=10.99.0.1
SERVER_IP=10.99.0.2
PSK=${PKTKIT_IPSEC_PSK:-pktkit-interop-psk}
PPP_LOCAL=192.168.42.1
POOL_START=192.168.42.10
POOL_END=192.168.42.50
DNS1=10.99.0.53
DNS2=10.99.0.54
# What a VPN client reaches through the tunnel: an HTTP server, and the
# DNS server pppd hands out (DNS1), which alone knows SERVICE_NAME. Both
# addresses live on the namespace's loopback, so only traffic routed into
# the namespace, i.e. out of a PPP session, gets there.
SERVICE_IP=10.99.0.80
SERVICE_NAME=service.pktkit.test
SERVICE_BODY="pktkit interop: hello through the tunnel"
WWW=/var/lib/pktkit-www
HERE=$(cd "$(dirname "$0")" && pwd)
LOGS=/var/log

in_ns() { ip netns exec "$NS" "$@"; }

render() {
	sed -e "s|@SERVER_IP@|$SERVER_IP|g" -e "s|@PSK@|$PSK|g" \
		-e "s|@PPP_LOCAL@|$PPP_LOCAL|g" -e "s|@POOL_START@|$POOL_START|g" \
		-e "s|@POOL_END@|$POOL_END|g" -e "s|@DNS1@|$DNS1|g" \
		-e "s|@DNS2@|$DNS2|g" "$HERE/$1" >"$2"
}

wait_for() {
	what=$1
	shift
	i=0
	until "$@" >/dev/null 2>&1; do
		i=$((i + 1))
		if [ "$i" -ge 50 ]; then
			echo "timed out waiting for $what" >&2
			return 1
		fi
		sleep 0.2
	done
}

udp_listening() { in_ns ss -Hlun "sport = :$1" | grep -q .; }
tcp_listening() { in_ns ss -Hltn "sport = :$1" | grep -q .; }

setup() {
	# The packages start their own daemons in the root namespace; they
	# would hold the pid files and control sockets ours need.
	systemctl stop strongswan-starter ipsec strongswan xl2tpd 2>/dev/null || true
	pkill -x charon 2>/dev/null || true
	pkill -x xl2tpd 2>/dev/null || true
	# The Ubuntu AppArmor profile confines charon's file access (our log)
	# and is not what is under test.
	for p in /etc/apparmor.d/usr.lib.ipsec.charon /etc/apparmor.d/usr.lib.ipsec.stroke; do
		[ -f "$p" ] && apparmor_parser -R "$p" 2>/dev/null || true
	done
	for m in ppp_generic ppp_async ppp_synctty l2tp_core l2tp_ppp esp4 xfrm_user af_key; do
		modprobe "$m" 2>/dev/null || echo "note: no module $m"
	done

	ip netns del "$NS" 2>/dev/null || true
	ip link del veth-pkt 2>/dev/null || true
	ip netns add "$NS"
	ip link add veth-pkt type veth peer name veth-srv
	ip link set veth-srv netns "$NS"
	ip addr add "$HOST_IP/24" dev veth-pkt
	ip link set veth-pkt up
	in_ns ip link set lo up
	in_ns ip addr add "$SERVER_IP/24" dev veth-srv
	in_ns ip link set veth-srv up
	wait_for "veth" ping -c1 -W1 "$SERVER_IP"

	render ipsec.conf /etc/ipsec.conf
	render ipsec.secrets /etc/ipsec.secrets
	chmod 600 /etc/ipsec.secrets
	render strongswan-pktkit.conf /etc/strongswan.d/zz-pktkit.conf
	mkdir -p /etc/xl2tpd /etc/ppp /var/run/xl2tpd
	render xl2tpd.conf /etc/xl2tpd/xl2tpd.conf
	render options.xl2tpd /etc/ppp/options.xl2tpd
	render pap-secrets /etc/ppp/pap-secrets
	render chap-secrets /etc/ppp/chap-secrets
	chmod 600 /etc/ppp/pap-secrets /etc/ppp/chap-secrets
	echo "server namespace $NS at $SERVER_IP, host side $HOST_IP"
}

start_ipsec() {
	stop_ipsec
	in_ns ipsec start
	wait_for "charon" ipsec status
	ipsec statusall
}

stop_ipsec() {
	if ipsec status >/dev/null 2>&1; then
		ipsec stop || true
	fi
	pkill -x charon 2>/dev/null || true
	pkill -x starter 2>/dev/null || true
	rm -f /var/run/charon.pid /var/run/starter.charon.pid
	in_ns ip xfrm state flush || true
	in_ns ip xfrm policy flush || true
}

start_xl2tpd() {
	stop_xl2tpd
	stop_echo
	mkdir -p /var/run/xl2tpd
	in_ns setsid xl2tpd -D -c /etc/xl2tpd/xl2tpd.conf -p /var/run/xl2tpd-pktkit.pid \
		>>"$LOGS/xl2tpd.log" 2>&1 </dev/null &
	wait_for "xl2tpd" udp_listening 1701
}

stop_xl2tpd() {
	pkill -x xl2tpd 2>/dev/null || true
	pkill -x pppd 2>/dev/null || true
	i=0
	while pgrep -x xl2tpd >/dev/null && [ "$i" -lt 25 ]; do
		sleep 0.2
		i=$((i + 1))
	done
	rm -f /var/run/xl2tpd-pktkit.pid
}

start_echo() {
	stop_echo
	stop_xl2tpd
	in_ns setsid python3 -u "$HERE/udp-echo.py" >>"$LOGS/udp-echo.log" 2>&1 </dev/null &
	echo $! >/var/run/pktkit-udp-echo.pid
	wait_for "udp echo" udp_listening 1701
}

stop_echo() {
	if [ -f /var/run/pktkit-udp-echo.pid ]; then
		kill "$(cat /var/run/pktkit-udp-echo.pid)" 2>/dev/null || true
		rm -f /var/run/pktkit-udp-echo.pid
	fi
	pkill -f udp-echo.py 2>/dev/null || true
}

start_services() {
	stop_services
	in_ns ip addr replace "$DNS1/32" dev lo
	in_ns ip addr replace "$SERVICE_IP/32" dev lo
	mkdir -p "$WWW"
	echo "$SERVICE_BODY" >"$WWW/index.html"
	in_ns setsid python3 -u -m http.server --bind "$SERVICE_IP" --directory "$WWW" 80 \
		>>"$LOGS/http.log" 2>&1 </dev/null &
	echo $! >/var/run/pktkit-http.pid
	in_ns setsid dnsmasq --keep-in-foreground --no-resolv --no-hosts --bind-interfaces \
		--listen-address="$DNS1" --address="/$SERVICE_NAME/$SERVICE_IP" \
		--user=root --pid-file --log-queries --log-facility=- \
		>>"$LOGS/dnsmasq.log" 2>&1 </dev/null &
	echo $! >/var/run/pktkit-dnsmasq.pid
	wait_for "http server" tcp_listening 80
	wait_for "dns server" udp_listening 53
}

stop_services() {
	for p in http dnsmasq; do
		if [ -f "/var/run/pktkit-$p.pid" ]; then
			kill "$(cat "/var/run/pktkit-$p.pid")" 2>/dev/null || true
			rm -f "/var/run/pktkit-$p.pid"
		fi
	done
}

# pppd's SIGTERM handler sends an LCP Terminate-Request; xl2tpd then
# clears the call and keeps the tunnel.
kick_ppp() {
	pkill -x pppd
	i=0
	while pgrep -x pppd >/dev/null && [ "$i" -lt 25 ]; do
		sleep 0.2
		i=$((i + 1))
	done
}

show() {
	echo "===== $1"
	if [ -f "$1" ]; then cat "$1"; else echo "(none)"; fi
}

logs() {
	# The artifact upload runs unprivileged.
	chmod a+r "$LOGS"/charon.log "$LOGS"/xl2tpd.log "$LOGS"/pppd.log "$LOGS"/udp-echo.log \
		"$LOGS"/http.log "$LOGS"/dnsmasq.log 2>/dev/null || true
	show "$LOGS/charon.log"
	show "$LOGS/xl2tpd.log"
	show "$LOGS/pppd.log"
	show "$LOGS/udp-echo.log"
	show "$LOGS/http.log"
	show "$LOGS/dnsmasq.log"
	echo "===== ipsec statusall"
	ipsec statusall 2>&1 || true
	echo "===== xfrm state / policy (server namespace)"
	in_ns ip -s xfrm state 2>&1 || true
	in_ns ip xfrm policy 2>&1 || true
	echo "===== addresses (server namespace)"
	in_ns ip addr 2>&1 || true
	echo "===== sockets (server namespace)"
	in_ns ss -anup 2>&1 || true
	echo "===== journal (charon, xl2tpd, pppd)"
	journalctl --no-pager -n 300 -t charon -t ipsec -t xl2tpd -t pppd 2>&1 || true
	echo "===== dmesg"
	dmesg 2>&1 | tail -n 50 || true
}

case "${1:-}" in
setup) setup ;;
ipsec) start_ipsec ;;
xl2tpd) start_xl2tpd ;;
echo) start_echo ;;
services) start_services ;;
kick-ppp) kick_ppp ;;
stop)
	case "${2:-}" in
	ipsec) stop_ipsec ;;
	xl2tpd) stop_xl2tpd ;;
	echo) stop_echo ;;
	services) stop_services ;;
	*) echo "stop what?" >&2 && exit 2 ;;
	esac
	;;
logs) logs ;;
*)
	echo "usage: $0 setup|ipsec|xl2tpd|echo|services|kick-ppp|stop <what>|logs" >&2
	exit 2
	;;
esac
