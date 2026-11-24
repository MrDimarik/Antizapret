#!/bin/bash
set -e

cd /root/antizapret
source setup
source /etc/antizapret-upstream.env

[[ "$ALTERNATIVE_CLIENT_IP" == 'y' ]] && IP="${CLIENT_IP:-172}" || IP=10
CLIENT_NET="$IP.28.0.0/15"
UPSTREAM_ADDRESS="$ANTIZAPRET_UPSTREAM_ADDRESS/32"
UPSTREAM_DEVICE=az-upstream
ROUTE_TABLE=51831

policy_rules() {
	local action="$1" segment subnet
	ip -4 rule "$action" pref 110 from "$CLIENT_NET" to "$CLIENT_NET" lookup main
	for segment in 28 29; do
		for subnet in 9.0/24 32.0/21; do
			ip -4 rule "$action" pref 111 from "$IP.$segment.$subnet" lookup main
			ip -4 rule "$action" pref 112 from "$IP.$segment.$subnet" unreachable
		done
	done
	ip -4 rule "$action" pref 113 from "$CLIENT_NET" lookup "$ROUTE_TABLE"
	ip -4 rule "$action" pref 114 from "$UPSTREAM_ADDRESS" lookup "$ROUTE_TABLE"
}

case "$1" in
	up)
		ip -4 route replace unreachable default metric 32767 table "$ROUTE_TABLE"
		policy_rules add
		wg-quick up "$UPSTREAM_DEVICE"
		ip -4 route replace default dev "$UPSTREAM_DEVICE" src "$ANTIZAPRET_UPSTREAM_ADDRESS" metric 100 table "$ROUTE_TABLE"
		;;
	down)
		if ip link show dev "$UPSTREAM_DEVICE" &>/dev/null; then
			wg-quick down "$UPSTREAM_DEVICE" || ip link delete dev "$UPSTREAM_DEVICE"
		fi
		policy_rules del 2>/dev/null || true
		ip -4 route del unreachable default metric 32767 table "$ROUTE_TABLE" 2>/dev/null || true
		;;
	*)
		echo 'Usage: upstream.sh up|down' >&2
		exit 2
		;;
esac
