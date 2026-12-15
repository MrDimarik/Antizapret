#!/bin/bash
set -eo pipefail

cd /root/antizapret
source setup
source /etc/antizapret-upstream.env

[[ "$ALTERNATIVE_CLIENT_IP" == 'y' ]] && IP="${CLIENT_IP:-172}" || IP=10
CLIENT_NET="$IP.28.0.0/15"
UPSTREAM_ADDRESS="$ANTIZAPRET_UPSTREAM_ADDRESS/32"
UPSTREAM_DEVICE=az-upstream
UPSTREAM_CONFIG=/etc/wireguard/az-upstream.conf
TRANSPORT_CONFIG=/etc/wireguard/az-wg-hop.conf
TRANSPORT_DISABLED=/etc/wireguard/az-wg-hop.disabled
TRANSPORT_NAMESPACE=az-wg-transport
TRANSPORT_DEVICE=az-wg-hop
ROUTE_TABLE=51831

profile_field() {
	awk -F ' *= *' -v key="$1" '$1 == key {print $2; exit}' "$2"
}

prepare_chained_upstream() {
	local destination_namespace="$1" transport_mtu="$2" endpoint endpoint_address transport_address
	endpoint="$(profile_field Endpoint "$UPSTREAM_CONFIG")"
	endpoint_address="$(getent ahostsv4 "${endpoint%:*}" | awk 'NR == 1 {print $1}')"
	[[ -n "$endpoint_address" ]] || return 1
	transport_address="$(profile_field Address "$TRANSPORT_CONFIG")"

	# Each WireGuard socket stays in the namespace where its interface was created.
	ip netns add "$TRANSPORT_NAMESPACE"
	ip link add "$TRANSPORT_DEVICE" type wireguard
	wg-quick strip "$TRANSPORT_CONFIG" | wg setconf "$TRANSPORT_DEVICE" /dev/stdin
	ip link set "$TRANSPORT_DEVICE" netns "$TRANSPORT_NAMESPACE"
	ip -n "$TRANSPORT_NAMESPACE" link set lo up
	ip -n "$TRANSPORT_NAMESPACE" -4 address add "$transport_address" dev "$TRANSPORT_DEVICE"
	ip -n "$TRANSPORT_NAMESPACE" link set "$TRANSPORT_DEVICE" mtu "$transport_mtu" up
	ip -n "$TRANSPORT_NAMESPACE" -4 route add default dev "$TRANSPORT_DEVICE"

	ip -n "$TRANSPORT_NAMESPACE" link add "$UPSTREAM_DEVICE" type wireguard
	wg-quick strip "$UPSTREAM_CONFIG" |
		sed -E "s|^Endpoint *=.*|Endpoint = $endpoint_address:${endpoint##*:}|" |
		ip netns exec "$TRANSPORT_NAMESPACE" wg setconf "$UPSTREAM_DEVICE" /dev/stdin
	ip -n "$TRANSPORT_NAMESPACE" link set "$UPSTREAM_DEVICE" netns "$destination_namespace"
}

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
		if [[ -f "$TRANSPORT_CONFIG" && ! -e "$TRANSPORT_DISABLED" ]]; then
			transport_mtu="$(profile_field MTU "$TRANSPORT_CONFIG")"
			upstream_mtu="$(profile_field MTU "$UPSTREAM_CONFIG")"
			transport_mtu="${transport_mtu:-1420}"
			upstream_mtu="${upstream_mtu:-1420}"
			# IPv4, UDP and WireGuard add 60 bytes inside the transport tunnel.
			if (( upstream_mtu > transport_mtu - 60 )); then upstream_mtu=$((transport_mtu - 60)); fi
			prepare_chained_upstream "$$" "$transport_mtu"
			ip -4 address add "$UPSTREAM_ADDRESS" dev "$UPSTREAM_DEVICE"
			ip link set "$UPSTREAM_DEVICE" mtu "$upstream_mtu" up
		else
			wg-quick up "$UPSTREAM_DEVICE"
		fi
		ip -4 route replace default dev "$UPSTREAM_DEVICE" src "$ANTIZAPRET_UPSTREAM_ADDRESS" metric 100 table "$ROUTE_TABLE"
		;;
	down)
		if [[ -e "/run/netns/$TRANSPORT_NAMESPACE" ]]; then
			ip link delete dev "$UPSTREAM_DEVICE" 2>/dev/null || true
			ip link delete dev "$TRANSPORT_DEVICE" 2>/dev/null || true
			ip -n "$TRANSPORT_NAMESPACE" link delete dev "$TRANSPORT_DEVICE" 2>/dev/null || true
			ip netns delete "$TRANSPORT_NAMESPACE"
		elif ip link show dev "$UPSTREAM_DEVICE" &>/dev/null; then
			wg-quick down "$UPSTREAM_DEVICE" || ip link delete dev "$UPSTREAM_DEVICE"
		fi
		policy_rules del 2>/dev/null || true
		ip -4 route del unreachable default metric 32767 table "$ROUTE_TABLE" 2>/dev/null || true
		;;
	direct)
		touch -- "$TRANSPORT_DISABLED"
		systemctl restart antizapret-upstream.service
		;;
	chained)
		if [[ ! -s "$TRANSPORT_CONFIG" ]]; then
			echo 'First-hop WireGuard profile is missing.' >&2
			exit 1
		fi
		rm -f -- "$TRANSPORT_DISABLED"
		systemctl restart antizapret-upstream.service
		;;
	*)
		echo 'Usage: upstream.sh up|down|direct|chained' >&2
		exit 2
		;;
esac
