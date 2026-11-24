#!/bin/bash
set -e

interface="$2"
port="$3"
endpoint=162.159.192.1
upstream_port=2408

dnat=(PREROUTING -i "$interface" -p udp --dport "$port" -m addrtype --dst-type LOCAL
	-j DNAT --to-destination "$endpoint:$upstream_port")
snat=(POSTROUTING -o "$interface" -p udp -d "$endpoint" --dport "$upstream_port"
	-m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport "$port" -j MASQUERADE)

case "$1" in
	add)
		iptables -w -t nat -C "${snat[@]}" 2>/dev/null || iptables -w -t nat -A "${snat[@]}"
		iptables -w -t nat -C "${dnat[@]}" 2>/dev/null || iptables -w -t nat -A "${dnat[@]}"
		;;
	del)
		iptables -w -t nat -D "${dnat[@]}" 2>/dev/null || true
		iptables -w -t nat -D "${snat[@]}" 2>/dev/null || true
		;;
	*)
		echo 'Usage: warp-forward.sh add|del INTERFACE UDP_PORT' >&2
		exit 2
		;;
esac
