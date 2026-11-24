#!/bin/bash
set -e

action="$1"
if [[ "$action" != add && "$action" != del ]]; then
	echo 'Usage: adguard-egress.sh add|del' >&2
	exit 2
fi

uid="$(id -u antizapret-dns)"
# The upstream profile uses DoH over HTTP/3 and Quad9's alternate DoT port.
# Keep port 5353 for installations with the previous AdGuard Home configuration.
for transport in udp:443 tcp:8853 udp:5353 tcp:5353; do
	selector=(iif lo uidrange "$uid-$uid" ipproto "${transport%:*}" dport "${transport#*:}")
	if [[ "$action" == add ]]; then
		ip -4 rule add pref 116 "${selector[@]}" unreachable
		ip -4 rule add pref 115 "${selector[@]}" lookup 51831
	else
		ip -4 rule del pref 115 "${selector[@]}" lookup 51831 2>/dev/null || true
		ip -4 rule del pref 116 "${selector[@]}" unreachable 2>/dev/null || true
	fi
done
