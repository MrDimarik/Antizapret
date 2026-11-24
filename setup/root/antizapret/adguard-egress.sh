#!/bin/bash
set -e

action="$1"
if [[ "$action" != add && "$action" != del ]]; then
	echo 'Usage: adguard-egress.sh add|del' >&2
	exit 2
fi

uid="$(id -u antizapret-dns)"
# Route the upstream profile by its configured ports, then translate to Quad9's standard ports.
if [[ "$action" == add ]]; then
	nft -f - <<EOF
table ip antizapret_adguard {
	chain output {
		type nat hook output priority dstnat; policy accept;
		meta skuid $uid tcp dport 10443 dnat to :443
		meta skuid $uid tcp dport 10853 dnat to :853
	}
}
EOF
else
	nft delete table ip antizapret_adguard 2>/dev/null || true
fi

# Keep port 5353 for installations with the previous AdGuard Home configuration.
for transport in tcp:10443 tcp:10853 udp:5353 tcp:5353; do
	selector=(iif lo uidrange "$uid-$uid" ipproto "${transport%:*}" dport "${transport#*:}")
	if [[ "$action" == add ]]; then
		ip -4 rule add pref 116 "${selector[@]}" unreachable
		ip -4 rule add pref 115 "${selector[@]}" lookup 51831
	else
		ip -4 rule del pref 115 "${selector[@]}" lookup 51831 2>/dev/null || true
		ip -4 rule del pref 116 "${selector[@]}" unreachable 2>/dev/null || true
	fi
done
