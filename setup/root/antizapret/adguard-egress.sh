#!/bin/bash
set -e

action="$1"
if [[ "$action" != add && "$action" != del ]]; then
	echo 'Usage: adguard-egress.sh add|del' >&2
	exit 2
fi

uid="$(id -u antizapret-dns)"
for protocol in udp tcp; do
	selector=(iif lo uidrange "$uid-$uid" ipproto "$protocol" dport 5353)
	if [[ "$action" == add ]]; then
		ip -4 rule add pref 116 "${selector[@]}" unreachable
		ip -4 rule add pref 115 "${selector[@]}" lookup 51831
	else
		ip -4 rule del pref 115 "${selector[@]}" lookup 51831 2>/dev/null || true
		ip -4 rule del pref 116 "${selector[@]}" unreachable 2>/dev/null || true
	fi
done
