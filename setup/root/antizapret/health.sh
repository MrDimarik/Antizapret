#!/bin/bash
# Called by the systemd timer. Local checks only: an ISP or Quad9 outage must
# never cause us to repeatedly restart a healthy service.
set -eu
export LC_ALL=C
cd /root/antizapret
state=/run/antizapret
[[ -d "$state" ]] || exit 0

upstream_ok() {
	ip -o link show up dev az-upstream 2>/dev/null | grep -q 'az-upstream:' &&
		ip -4 route show table 51831 default dev az-upstream 2>/dev/null | grep -q '^default '
}

dns_ok() {
	local host mode answer
	[[ -s "$state/dns.ready" ]] || return 1
	nft list chain ip antizapret mapping_hook 2>/dev/null | grep -q 'map @mapping' || return 1
	nft list chain ip antizapret direct_route 2>/dev/null | grep -q '@direct_mapping' || return 1
	for host in 127.1.1.1 127.2.2.2 127.11.11.11 127.12.12.12; do
		for mode in +notcp +tcp; do
			answer=$(dig @"$host" localhost. A +short +tries=1 +time=2 "$mode" 2>/dev/null) || return 1
			[[ "$answer" == 127.0.0.1 ]] || return 1
		done
	done
}

check_service() {
	local unit=$1 probe=$2 marker="$state/$1.unhealthy" now since
	# Respect explicit stops and ongoing deployments.
	if ! systemctl is-active --quiet "$unit" || "$probe"; then
		rm -f -- "$marker"
		return 0
	fi
	read -r now _ </proc/uptime
	now=${now%%.*}
	if [[ -f "$marker" ]] && read -r since <"$marker" && [[ "$since" =~ ^[0-9]+$ ]]; then
		(( now - since >= 60 )) || return 0
		echo "$unit failed consecutive local checks. Attempting recovery." >&2
		rm -f -- "$marker"
		systemctl --no-block try-restart "$unit"
	else
		printf '%s\n' "$now" >"$marker"
		echo "Local check for $unit failed. Will verify again next interval." >&2
	fi
}

check_service antizapret-upstream.service upstream_ok
check_service antizapret.service dns_ok
