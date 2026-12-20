#!/bin/bash
# Test recovery decisions only. Never invoke real systemctl or network tools.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export sandbox="$tmp"
mkdir "$tmp/state"
printf '1\n' > "$tmp/state/dns.ready"
sed -e 's|^cd /root/antizapret$|cd "$sandbox"|' -e 's|^state=.*|state="$sandbox/state"|' \
	setup/root/antizapret/health.sh > "$tmp/probe"
grep -qF 'state="$sandbox/state"' "$tmp/probe"
systemctl() {
	if [[ "$1" == is-active ]]; then [[ ! -e "$sandbox/stopped" ]]; return; fi
	echo "$*" >>"$sandbox/actions"
}
dig() { [[ ! -e "$sandbox/dns-failure" ]] && echo 127.0.0.1; }
nft() { echo 'map @mapping @direct_mapping'; }
ip() {
	[[ ! -e "$sandbox/no-tunnel" ]] || return 1
	echo '1: az-upstream:'
	echo 'default scope link'
}
export -f systemctl dig nft ip
probe() { bash "$tmp/probe"; }
probe
test ! -e "$tmp/actions"
touch "$tmp/dns-failure"
probe
probe
test ! -e "$tmp/actions"
echo 0 > "$tmp/state/antizapret.service.unhealthy"
probe
grep -qxF -- '--no-block try-restart antizapret.service' "$tmp/actions"
rm "$tmp/dns-failure"
touch "$tmp/no-tunnel"
probe
echo 0 > "$tmp/state/antizapret-upstream.service.unhealthy"
probe
grep -qxF -- '--no-block try-restart antizapret-upstream.service' "$tmp/actions"
touch "$tmp/stopped"
echo 0 > "$tmp/state/antizapret-upstream.service.unhealthy"
probe
test ! -e "$tmp/state/antizapret-upstream.service.unhealthy"
test "$(wc -l < "$tmp/actions")" = 2
echo 'Health timer fixtures passed'
