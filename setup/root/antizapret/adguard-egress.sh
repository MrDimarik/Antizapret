#!/bin/bash
# Keep the resolver's sockets on loopback or the physical WAN. VPN clients
# still use their own policy routing and nftables mapping chains.
set -euo pipefail
case "${1:-}" in
  del)
    nft delete table inet antizapret_adguard 2>/dev/null || true
    exit 0 ;;
  add) ;;
  *) echo 'Usage: adguard-egress.sh add|del' >&2; exit 2 ;;
esac
uid=$(id -u antizapret-dns)
wan=${ANTIZAPRET_ADGUARD_WAN:-eth0}
[[ "$wan" =~ ^[[:alnum:]_.-]{1,15}$ && "$wan" != lo && "$wan" != az-upstream ]] || exit 1
ip link show dev "$wan" >/dev/null
# Replace only our own table in a single transaction, even after a crash.
nft -f - <<EOF
add table inet antizapret_adguard
delete table inet antizapret_adguard
table inet antizapret_adguard {
  chain output {
    type filter hook output priority filter; policy accept;
    meta skuid $uid oifname "lo" accept
    meta skuid $uid oifname "$wan" tcp dport { 443, 853 } counter accept
    meta skuid $uid oifname "$wan" udp dport 53 counter accept
    meta skuid $uid oifname != "$wan" counter reject
  }
}
EOF
