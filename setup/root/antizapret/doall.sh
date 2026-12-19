#!/bin/bash
set -e

SECONDS=0

[[ -d /etc/openvpn/server/logs ]] && find /etc/openvpn/server/logs -type f -size +100M -exec truncate -s 0 {} +
cd /root/antizapret
./update.sh "$@"
# The running resolver refreshes ASN data in the background. Bootstrap
# synchronously when installing before the service has started.
if [[ -f /run/antizapret/dns.ready ]]; then
	systemctl kill --kill-who=main -s USR1 antizapret.service
elif ! ./antizapret-proxy --update-asn; then
	echo 'Keeping the last ASN ranges after refresh failure.' >&2
fi
./parse.sh "$@"
./custom-doall.sh "$@" || true

echo "Execution time: $SECONDS seconds"

exit 0
