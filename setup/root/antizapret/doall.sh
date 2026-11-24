#!/bin/bash
set -e

SECONDS=0

[[ -d /etc/openvpn/server/logs ]] && find /etc/openvpn/server/logs -type f -size +100M -exec truncate -s 0 {} +
cd /root/antizapret
./update.sh "$@"
if ! ./update-asn-ranges.py; then
	echo 'Keeping the last ASN ranges after refresh failure.' >&2
fi
./parse.sh "$@"
./custom-doall.sh "$@" || true

echo "Execution time: $SECONDS seconds"

exit 0
