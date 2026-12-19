#!/bin/bash
# Keep the DNS pool in sync with up.sh and the generated client routes.
set -e
cd /root/antizapret
source ./setup
[[ "$ALTERNATIVE_CLIENT_IP" == 'y' ]] && IP="${CLIENT_IP:-172}" || IP=10
[[ "$ALTERNATIVE_FAKE_IP" == 'y' ]] && FAKE_IP="${FAKE_IP:-198.18}" || FAKE_IP="$IP.30"
exec ./antizapret-proxy --client-ip "$IP" --fake-cidr "$FAKE_IP.0.0/15" "$@"
