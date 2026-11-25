#!/bin/bash
set -e

cd /etc/openvpn/server
install -d -m 755 ccd-direct ccd2-direct
if [[ ! -e ccd-direct/DEFAULT && ! -L ccd-direct/DEFAULT ]]; then
	ln -s ../ccd/DEFAULT ccd-direct/DEFAULT
fi

subnet=32
for group in antizapret vpn; do
	if [[ "$group" == antizapret ]]; then
		port=53443
		device=az-dir
		ccd=ccd-direct
	else
		port=53080
		device=vpn-dir
		ccd=ccd2-direct
	fi
	profile="$group-udp"
	temporary="$(mktemp --tmpdir=. .openvpn-direct.XXXXXX)"
	trap 'rm -f -- "$temporary"' EXIT
	sed -E \
		-e "s/^port [0-9]+$/port $port/" \
		-e "s/^dev [^ ]+$/dev $device-udp/" \
		-e "s/^(server [0-9]+\.(28|29)\.)[0-9]+\.0 /\1$subnet.0 /" \
		-e "s/^(push \"dhcp-option DNS [0-9]+\.(28|29)\.)[0-9]+\.1\"$/\1$subnet.1\"/" \
		-e "s/^client-config-dir .*/client-config-dir $ccd/" \
		-e "s@logs/$profile@logs/direct-$profile@g" \
		-e "s@/run/openvpn-server/$profile\.sock@/run/openvpn-server/direct-$profile.sock@" \
		"$profile.conf" > "$temporary"
	chmod 644 "$temporary"
	mv -f -- "$temporary" "direct-$profile.conf"
	trap - EXIT
done
