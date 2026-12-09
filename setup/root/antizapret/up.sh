#!/bin/bash
set -e
shopt -s nullglob

cd /root/antizapret

./down.sh

source setup

if [[ -z "$DEFAULT_INTERFACE" ]]; then
	DEFAULT_INTERFACE="$(ip route get 1.2.3.4 2>/dev/null | grep -oP 'dev \K\S+')"
	if [[ -z "$DEFAULT_INTERFACE" ]]; then
		echo 'Default network interface not found!'
		exit 1
	fi
fi
[[ "$ALTERNATIVE_CLIENT_IP" == 'y' ]] && IP="${CLIENT_IP:-172}" || IP=10
[[ "$ALTERNATIVE_FAKE_IP" == 'y' ]] && FAKE_IP="${FAKE_IP:-198.18}" || FAKE_IP="$IP.30"

# Default policy
iptables -w -P INPUT ACCEPT
iptables -w -P FORWARD ACCEPT
iptables -w -P OUTPUT ACCEPT
ip6tables -w -P INPUT ACCEPT
ip6tables -w -P FORWARD ACCEPT
ip6tables -w -P OUTPUT ACCEPT

# INPUT connection tracking
iptables -w -I INPUT 1 -m conntrack --ctstate INVALID -j DROP
ip6tables -w -I INPUT 1 -m conntrack --ctstate INVALID -j DROP

# FORWARD connection tracking
iptables -w -I FORWARD 1 -m conntrack --ctstate INVALID -j DROP
ip6tables -w -I FORWARD 1 -m conntrack --ctstate INVALID -j DROP

# OUTPUT connection tracking
iptables -w -I OUTPUT 1 -m conntrack --ctstate INVALID -j DROP
ip6tables -w -I OUTPUT 1 -m conntrack --ctstate INVALID -j DROP

# Torrent guard
if [[ "$TORRENT_GUARD" == 'y' ]]; then
	ipset create antizapret-torrent hash:ip timeout 60 -exist
	iptables -w -I FORWARD 2 -s $IP.28.0.0/16 -p tcp -m length --length 300: -m string --string 'GET ' --algo kmp --to 100 -m string --string 'info_hash=' --algo bm -m string --string 'peer_id=' --algo bm -m string --string 'port=' --algo bm -j SET --add-set antizapret-torrent src --exist
	iptables -w -I FORWARD 3 -s $IP.28.0.0/16 -p udp -m length --length 100: -m string --string 'BitTorrent protocol' --algo kmp --to 100 -j SET --add-set antizapret-torrent src --exist
	iptables -w -I FORWARD 4 -s $IP.28.0.0/16 -p udp -m length --length 100: -m string --string 'd1:ad2:id20:' --algo kmp --to 100 -j SET --add-set antizapret-torrent src --exist
	iptables -w -I FORWARD 5 -s $IP.28.0.0/16 -m set --match-set antizapret-torrent src -j DROP
fi

# Flood protection
if [[ "$FLOOD_PROTECTION" == 'y' ]]; then
	iptables -w -I FORWARD 2 -s $IP.28.0.0/15 -m conntrack --ctstate NEW -m hashlimit --hashlimit-name antizapret-new --hashlimit-mode srcip --hashlimit-above 10/sec --hashlimit-burst 1000 --hashlimit-htable-expire 10000 -j DROP
	iptables -w -I INPUT 2 -s $IP.28.0.0/15 -p udp --dport 53 -m hashlimit --hashlimit-name antizapret-dns-udp --hashlimit-mode srcip --hashlimit-above 100/sec --hashlimit-burst 1000 --hashlimit-htable-expire 10000 -j DROP
	iptables -w -I INPUT 2 -s $IP.28.0.0/15 -p tcp --dport 53 -m tcp --tcp-flags PSH PSH -m hashlimit --hashlimit-name antizapret-dns-tcp --hashlimit-mode srcip --hashlimit-above 100/sec --hashlimit-burst 1000 --hashlimit-htable-expire 10000 -j DROP
fi

# Restrict forwarding
{
	echo 'create antizapret-forward hash:net -exist'
	echo 'flush antizapret-forward'
	if [[ -f result/forward-ips.txt ]]; then
		while read -r line; do
			echo "add antizapret-forward $line -exist"
		done < result/forward-ips.txt
	fi
} | ipset restore
if [[ "$RESTRICT_FORWARD" == 'y' ]]; then
	iptables -w -I FORWARD 2 -s $IP.29.0.0/16 -m connmark --mark 0x1/0x1 -m set ! --match-set antizapret-forward dst -j DROP
fi

# Drop forwarding
{
	echo 'create antizapret-drop hash:net -exist'
	echo 'flush antizapret-drop'
	if [[ -f result/drop-ips.txt ]]; then
		while read -r cidr; do
			echo "add antizapret-drop $cidr -exist"
		done < result/drop-ips.txt
	fi
} | ipset restore
iptables -w -I FORWARD 2 -s $IP.28.0.0/15 -m set --match-set antizapret-drop dst -j DROP

# Client and server isolation
if [[ "$CLIENT_ISOLATION" == 'y' ]]; then
	iptables -w -I INPUT 2 -s $IP.28.0.0/15 -p tcp ! --dport 53 -j DROP
	iptables -w -I INPUT 3 -s $IP.28.0.0/15 -p udp ! --dport 53 -j DROP
fi

# SSH protection
if [[ "$SSH_PROTECTION" == 'y' ]]; then
	iptables -w -I INPUT 2 -p tcp --dport ssh -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 5/hour --hashlimit-burst 5 --hashlimit-mode srcip --hashlimit-srcmask 24 --hashlimit-name antizapret-ssh --hashlimit-htable-expire 60000 -j DROP
	ip6tables -w -I INPUT 2 -p tcp --dport ssh -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 5/hour --hashlimit-burst 5 --hashlimit-mode srcip --hashlimit-srcmask 64 --hashlimit-name antizapret-ssh6 --hashlimit-htable-expire 60000 -j DROP
fi

# Attack protection
if [[ "$ATTACK_PROTECTION" == 'y' ]]; then
	{
		echo 'create antizapret-allow hash:net -exist'
		echo 'flush antizapret-allow'
		if [[ -f result/allow-ips.txt ]]; then
			while read -r line; do
				echo "add antizapret-allow $line -exist"
			done < result/allow-ips.txt
		fi
	} | ipset restore
	ipset create antizapret-block hash:ip timeout 600 -exist
	ipset create antizapret-watch hash:ip,port timeout 600 -exist
	iptables -w -I INPUT 2 -i $DEFAULT_INTERFACE -m set --match-set antizapret-allow src -j ACCEPT
	iptables -w -I INPUT 3 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m set ! --match-set antizapret-watch src,dst -m hashlimit --hashlimit-above 20/hour --hashlimit-burst 20 --hashlimit-mode srcip --hashlimit-srcmask 24 --hashlimit-name antizapret-scan --hashlimit-htable-expire 600000 -j SET --add-set antizapret-block src --exist
	iptables -w -I INPUT 4 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 100000/hour --hashlimit-burst 100000 --hashlimit-mode srcip --hashlimit-name antizapret-ddos --hashlimit-htable-expire 600000 -j SET --add-set antizapret-block src --exist
	iptables -w -I INPUT 5 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m set --match-set antizapret-block src -j DROP
	iptables -w -I INPUT 6 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -j SET --add-set antizapret-watch src,dst --exist
	ipset create antizapret-allow6 hash:net family inet6 -exist
	ipset create antizapret-block6 hash:ip timeout 600 family inet6 -exist
	ipset create antizapret-watch6 hash:ip,port timeout 600 family inet6 -exist
	ip6tables -w -I INPUT 2 -i $DEFAULT_INTERFACE -m set --match-set antizapret-allow6 src -j ACCEPT
	ip6tables -w -I INPUT 3 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m set ! --match-set antizapret-watch6 src,dst -m hashlimit --hashlimit-above 20/hour --hashlimit-burst 20 --hashlimit-mode srcip --hashlimit-srcmask 64 --hashlimit-name antizapret-scan6 --hashlimit-htable-expire 600000 -j SET --add-set antizapret-block6 src --exist
	ip6tables -w -I INPUT 4 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 100000/hour --hashlimit-burst 100000 --hashlimit-mode srcip --hashlimit-name antizapret-ddos6 --hashlimit-htable-expire 600000 -j SET --add-set antizapret-block6 src --exist
	ip6tables -w -I INPUT 5 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -m set --match-set antizapret-block6 src -j DROP
	ip6tables -w -I INPUT 6 -i $DEFAULT_INTERFACE -m conntrack --ctstate NEW -j SET --add-set antizapret-watch6 src,dst --exist
fi

# Scan protection
if [[ "$SCAN_PROTECTION" == 'y' ]]; then
	iptables -w -t raw -A PREROUTING -i $DEFAULT_INTERFACE -p icmp --icmp-type echo-request -j DROP
	iptables -w -t raw -A OUTPUT -o $DEFAULT_INTERFACE -p tcp --tcp-flags RST RST -j DROP
	iptables -w -t raw -A OUTPUT -o $DEFAULT_INTERFACE -p icmp --icmp-type port-unreachable -j DROP
	ip6tables -w -t raw -A PREROUTING -i $DEFAULT_INTERFACE -p icmpv6 --icmpv6-type echo-request -j DROP
	ip6tables -w -t raw -A OUTPUT -o $DEFAULT_INTERFACE -p tcp --tcp-flags RST RST -j DROP
	ip6tables -w -t raw -A OUTPUT -o $DEFAULT_INTERFACE -p icmpv6 --icmpv6-type port-unreachable -j DROP
fi

# Deny input
{
	echo 'create antizapret-deny hash:net -exist'
	echo 'flush antizapret-deny'
	if [[ -f result/deny-ips.txt ]]; then
		while read -r cidr; do
			echo "add antizapret-deny $cidr -exist"
		done < result/deny-ips.txt
	fi
} | ipset restore
iptables -w -t raw -A PREROUTING -i $DEFAULT_INTERFACE -m set --match-set antizapret-deny src -j DROP

# Clamp TCP MSS
iptables -w -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
iptables -w -t mangle -A OUTPUT ! -o lo -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ip6tables -w -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
ip6tables -w -t mangle -A OUTPUT ! -o lo -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# NOTRACK loopback
iptables -w -t raw -A PREROUTING -i lo -j NOTRACK
iptables -w -t raw -A OUTPUT -o lo -j NOTRACK
ip6tables -w -t raw -A PREROUTING -i lo -j NOTRACK
ip6tables -w -t raw -A OUTPUT -o lo -j NOTRACK

# WireGuard/AmneziaWG port redirection for backup connections
if [[ "$WIREGUARD_BACKUP" == 'y' ]]; then
	iptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 540 -j REDIRECT --to-ports 51443
	iptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 580 -j REDIRECT --to-ports 51080
fi

# AmneziaWG redirection ports to WireGuard
iptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 52080 -j REDIRECT --to-ports 51080
iptables -w -t nat -A PREROUTING -i $DEFAULT_INTERFACE -p udp --dport 52443 -j REDIRECT --to-ports 51443

if [[ -n "${WARP_FORWARD_PORT:-}" ]]; then
	./warp-forward.sh add "$DEFAULT_INTERFACE" "$WARP_FORWARD_PORT"
fi

# Client DNS goes through Knot Resolver to AdGuard Home.
for proto in udp tcp; do
	iptables -w -t nat -A PREROUTING -s "$IP.29.0.0/16" -p "$proto" --dport 53 -j DNAT --to-destination 127.1.1.1
	iptables -w -t nat -A PREROUTING -s "$IP.28.0.0/16" -p "$proto" --dport 53 -j DNAT --to-destination 127.2.2.2
	for subnet in 9.0/24 32.0/21; do
		iptables -w -t nat -I PREROUTING -s "$IP.29.$subnet" -p "$proto" --dport 53 -j DNAT --to-destination 127.11.11.11
		iptables -w -t nat -I PREROUTING -s "$IP.28.$subnet" -p "$proto" --dport 53 -j DNAT --to-destination 127.12.12.12
	done
done

# Restrict forwarding
if [[ "$RESTRICT_FORWARD" == 'y' ]]; then
	iptables -w -t nat -A PREROUTING -s $IP.29.0.0/16 ! -d $FAKE_IP.0.0/15 -j CONNMARK --set-xmark 0x1/0x1
fi

# Mapping fake IP to real IP
nft add table ip antizapret
nft list map ip antizapret mapping &>/dev/null || nft add map ip antizapret mapping '{ type ipv4_addr : ipv4_addr ; size 131072 ; }'
nft list map ip antizapret direct_mapping &>/dev/null || nft add map ip antizapret direct_mapping '{ type ipv4_addr : ipv4_addr ; size 131072 ; }'
nft add chain ip antizapret mapping_hook '{ type nat hook prerouting priority -50 ; policy accept ; }'
nft add rule ip antizapret mapping_hook ip saddr "$IP.28.0.0/15" ip daddr "$FAKE_IP.0.0/15" dnat to ip daddr map @direct_mapping
nft add rule ip antizapret mapping_hook ip saddr $IP.28.0.0/15 ip daddr $FAKE_IP.0.0/15 dnat to ip daddr map @mapping

# Classify the real destination after fake-IP DNAT and before the routing lookup.
discord_voice_ranges="$(awk '
	{ gsub(/[[:space:]]/, "") }
	NF && !/^[[:punct:]]/ { printf "%s%s", separator, $0; separator = ", " }
' discord-voice-ips.txt)"
nft add set ip antizapret discord_voice '{ type ipv4_addr ; flags interval ; auto-merge ; }'
if [[ -n "$discord_voice_ranges" ]]; then
	nft add element ip antizapret discord_voice "{ $discord_voice_ranges }"
fi
nft add chain ip antizapret direct_route '{ type filter hook prerouting priority -40 ; policy accept ; }'
nft add rule ip antizapret direct_route ip saddr "$IP.28.0.0/15" ct direction original ct original ip daddr @direct_mapping ct mark set 'ct mark | 0x2'
nft add rule ip antizapret direct_route ip saddr "$IP.28.0.0/15" ct direction original ip daddr @discord_voice ct mark set 'ct mark | 0x2'
nft add rule ip antizapret direct_route ip saddr "$IP.28.0.0/15" ct direction original ct mark '&' 0x2 '!=' 0 meta mark set 'meta mark | 0x2'

# Routes for direct peers added to an already-running WireGuard interface.
for interface in antizapret vpn; do
	if ip link show dev "$interface" &>/dev/null; then
		[[ "$interface" == antizapret ]] && segment=29 || segment=28
		ip -4 route replace "$IP.$segment.9.0/24" dev "$interface"
	fi
done

# Keep remote profiles on WireGuard even when the upstream is down.
ip -4 rule add pref 108 from "$IP.28.0.0/15" fwmark 0x2/0x2 lookup main
ip -4 rule add pref 109 from "$IP.28.0.0/15" fwmark 0x2/0x2 unreachable
nft add chain ip antizapret egress_guard '{ type filter hook forward priority -5 ; policy accept ; }'
# Return an immediate error so clients using opportunistic encrypted DNS can fall back to port 53.
nft add chain ip antizapret dns_guard '{ type filter hook input priority -5 ; policy accept ; }'
for chain in dns_guard egress_guard; do
	nft add rule ip antizapret "$chain" ip saddr "$IP.28.0.0/15" tcp dport 853 counter reject with tcp reset
	nft add rule ip antizapret "$chain" ip saddr "$IP.28.0.0/15" udp dport 853 counter reject with icmp type port-unreachable
done
nft add rule ip antizapret egress_guard ip saddr "$IP.28.0.0/15" ct mark '&' 0x2 '!=' 0 oifname "$DEFAULT_INTERFACE" counter accept
nft add rule ip antizapret egress_guard ip saddr "$IP.28.0.0/15" \
	ip saddr '!=' "{ $IP.28.9.0/24, $IP.29.9.0/24, $IP.28.32.0/21, $IP.29.32.0/21 }" ip daddr '!=' "$IP.28.0.0/15" \
	oifname '!=' az-upstream drop
iptables -w -t nat -A POSTROUTING -s "$IP.28.0.0/15" -o "$DEFAULT_INTERFACE" -m connmark --mark 0x2/0x2 -j MASQUERADE
for segment in 28 29; do
	for subnet in 9.0/24 32.0/21; do
		iptables -w -t nat -A POSTROUTING -s "$IP.$segment.$subnet" -o "$DEFAULT_INTERFACE" -j MASQUERADE
	done
done
iptables -w -t nat -A POSTROUTING -s "$IP.28.0.0/15" -o az-upstream -j MASQUERADE

# Network tuning
CPU_MASK=$(printf '%x' $(( (1 << $(nproc)) - 1 )))
MTU="${MTU:-1420}"
for dev in $(ls /sys/class/net); do
	[[ "$dev" == "lo" || "$dev" == *docker* ]] && continue
	# Set TX queue length
	ip link set "$dev" txqueuelen 10000
	if [[ -e "/sys/class/net/$dev/device" ]]; then
		# Set fq flow limit
		tc qdisc replace dev "$dev" root fq flow_limit 1000
		# Enable SoftIRQ CPU balance
		echo "$CPU_MASK" | tee /sys/class/net/$dev/queues/rx-*/rps_cpus >/dev/null
	else
		# Set MTU if current is greater
		if [[ $(cat /sys/class/net/$dev/mtu) -gt $MTU ]]; then
			ip link set "$dev" mtu "$MTU"
		fi
	fi
done

# Clear Knot Resolver cache
for instance in 1 2 3 4 5 6; do
	count="$(echo 'cache.clear()' | socat - "/run/knot-resolver/control/$instance" 2>/dev/null | grep -oE '[0-9]+' || echo 0)"
	echo "DNS cache $instance cleared: $count entries"
done

./custom-up.sh "$@" || true

exit 0
