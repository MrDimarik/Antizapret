#!/bin/bash
set -e
export LC_ALL=C

# Обработка ошибок
handle_error() {
	echo "$(lsb_release -ds) $(uname -r) $(date --iso-8601=seconds)"
	echo -e "\e[1;31mError at line $2: $3 (exit code $1)\e[0m"
	exit 1
}
trap 'handle_error $? $LINENO "$BASH_COMMAND"' ERR

DO_IP= DO_HOST=
for arg; do
	case "$arg" in
		ip|ips) DO_IP=1 ;;
		host|hosts) DO_HOST=1 ;;
		*) echo "Ignored invalid parameter: $arg" ;;
	esac
done
[[ -z "$DO_IP$DO_HOST" ]] && DO_IP=1 DO_HOST=1

echo 'Update AntiZapret VPN lists:'

cd /root/antizapret
source setup
# Do not remove usable feeds before a complete refresh. Serialize downloads,
# then hold the parser lock only for publication, never during network I/O.
exec 7<./update.sh
flock -x 7
mkdir -p download
stage=$(mktemp -d .download.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
shopt -s nullglob

DOMAIN_LINK=https://raw.githubusercontent.com/bol-van/rulist/main/reestr_hostname.txt
DOMAIN_PATH=download/bol-van-domain.txt

DOMAIN2_LINK=https://antifilter.download/list/domains.lst
DOMAIN2_PATH=download/antifilter-download-domain.txt

DENY_RPZ_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/deny-rpz.txt
DENY_RPZ_PATH=download/deny-rpz.txt

DENY2_RPZ_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/deny2-rpz.txt
DENY2_RPZ_PATH=download/deny2-rpz.txt

DENY3_RPZ_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/deny3-rpz.txt
DENY3_RPZ_PATH=download/deny3-rpz.txt

INCLUDE_HOSTS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/include-hosts.txt
INCLUDE_HOSTS_PATH=download/include-hosts.txt

EXCLUDE_HOSTS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/exclude-hosts.txt
EXCLUDE_RU_HOSTS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/exclude-ru-hosts.txt
EXCLUDE_HOSTS_PATH=download/exclude-hosts.txt

REMOVE_HOSTS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/remove-hosts.txt
REMOVE_HOSTS_PATH=download/remove-hosts.txt

AMAZON_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/amazon-ips.txt
AMAZON_IPS_PATH=download/amazon-ips.txt

HETZNER_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/hetzner-ips.txt
HETZNER_IPS_PATH=download/hetzner-ips.txt

DIGITALOCEAN_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/digitalocean-ips.txt
DIGITALOCEAN_IPS_PATH=download/digitalocean-ips.txt

OVH_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/ovh-ips.txt
OVH_IPS_PATH=download/ovh-ips.txt

TELEGRAM_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/telegram-ips.txt
TELEGRAM_IPS_PATH=download/telegram-ips.txt

GOOGLE_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/google-ips.txt
GOOGLE_IPS_PATH=download/google-ips.txt

AKAMAI_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/akamai-ips.txt
AKAMAI_IPS_PATH=download/akamai-ips.txt

WHATSAPP_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/whatsapp-ips.txt
WHATSAPP_IPS_PATH=download/whatsapp-ips.txt

ROBLOX_IPS_LINK=https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/setup/root/antizapret/download/roblox-ips.txt
ROBLOX_IPS_PATH=download/roblox-ips.txt

function download {
	local path="$1"
	local tmp_path="$stage/${path##*/}.tmp" # never visible to parse.sh
	local link="$2"
	if ! [[ "$path" =~ ^download/[a-z0-9-]+\.txt$ ]]; then
		echo "Invalid list path: $path" >&2
		exit 2
	fi
	echo "$path"

	curl -fsSL --retry 2 --retry-max-time 180 --connect-timeout 15 --max-time 240 \
		--max-filesize 268435456 "$link" -o "$tmp_path" || return 2
	if [[ ! -s "$tmp_path" ]] || ! grep -q '[^[:space:]]' "$tmp_path" || head -c 1024 "$tmp_path" | grep -iqE '<(!DOCTYPE[[:space:]]+html|html|head|body)([ >]|$)'; then
		echo "Invalid response for $path" >&2
		return 2
	fi
	case "$path" in
		*domain.txt) grep -qE '^[^[:space:]]+\.[^[:space:]]+' "$tmp_path" || return 2 ;;
		*-ips.txt) grep -qE '^[0-9]+(\.[0-9]+){3}/[0-9]+' "$tmp_path" || return 2 ;;
	esac
	mv -fT -- "$tmp_path" "$stage/${path##*/}"
}

if [[ -n "$DO_HOST" ]]; then
	download $DOMAIN_PATH $DOMAIN_LINK
	download "$DOMAIN2_PATH" "$DOMAIN2_LINK" || echo 'Keeping previous optional antifilter list.' >&2
	download $DENY_RPZ_PATH $DENY_RPZ_LINK
	download $DENY2_RPZ_PATH $DENY2_RPZ_LINK
	download $DENY3_RPZ_PATH $DENY3_RPZ_LINK
	download $INCLUDE_HOSTS_PATH $INCLUDE_HOSTS_LINK
	download $REMOVE_HOSTS_PATH $REMOVE_HOSTS_LINK

	if [[ "$ROUTE_ALL" == 'y' ]]; then
		download $EXCLUDE_HOSTS_PATH $EXCLUDE_RU_HOSTS_LINK
	else
		download $EXCLUDE_HOSTS_PATH $EXCLUDE_HOSTS_LINK
	fi
fi

if [[ -n "$DO_IP" ]]; then
	if [[ "$AMAZON_INCLUDE" == 'y' ]]; then
		download $AMAZON_IPS_PATH $AMAZON_IPS_LINK
	fi

	if [[ "$HETZNER_INCLUDE" == 'y' ]]; then
		download $HETZNER_IPS_PATH $HETZNER_IPS_LINK
	fi

	if [[ "$DIGITALOCEAN_INCLUDE" == 'y' ]]; then
		download $DIGITALOCEAN_IPS_PATH $DIGITALOCEAN_IPS_LINK
	fi

	if [[ "$OVH_INCLUDE" == 'y' ]]; then
		download $OVH_IPS_PATH $OVH_IPS_LINK
	fi

	if [[ "$TELEGRAM_INCLUDE" == 'y' ]]; then
		download $TELEGRAM_IPS_PATH $TELEGRAM_IPS_LINK
	fi

	if [[ "$GOOGLE_INCLUDE" == 'y' ]]; then
		download $GOOGLE_IPS_PATH $GOOGLE_IPS_LINK
	fi

	if [[ "$AKAMAI_INCLUDE" == 'y' ]]; then
		download $AKAMAI_IPS_PATH $AKAMAI_IPS_LINK
	fi

	if [[ "$WHATSAPP_INCLUDE" == 'y' ]]; then
		download $WHATSAPP_IPS_PATH $WHATSAPP_IPS_LINK
	fi

	if [[ "$ROBLOX_INCLUDE" == 'y' ]]; then
		download $ROBLOX_IPS_PATH $ROBLOX_IPS_LINK
	fi
fi

exec 9<.
flock -x 9
for file in "$stage"/*.txt; do
	mv -fT -- "$file" "download/${file##*/}"
done
if [[ -n "$DO_IP" ]]; then
	# Remove disabled providers only after all enabled feeds have succeeded.
	for provider in AMAZON HETZNER DIGITALOCEAN OVH TELEGRAM GOOGLE AKAMAI WHATSAPP ROBLOX; do
		enabled=${provider}_INCLUDE
		path=${provider}_IPS_PATH
		if [[ ${!enabled} != y ]]; then rm -f -- "${!path}"; fi
	done
fi
exec 9<&-
exec 7<&-
./custom-update.sh "$@" || true

exit 0
