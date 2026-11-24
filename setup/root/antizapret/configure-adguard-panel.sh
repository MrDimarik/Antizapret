#!/bin/bash
set -euo pipefail

check_only=false
if [[ "${1:-}" == --check ]]; then
	check_only=true
	shift
fi
if (( $# != 1 )); then
	echo 'Usage: configure-adguard-panel.sh [--check] domain' >&2
	exit 2
fi

domain="$1"
domain="${domain%.}"
domain="${domain,,}"
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
tld='[a-z]([a-z0-9-]{0,61}[a-z0-9])?'
if ! [[ ${#domain} -le 253 && "$domain" =~ ^($label\.)+$tld$ ]] || [[ "$domain" == *.local || "$domain" == *.localhost || "$domain" == *.internal ]]; then
	echo 'Enter a valid public domain name.' >&2
	exit 2
fi
if [[ "$check_only" == true ]]; then
	exit 0
fi
if (( EUID != 0 )); then
	echo 'Run this command as root.' >&2
	exit 2
fi

curl -fsS --max-time 5 http://127.0.0.1:3000/ >/dev/null
exec 9>/run/lock/antizapret-adguard-panel.lock
flock 9

main=/etc/caddy/Caddyfile
fresh=false
if ! command -v caddy >/dev/null && [[ ! -e "$main" ]]; then
	fresh=true
fi
if ! command -v caddy >/dev/null || ! command -v htpasswd >/dev/null; then
	apt-get update
	apt-get install -y --no-install-recommends caddy apache2-utils
fi

umask 077
stage="$(mktemp -d)"
site=/etc/caddy/antizapret-adguard.caddy
credential=/root/.antizapret-adguard-panel-password
import="import $site"
installed=false

restore() {
	local path="$1" backup="$stage/${1##*/}"
	if [[ -e "$backup" ]]; then
		cp -p -- "$backup" "$path"
	else
		rm -f -- "$path"
	fi
}

cleanup() {
	local status=$?
	if (( status != 0 )) && [[ "$installed" == true ]]; then
		restore "$main"
		restore "$site"
	fi
	rm -rf -- "$stage"
}
trap cleanup EXIT

if [[ ! -s "$credential" ]]; then
	openssl rand -hex 24 > "$stage/password"
	install -m 0600 "$stage/password" "$credential"
fi
hash="$(htpasswd -nBi admin < "$credential" | cut -d: -f2)"
[[ -n "$hash" ]]

for path in "$main" "$site"; do
	if [[ -e "$path" ]]; then
		cp -p -- "$path" "$stage/"
	fi
done

cat > "$stage/site" <<EOF
http://$domain {
	redir https://$domain{uri} permanent
}

https://$domain {
	header -Alt-Svc
	basicauth {
		admin $hash
	}
	reverse_proxy 127.0.0.1:3000 {
		header_up -Authorization
	}
}
EOF

installed=true
install -m 0640 -o root -g caddy "$stage/site" "$site"
if [[ "$fresh" == true ]]; then
	# OpenVPN uses UDP port 443 on this server.
	cat > "$stage/bootstrap" <<'EOF'
{
	servers :443 {
		protocols h1 h2
	}
}
EOF
	install -m 0644 "$stage/bootstrap" "$main"
elif [[ ! -e "$main" ]]; then
	install -m 0644 /dev/null "$main"
fi
if ! grep -Fxqs "$import" "$main"; then
	printf '\n%s\n' "$import" >> "$main"
fi
runuser -u caddy -- caddy validate --config "$main" --adapter caddyfile
systemctl enable caddy.service
if systemctl is-active --quiet caddy.service; then
	systemctl reload caddy.service
else
	systemctl start caddy.service
fi

printf 'AdGuard Home panel: https://%s/\n' "$domain"
printf 'Panel login: admin. Password file: %s\n' "$credential"
