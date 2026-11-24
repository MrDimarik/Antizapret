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

exec 9>/run/lock/antizapret-adguard-panel.lock
flock 9
exec 8>/run/lock/antizapret-adguardhome.lock
flock 8
curl -fsS --max-time 5 http://127.0.0.1:3000/ >/dev/null

main=/etc/caddy/Caddyfile
fresh=false
if ! command -v caddy >/dev/null && [[ ! -e "$main" ]]; then
	fresh=true
fi
if ! command -v caddy >/dev/null || ! command -v htpasswd >/dev/null || ! /usr/bin/python3 -c 'import yaml' 2>/dev/null; then
	apt-get update
	apt-get install -y --no-install-recommends caddy apache2-utils python3-yaml
fi

umask 077
stage="$(mktemp -d)"
site=/etc/caddy/antizapret-adguard.caddy
credential=/root/.antizapret-adguard-panel-password
import="import $site"
adguard=antizapret-adguardhome.service
state=/var/lib/antizapret-adguardhome
config="$state/AdGuardHome.yaml"
account=antizapret-dns
installed=false
auth_pending=false
created_user=false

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
	if (( status != 0 )); then
		if [[ "$auth_pending" == true ]] && ! (systemctl stop "$adguard" && cp -p -- "$stage/previous.yaml" "$config" && systemctl start "$adguard"); then
			printf 'AdGuard Home recovery failed. Previous configuration: %s/previous.yaml\n' "$stage" >&2
			return
		fi
		if [[ "$installed" == true ]]; then
			restore "$main"
			restore "$site"
		fi
	fi
	rm -rf -- "$stage"
}
trap cleanup EXIT

if [[ "$(/usr/bin/python3 -c 'import sys, yaml; print(len(yaml.safe_load(open(sys.argv[1])).get("users") or []))' "$config")" == 0 ]]; then
	if [[ ! -s "$credential" ]]; then
		openssl rand -hex 24 > "$stage/password"
		install -m 0600 "$stage/password" "$credential"
	fi
	htpasswd -nBi admin < "$credential" | /usr/bin/python3 -c '
import sys, yaml
config = yaml.safe_load(open(sys.argv[1]))
name, password = sys.stdin.read().strip().split(":", 1)
config["users"] = [{"name": name, "password": password}]
with open(sys.argv[2], "w") as output:
    yaml.safe_dump(config, output, sort_keys=False, allow_unicode=True)
' "$config" "$stage/native.yaml"
	chgrp "$account" "$stage"
	chmod 750 "$stage"
	install -d -m 700 -o "$account" -g "$account" "$stage/check"
	install -m 600 -o "$account" -g "$account" "$stage/native.yaml" "$stage/check/AdGuardHome.yaml"
	runuser -u "$account" -- /usr/local/lib/antizapret-adguardhome/AdGuardHome \
		--check-config --config "$stage/check/AdGuardHome.yaml" --work-dir "$state"
	cp -p -- "$config" "$stage/previous.yaml"
	auth_pending=true
	systemctl stop "$adguard"
	install -m 600 -o "$account" -g "$account" "$stage/native.yaml" "$config"
	systemctl start "$adguard"
	created_user=true
fi

for attempt in {1..12}; do
	status="$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/control/status 2>/dev/null)" || true
	[[ "$status" == 401 ]] && break
	sleep 1
done
if [[ "$status" != 401 ]]; then
	echo 'AdGuard Home authentication is not ready.' >&2
	exit 1
fi
if [[ "$created_user" == true ]]; then
	/usr/bin/python3 -c 'import json,sys; print(json.dumps({"name":"admin", "password":open(sys.argv[1]).read().strip()}))' "$credential" |
		curl -fsS --max-time 5 -H 'Content-Type: application/json' --data-binary @- -c "$stage/session" \
			http://127.0.0.1:3000/control/login >/dev/null
	for attempt in {1..12}; do
		running="$(curl -fsS --max-time 5 -b "$stage/session" http://127.0.0.1:3000/control/status |
			/usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["running"])')" || true
		[[ "$running" == True ]] && break
		sleep 1
	done
	if [[ "$running" != True ]]; then
		echo 'AdGuard Home DNS did not become ready after enabling authentication.' >&2
		exit 1
	fi
	curl -fsS --max-time 5 -b "$stage/session" http://127.0.0.1:3000/control/logout >/dev/null
fi
auth_pending=false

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
	reverse_proxy 127.0.0.1:3000 {
		header_up -CF-Connecting-IP
		header_up -True-Client-IP
		header_up -X-Real-IP
		header_down Set-Cookie "^(agh_session=.*)$" "\$1; Secure"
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
if [[ "$created_user" == true ]]; then
	printf 'Panel login: admin. Password file: %s\n' "$credential"
else
	printf 'Panel login uses the existing AdGuard Home accounts.\n'
fi
