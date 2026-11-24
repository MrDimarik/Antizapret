#!/bin/bash
set -euo pipefail

update=false
if [[ "${1:-}" == --update ]]; then
	update=true
	shift
fi
if (( $# > 1 )); then
	echo 'Usage: install-adguardhome.sh [--update] [archive]' >&2
	exit 2
fi
local_archive="${1:-}"

case "$(uname -m)" in
	x86_64) arch=amd64 ;;
	aarch64) arch=arm64 ;;
	armv7l) arch=armv7 ;;
	armv6l) arch=armv6 ;;
	i?86) arch=386 ;;
	*) echo 'Unsupported AdGuard Home architecture.' >&2; exit 2 ;;
esac

service=antizapret-adguardhome.service
account=antizapret-dns
bin_dir=/usr/local/lib/antizapret-adguardhome
binary="$bin_dir/AdGuardHome"
state=/var/lib/antizapret-adguardhome
config="$state/AdGuardHome.yaml"

exec 9>/run/lock/antizapret-adguardhome.lock
flock 9

if ! id -u "$account" >/dev/null 2>&1; then
	useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$account"
fi
if [[ ! -d "$state" ]]; then
	install -d -m 750 -o "$account" -g "$account" "$state"
fi
if [[ ! -e "$config" ]]; then
	install -m 640 -o "$account" -g "$account" /etc/antizapret/AdGuardHome.yaml "$config"
fi

check_config() {
	runuser -u "$account" -- "$1" --check-config --config "$2" --work-dir "$state"
}

if [[ "$update" == false && -x "$binary" && -z "$local_archive" ]]; then
	check_config "$binary" "$config"
	exit 0
fi

asset="AdGuardHome_linux_$arch.tar.gz"
download=(curl -4fsSL --connect-timeout 15 --max-time 120 --retry 2 --retry-max-time 180)
release="$("${download[@]}" https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest)"
version="$(jq -er 'select(.draft == false and .prerelease == false) | .tag_name | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' <<< "$release")"

if [[ -x "$binary" ]]; then
	installed_version="$(runuser -u "$account" -- "$binary" --version | awk '/^AdGuard Home, version v/ {print $NF}')"
	if [[ -n "$installed_version" ]] && dpkg --compare-versions "${installed_version#v}" ge "${version#v}"; then
		printf 'AdGuard Home %s is already up to date.\n' "$installed_version"
		exit 0
	fi
fi

checksum="$(jq -er --arg asset "$asset" '.assets[] | select(.name == $asset) | .digest | select(type == "string" and test("^sha256:[a-f0-9]{64}$")) | ltrimstr("sha256:")' <<< "$release")"
install -d -m 755 "$bin_dir"
stage="$(mktemp -d "$bin_dir/.update.XXXXXX")"
backup=
restart_pending=false
replaced=false

wait_ready() {
	for attempt in {1..12}; do
		if systemctl is-active --quiet "$service" &&
			curl -sS --max-time 2 -o /dev/null http://127.0.0.1:3000/ 2>/dev/null &&
			dig @127.0.0.1 +time=2 +tries=1 +noall +comments example.org A 2>/dev/null | grep -Eq 'status: (NOERROR|NXDOMAIN),'; then
			return 0
		fi
		sleep 1
	done
	return 1
}

restore() {
	if [[ "$replaced" == true ]]; then
		systemctl stop "$service" || return 1
		mv -fT -- "$stage/previous" "$binary" || return 1
		mv -T -- "$state" "$backup/failed-state" || return 1
		mv -T -- "$backup/state" "$state" || return 1
	fi
	systemctl start "$service" && wait_ready
}

cleanup() {
	if [[ "$restart_pending" == true ]]; then
		echo 'AdGuard Home update failed. Restoring the previous release.' >&2
		if ! restore; then
			printf 'AdGuard Home recovery failed. Backup paths: %s %s\n' "$stage" "$backup" >&2
			return 1
		fi
	fi
	rm -rf -- "$stage"
	if [[ -n "$backup" ]]; then rm -rf -- "$backup"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

archive="$stage/$asset"
if [[ -n "$local_archive" ]]; then
	cp -- "$local_archive" "$archive"
else
	"${download[@]}" "https://github.com/AdguardTeam/AdGuardHome/releases/download/$version/$asset" -o "$archive"
fi
printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
candidate="$stage/AdGuardHome"
tar -xOzf "$archive" ./AdGuardHome/AdGuardHome > "$candidate"
chmod 755 "$candidate"
chgrp "$account" "$stage"
chmod 750 "$stage"
[[ "$(runuser -u "$account" -- "$candidate" --version)" == "AdGuard Home, version $version" ]]
install -d -m 700 -o "$account" -g "$account" "$stage/check"
install -m 600 -o "$account" -g "$account" "$config" "$stage/check/AdGuardHome.yaml"
check_config "$candidate" "$stage/check/AdGuardHome.yaml"

if systemctl is-active --quiet "$service"; then
	backup="$(mktemp -d /var/lib/.antizapret-adguardhome.XXXXXX)"
	cp -p -- "$binary" "$stage/previous"
	restart_pending=true
	systemctl stop "$service"
	cp -a -- "$state" "$backup/state"
fi
mv -fT -- "$candidate" "$binary"
replaced=true
if [[ "$restart_pending" == true ]]; then
	systemctl start "$service"
	wait_ready
	restart_pending=false
fi
printf 'Installed AdGuard Home %s.\n' "$version"
