#!/bin/bash
# Upgrade only the fake-IP service on an already configured AntiZapret host.
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app=/root/antizapret
unit=/etc/systemd/system/antizapret.service
service=antizapret.service

die() { echo "$*" >&2; exit 1; }
[[ $# == 0 && $EUID == 0 ]] || die 'Run as root: bash upgrade-native.sh'
exec 9>/run/antizapret-native-upgrade.lock
flock -n 9 || die 'Another upgrade is already running.'
[[ -f "$app/setup" && -x "$app/up.sh" && -x "$app/down.sh" ]] || die 'No installed AntiZapret configuration.'
[[ -f "$unit" && ! -L "$unit" && $(systemctl show -p FragmentPath --value "$service") == "$unit" ]] ||
	die 'Expected a regular /etc/systemd/system/antizapret.service.'
systemctl is-active --quiet "$service" || die 'The original AntiZapret service must be active.'
[[ -S /run/antizapret/asn-map.sock ]] || die 'The installed service lacks the expected ASN mapping socket.'
if systemctl is-active --quiet antizapret-update.service; then
	die 'Wait for the running domain/ASN update to finish.'
fi
for file in start-proxy.sh antizapret-proxy; do
	[[ ! -L "$app/$file" && ( ! -e "$app/$file" || -f "$app/$file" ) ]] || die "Unexpected file: $app/$file"
done

# A previous rollback may have left the Python daemon updating the
# kernel independently. Preserve that database for manual inspection.
if grep -q '^ExecStart=/root/antizapret/proxy\.py' "$unit" && [[ -e /var/lib/antizapret/mappings.db ]]; then
	die 'Legacy service with a stale native database. See NATIVE.md before reimporting.'
fi

stage=$(mktemp -d "$app/.upgrade.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
# No package upgrades, DNS/list changes or service interruption during staging.
bash "$root/build-native.sh" "$stage/antizapret-proxy"
install -m 0755 "$root/setup/root/antizapret/start-proxy.sh" "$stage/start-proxy.sh"
bash -n "$stage/start-proxy.sh"
# Preserve local unit changes and any command-line arguments.
awk '
	/^ExecStart=\/root\/antizapret\/proxy\.py([ \t]|$)/ {
		print "StateDirectory=antizapret"
		print "StateDirectoryMode=0700"
		print "RestartSec=5s"
		sub(/proxy\.py/, "start-proxy.sh")
	}
	/^ExecStart=\/root\/antizapret\/start-proxy\.sh([ \t]|$)/ { count++ }
	{ print }
	END { if (count != 1) exit 1 }
' "$unit" > "$stage/$service" || die 'Unsupported service command. No changes were applied.'

backup=$(mktemp -d "$app/native-backup.XXXXXXXX")
files=("$app/antizapret-proxy" "$app/start-proxy.sh" "$unit")
for dst in "${files[@]}"; do
	if [[ -f "$dst" ]]; then cp -p -- "$dst" "$backup/"; fi
done
echo "Backup of replaced files: $backup"
# A rename in the same directory also works while the old executable is running.
replace_file() {
	local src=$1 dest=$2 temp
	temp=$(mktemp -- "$dest.XXXXXXXX") || return 1
	if ! cp -p -- "$src" "$temp" || ! mv -fT -- "$temp" "$dest"; then
		rm -f -- "$temp"
		return 1
	fi
}
rollback() {
	local rc=$? dst failed=0
	trap - EXIT HUP INT TERM
	set +e
	echo 'Native upgrade failed. Restoring previous service files.' >&2
	for dst in "${files[@]}"; do
		if [[ -f "$backup/${dst##*/}" ]]; then
			replace_file "$backup/${dst##*/}" "$dst" || failed=1
		else
			rm -f -- "$dst" || failed=1
		fi
	done
	systemctl daemon-reload || failed=1
	if (( restarted )); then
		systemctl reset-failed "$service" 2>/dev/null || true
		systemctl restart "$service" || failed=1
	fi
	rm -rf -- "$stage"
	if (( failed )); then echo "Rollback incomplete! Check $backup and systemctl status $service." >&2; fi
	exit "$rc"
}

chmod 0644 "$stage/$service"
restarted=0
trap rollback EXIT
trap 'exit 1' HUP INT TERM
for dst in "${files[@]}"; do replace_file "$stage/${dst##*/}" "$dst"; done
systemctl daemon-reload
[[ $(systemctl show -p ExecStart --value "$service") == *'path=/root/antizapret/start-proxy.sh '* ]] ||
	die 'A service override selects a different executable.'
restarted=1
systemctl restart "$service"
# Type=simple reports success before listeners have started. Check the real
# running executable and the ASN socket twice, with the same main PID.
last_pid=
for ((i=0; i<60; i++)); do
	sleep 1
	pid=$(systemctl show -p MainPID --value "$service")
	if [[ "$pid" =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef "$app/antizapret-proxy" && -S /run/antizapret/asn-map.sock ]] &&
		systemctl is-active --quiet "$service"; then
		if [[ "$last_pid" == "$pid" ]]; then
			trap - EXIT HUP INT TERM
			rm -rf -- "$stage"
			echo "AntiZapret native proxy is running (PID $pid)."
			exit 0
		fi
		last_pid=$pid
	else
		last_pid=
	fi
done
die "No healthy native proxy within 60 seconds. Check journalctl -u $service."
