#!/bin/bash
# Upgrade only AntiZapret DNS and its list publishers. No package operations.
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
app=/root/antizapret
unit=/etc/systemd/system/antizapret.service
service=antizapret.service
timer=antizapret-update.timer
adguard=antizapret-adguardhome.service
legacy=/etc/knot-resolver
rules=/etc/antizapret/dns
ready=/run/antizapret/dns.ready
database=/var/lib/antizapret/mappings.db
scripts=(start-proxy.sh parse.sh doall.sh up.sh client.sh restore-backup.py update.sh health.sh)
snapshots=(deny.rpz deny2.rpz deny3.rpz proxy.rpz direct-hosts.rpz antizapret-exclude-hosts.txt antizapret-asn-ranges.txt)

die() { echo "$*" >&2; exit 1; }

# Only replace a known release or a previously installed, unmodified file.
# These initial hashes cover the Python and first native releases.
declare -A old=(
	[health.sh]=untracked
	[update.sh]=cc2eeaee1c4fae4c784b42f0fadeb5e1717946ad95a294f7033e9a70110c734d
	[client.sh]=9451e1a66f0900b297eff5f5c98cde63f13771cd7628a3b86b398901e8a495d1
	[restore-backup.py]=9e77bf1efee44efdbdf47bc79b1765eb8aebf383ee576ee84c5bcfb87ab5b6d5
	[start-proxy.sh]=9e3556e8140ab1b806f1669db4d227c42db406b70c97c1b2ae88c8f0ca8de630
	[parse.sh]=6c761483b3df67f50836a69eedee33d68bbdc0f0047b7d50d8fd18aa25e59f06
	[doall.sh]=fd595c9b47ba604c3ef3a793b12fd82c475bd1a4583ed798c1737ad696ac7913
	[up.sh]=4d83149693625d6531c675bfc92aaf546995c92052ada117f863297e5d745a14
)
stage_scripts() {
	local file hash
	for file in "${scripts[@]}"; do
		install -m 0755 "$root/setup/root/antizapret/$file" "$stage/$file"
		if [[ $file == *.sh ]]; then bash -n "$stage/$file"; fi
		if [[ -f "$app/$file" ]] && ! cmp -s "$app/$file" "$stage/$file"; then
			hash=$(sha256sum < "$app/$file")
			hash=${hash%% *}
			if [[ "$hash" != "${old[$file]}" ]] &&
				! awk -v file="$file" -v hash="$hash" '$1==hash && ($2==file || $2=="*" file) { ok=1 }
					END { exit !ok }' "$app/.native-scripts.sha256" 2>/dev/null; then
				die "Local changes in $app/$file. Review and merge before upgrading."
			fi
		fi
	done
	(cd "$stage" && sha256sum "${scripts[@]}" > .native-scripts.sha256)
}

# Keep user unit customizations. New health units are only activated on
# first installation. Existing timer enablement is an administrator choice.
install_health=0
stage_services() {
	local dir=${unit%/*} src="$root/setup/etc/systemd/system" name dest hash
	for name in antizapret-health.service antizapret-health.timer antizapret-adguardhome.service antizapret-upstream.service; do
		dest="$dir/$name"
		[[ -f "$src/$name" ]] || die "Missing packaged unit $name"
		if [[ -e "$dest" || -L "$dest" ]]; then
			[[ -f "$dest" && ! -L "$dest" ]] || die "Unexpected unit $dest"
			if cmp -s "$src/$name" "$dest"; then continue; fi
			hash=$(sha256sum < "$dest")
			case "$name:${hash%% *}" in
				antizapret-adguardhome.service:215a0c5ac26cfa0e3900574a56d29f56b5f5e3fb61ea06f21ac6eb0b91e5525c) ;;
				antizapret-upstream.service:6d58750dea2d405634cc0982eacdab8d05a4d1661f0adc79119fe58882c4962e) ;;
				*) die "Local changes in $dest. Review and merge before upgrading." ;;
			esac
		elif [[ $name == antizapret-health.timer ]]; then
			install_health=1
		elif [[ $name != antizapret-health.service ]]; then
			continue
		fi
		install -m 0644 "$src/$name" "$stage/$name"
		files+=("$dest")
	done
}

stage_rules() {
	local src=$rules file
	if (( migrating )); then
		src=$legacy
		for file in "$legacy"/{custom,renumber}*.lua; do
			[[ -e "$file" || -L "$file" ]] || continue
			# Never execute Lua. Permit only comments, blank lines and return nil.
			awk '/^[[:space:]]*(return[[:space:]]+nil[[:space:]]*;?[[:space:]]*)?(--.*)?$/ { next }
				{ exit 1 }' "$file" || die "Review custom Lua in $file before migration."
		done
	fi
	mkdir "$stage/dns"
	for file in "${snapshots[@]}"; do
		[[ -f "$src/$file" ]] || die "Missing DNS snapshot $src/$file. Refresh the old lists first."
		install -m 0644 "$src/$file" "$stage/dns/$file"
	done
	"$stage/antizapret-proxy" --check-config --rules-dir "$stage/dns"
}

stage_unit() {
	# Keep manual limits, hooks and command-line flags. Drop the old resolver
	# dependency even on a customised Wants= line. Refuse ambiguous overrides.
	if grep -Eq '^ExecStart=.*[[:space:]]-{1,2}(asn-socket|dns|direct-dns|proxy|direct-proxy|direct-hosts-proxy|exclude-file|exclude-hosts|rules-dir|ready-file)(=|[[:space:]]|$)' "$unit"; then
		die "Review retired DNS flags or custom rules/ready paths in $unit before upgrading."
	fi
	awk '
		/^(After|Wants|Requires)=/ {
			key=substr($0,1,index($0,"="))
			value=substr($0,length(key)+1)
			if (value ~ /\\$/) exit 2
			n=split(value,parts,/[ \t]+/)
			value=""
			for (i=1;i<=n;i++) {
				if (parts[i] ~ /^kresd@[1-6]\.service$/ || !length(parts[i])) continue
				if (parts[i]=="antizapret-adguardhome.service") added[key]=1
				value=value (length(value)?" ":"") parts[i]
			}
			if (key!="Requires=" && !added[key]) {
				value=value (length(value)?" ":"") "antizapret-adguardhome.service"
				added[key]=1
			}
			if (length(value)) print key value
			next
		}
		/^ExecStart=\/root\/antizapret\/proxy\.py([ \t]|$)/ {
			print "StateDirectory=antizapret"
			print "StateDirectoryMode=0700"
			print "RestartSec=5s"
			sub(/proxy\.py/, "start-proxy.sh")
		}
		/^ExecStart=\/root\/antizapret\/start-proxy\.sh([ \t]|$)/ { count++ }
		{ print }
		END { if (count != 1 || !added["Wants="] || !added["After="]) exit 1 }
	' "$unit" > "$stage/$service" || die "Unsupported unit. Review $unit before upgrading."
	chmod 0644 "$stage/$service"
}

# A rename in the same directory also works while an executable is running.
replace_file() {
	local src=$1 dest=$2 temp
	temp=$(mktemp -- "$dest.XXXXXXXX") || return 1
	if ! cp -p -- "$src" "$temp" || ! mv -fT -- "$temp" "$dest"; then
		rm -f -- "$temp"
		return 1
	fi
}

save_knot_state() {
	local name enabled active
	for name in kresd@{1..6}.service; do
		[[ $(systemctl show -p LoadState --value "$name") != not-found ]] || continue
		enabled=$(systemctl is-enabled "$name" 2>/dev/null) || true
		case "$enabled" in
			enabled|enabled-runtime|disabled|static|indirect|masked|masked-runtime) ;;
			*) die "Unsupported enablement state for $name: $enabled" ;;
		esac
		active=$(systemctl show -p ActiveState --value "$name")
		case "$active" in
			active|inactive|failed) ;;
			*) die "Wait for $name to finish transitioning." ;;
		esac
		printf '%s %s %s\n' "$name" "$enabled" "$active"
	done
}

stop_knot() {
	local name enabled active
	while read -r name enabled active; do
		# Reload once, after all files and instance links have changed.
		systemctl stop "$name"
		case "$enabled" in
			enabled) systemctl disable --no-reload "$name" ;;
			enabled-runtime) systemctl disable --runtime --no-reload "$name" ;;
		esac
	done < "$backup/kresd.state"
}

rollback() {
	local rc=$? dst name enabled active failed=0
	trap - EXIT HUP INT TERM
	set +e
	echo 'Native upgrade failed. Restoring previous service files.' >&2
	if (( starting )); then
		systemctl stop "$service" || failed=1
		# A resumed Python service owns the kernel maps again. Keep the
		# incomplete first import separate from any later native migration.
		if (( python_host && !failed )) && [[ -f "$database" ]]; then
			mv -- "$database" "$backup/mappings.db" || failed=1
		fi
	fi
	if (( enabling_health )); then
		systemctl disable --now antizapret-health.timer || failed=1
	fi
	if (( replacing )); then
		for dst in "${files[@]}"; do
			if [[ -f "$backup/${dst##*/}" ]]; then
				replace_file "$backup/${dst##*/}" "$dst" || failed=1
			else
				rm -f -- "$dst" || failed=1
			fi
		done
	fi
	if (( switched )); then
		while read -r name enabled active; do
			case "$enabled" in
				enabled) systemctl enable --no-reload "$name" || failed=1 ;;
				enabled-runtime) systemctl enable --runtime --no-reload "$name" || failed=1 ;;
			esac
		done < "$backup/kresd.state"
		systemctl daemon-reload || failed=1
		while read -r name enabled active; do
			if [[ $active == active ]]; then systemctl start "$name" || failed=1; fi
		done < "$backup/kresd.state"
		systemctl reset-failed "$service" 2>/dev/null || true
		systemctl start "$service" || failed=1
		# The old Wants= may also have started previously inactive instances.
		while read -r name enabled active; do
			if [[ $active != active ]]; then systemctl stop "$name" || failed=1; fi
		done < "$backup/kresd.state"
	fi
	if (( timer_active )); then systemctl start "$timer" || failed=1; fi
	rm -rf -- "$stage"
	if (( failed )); then echo "Rollback incomplete! Check $backup and systemctl status $service." >&2; fi
	exit "$rc"
}

healthy() {
	local pid=$1
	[[ "$pid" =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef "$app/antizapret-proxy" &&
		-f "$ready" && "$(< "$ready")" == "$pid" ]] && systemctl is-active --quiet "$service"
}

[[ $# == 0 && $EUID == 0 ]] || die 'Run as root: bash upgrade-native.sh'
exec 9>/run/antizapret-native-upgrade.lock
flock -n 9 || die 'Another upgrade is already running.'
[[ -f "$app/setup" && -x "$app/up.sh" && -x "$app/down.sh" ]] || die 'No installed AntiZapret configuration.'
[[ -f "$unit" && ! -L "$unit" && $(systemctl show -p FragmentPath --value "$service") == "$unit" ]] ||
	die 'Expected a regular /etc/systemd/system/antizapret.service.'
systemctl is-active --quiet "$service" || die 'The original AntiZapret service must be active.'
systemctl is-active --quiet "$adguard" || die 'Start the existing AntiZapret AdGuard Home service first.'
[[ " $(systemctl show -p After --value "$adguard") " != *" $service "* ]] ||
	die 'The installed AdGuard unit depends on AntiZapret startup. Review its ordering.'
[[ ! -L "$rules" ]] || die "Unexpected rules symlink: $rules"
migrating=0
python_host=0
if [[ -S /run/antizapret/asn-map.sock ]]; then
	migrating=1
elif ! healthy "$(systemctl show -p MainPID --value "$service")"; then
	die 'Could not identify an active legacy or unified DNS service.'
fi
if grep -q '^ExecStart=/root/antizapret/proxy\.py' "$unit"; then
	python_host=1
	[[ ! -e "$database" ]] || die 'Legacy service with a stale native database. See NATIVE.md before reimporting.'
fi

stage=$(mktemp -d "$app/.upgrade.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
bash "$root/build-native.sh" "$stage/antizapret-proxy"
files=("$app/antizapret-proxy" "$app/.native-scripts.sha256" "$unit")
for file in "${scripts[@]}"; do files+=("$app/$file"); done
if (( migrating )); then
	for file in "${snapshots[@]}"; do files+=("$rules/$file"); done
fi
for dst in "${files[@]}"; do
	[[ ! -L "$dst" && ( ! -e "$dst" || -f "$dst" ) ]] || die "Unexpected destination: $dst"
done
stage_scripts
stage_unit
stage_services
backup=$(mktemp -d "$app/native-backup.XXXXXXXX")
for dst in "${files[@]}"; do
	if [[ -f "$dst" ]]; then cp -p -- "$dst" "$backup/"; fi
done
echo "Backup of replaced files: $backup"
: > "$backup/kresd.state"
if (( migrating )); then save_knot_state > "$backup/kresd.state"; fi

timer_active=0
switched=0
replacing=0
starting=0
enabling_health=0
trap rollback EXIT
trap 'exit 1' HUP INT TERM
if systemctl is-active --quiet "$timer"; then
	timer_active=1
	systemctl stop "$timer"
fi
case "$(systemctl show -p ActiveState --value antizapret-update.service)" in
	inactive|failed) ;;
	*) die 'Wait for the running domain/ASN update to finish.' ;;
esac
# Snapshot after pausing publication. Do not fetch any feeds or regenerate
# policy data during the cutover. Repeat upgrades use the live native files.
stage_rules
if [[ ! -d "$rules" ]]; then install -d -m 0755 "$rules"; fi
switched=1
systemctl stop "$service"
stop_knot
replacing=1
for dst in "${files[@]}"; do
	src="$stage/${dst##*/}"
	if [[ $dst == "$rules/"* ]]; then src="$stage/dns/${dst##*/}"; fi
	replace_file "$src" "$dst"
done
systemctl daemon-reload
[[ $(systemctl show -p ExecStart --value "$service") == *'path=/root/antizapret/start-proxy.sh '* ]] ||
	die 'A service override selects a different executable.'
[[ $(systemctl show -p Wants -p Requires --value "$service") != *kresd@* ]] ||
	die 'A service override still depends on Knot Resolver.'
starting=1
systemctl start "$service"
# Type=simple can report success before listeners have started.
last_pid=
for ((i=0; i<60; i++)); do
	sleep 1
	pid=$(systemctl show -p MainPID --value "$service")
	if healthy "$pid"; then
		if [[ "$last_pid" == "$pid" ]]; then
			if (( install_health )); then
				enabling_health=1
				systemctl enable --now antizapret-health.timer
			fi
			if (( timer_active )); then systemctl start "$timer"; fi
			trap - EXIT HUP INT TERM
			rm -rf -- "$stage"
			echo "AntiZapret native DNS is running (PID $pid)."
			exit 0
		fi
		last_pid=$pid
	else
		last_pid=
	fi
done
die "No healthy native DNS within 60 seconds. Check journalctl -u $service."
