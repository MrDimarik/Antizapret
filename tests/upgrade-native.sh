#!/bin/bash
# Non-root sandbox for the migration and rollback paths. Never run real systemd.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export sandbox="$tmp"
app="$tmp/app"
mkdir -p "$app" "$tmp/legacy" "$tmp/setup/root/antizapret"
mkdir -p "$tmp/setup/etc/systemd/system"
cp setup/etc/systemd/system/antizapret-{health.service,health.timer,upstream.service,adguardhome.service} "$tmp/setup/etc/systemd/system/"
for file in start-proxy.sh up.sh parse.sh doall.sh client.sh restore-backup.py update.sh health.sh; do
	printf '#!/bin/bash\n# new %s\n' "$file" > "$tmp/setup/root/antizapret/$file"
done
for file in up.sh down.sh parse.sh doall.sh; do
	printf '#!/bin/bash\n# old %s\n' "$file" > "$app/$file"
	chmod +x "$app/$file"
done
(cd "$app" && sha256sum up.sh parse.sh doall.sh > .native-scripts.sha256)
touch "$app/setup" "$tmp/old.sock"
for zone in deny.rpz deny2.rpz deny3.rpz proxy.rpz direct-hosts.rpz antizapret-exclude-hosts.txt antizapret-asn-ranges.txt; do
	echo "old $zone" > "$tmp/legacy/$zone"
done
echo 'return nil -- ignored' > "$tmp/legacy/renumber.lua"
cat > "$tmp/antizapret.service" <<'UNIT'
[Unit]
After=network-online.target systemd-networkd.service
Wants=network-online.target antizapret-upstream.service kresd@4.service kresd@5.service kresd@6.service
[Service]
ExecStart=/root/antizapret/proxy.py --expire 7200
UNIT
cp "$tmp/antizapret.service" "$tmp/original.unit"
cat > "$tmp/build-native.sh" <<'BUILD'
cat > "$1" <<'BIN'
#!/bin/bash
[[ $1 == --check-config && $2 == --rules-dir && -s $3/deny.rpz && ! -f $sandbox/bad-config ]]
BIN
chmod +x "$1"
BUILD
cat > "$tmp/migrate" <<'MOCK'
#!/bin/bash
flock() { :; }
sleep() { :; }
systemctl() {
	echo "$*" >> "$sandbox/trace"
	case "$*" in
		"show -p FragmentPath "*) echo "$sandbox/antizapret.service" ;;
		"show -p After "*) echo 'network-online.target' ;;
		"show -p LoadState "*) echo loaded ;;
		"show -p ActiveState --value antizapret-update.service") echo inactive ;;
		"show -p ActiveState --value kresd@6.service") echo inactive ;;
		"show -p ActiveState "*) echo active ;;
		"show -p ExecStart "*) echo '{ path=/root/antizapret/start-proxy.sh ; }' ;;
		"show -p Wants "*) echo 'antizapret-adguardhome.service' ;;
		"show -p MainPID "*) echo 123 ;;
		"is-enabled kresd@1.service") echo enabled ;;
		"is-enabled kresd@2.service") echo enabled-runtime ;;
		"is-enabled "*) echo disabled; return 1 ;;
		"start antizapret.service")
			if grep -q 'start-proxy.sh' "$sandbox/antizapret.service"; then
				if [[ -e "$sandbox/fail" ]]; then touch "$sandbox/db"; return 1; fi
				echo 123 > "$sandbox/ready"
			fi ;;
	esac
	return 0
}
MOCK
# Only the rewritten copy is invoked. All mutable paths are inside the fixture.
sed -e 's|^app=.*|app="$sandbox/app"|' \
	-e 's|^unit=.*|unit="$sandbox/antizapret.service"|' \
	-e 's|^legacy=.*|legacy="$sandbox/legacy"|' \
	-e 's|^rules=.*|rules="$sandbox/dns"|' \
	-e 's|^ready=.*|ready="$sandbox/ready"|' \
	-e 's|^database=.*|database="$sandbox/db"|' \
	-e 's|^exec 9>.*|exec 9>"$sandbox/lock"|' \
	-e 's|/proc/$pid/exe -ef|-f|' \
	-e 's|-S /run/antizapret/asn-map.sock|-f "$sandbox/old.sock"|' \
	-e 's|$EUID == 0|1 == 1|' upgrade-native.sh >> "$tmp/migrate"
! grep -Eq '^([a-z]+=[/]|exec 9>[/])' "$tmp/migrate" || exit 1
expect_error() {
	if bash "$tmp/migrate" > "$tmp/out" 2>&1; then echo "Expected failure: $1" >&2; exit 1; fi
	grep -Fq "$1" "$tmp/out" || { cat "$tmp/out"; exit 1; }
	cmp "$tmp/original.unit" "$tmp/antizapret.service"
}
echo 'policy.add(...)' > "$tmp/legacy/custom.lua"
expect_error 'Review custom Lua'
echo '-- no custom policies' > "$tmp/legacy/custom.lua"
cp "$app/up.sh" "$tmp/up.sh"
echo '# local edit' >> "$app/up.sh"
expect_error 'Local changes'
grep -q 'local edit' "$app/up.sh"
cp "$tmp/up.sh" "$app/up.sh"
touch "$tmp/bad-config"
expect_error 'Native upgrade failed'
if grep -qx 'stop antizapret.service' "$tmp/trace"; then exit 1; fi
mv "$tmp/bad-config" "$tmp/fail"
expect_error 'Native upgrade failed'
grep -qx 'enable --no-reload kresd@1.service' "$tmp/trace"
grep -qx 'enable --runtime --no-reload kresd@2.service' "$tmp/trace"
grep -qx 'start kresd@5.service' "$tmp/trace"
grep -qx 'start antizapret-update.timer' "$tmp/trace"
cmp "$tmp/up.sh" "$app/up.sh"
[[ ! -e "$tmp/db" && ! -e "$tmp/dns/deny.rpz" && ! -e "$app/antizapret-proxy" ]]
mv "$tmp/fail" "$tmp/failure-tested"
bash "$tmp/migrate"
grep -qx 'enable --now antizapret-health.timer' "$tmp/trace"
cmp "$tmp/setup/etc/systemd/system/antizapret-health.timer" "$tmp/antizapret-health.timer"
cmp "$tmp/legacy/deny.rpz" "$tmp/dns/deny.rpz"
grep -q '^After=.*antizapret-adguardhome.service' "$tmp/antizapret.service"
grep -q '^Wants=.*antizapret-adguardhome.service' "$tmp/antizapret.service"
if grep -q kresd "$tmp/antizapret.service"; then exit 1; fi
grep -q 'start-proxy.sh --expire 7200' "$tmp/antizapret.service"
cmp "$app/client.sh" "$tmp/setup/root/antizapret/client.sh"
cmp "$app/restore-backup.py" "$tmp/setup/root/antizapret/restore-backup.py"
bash "$tmp/migrate" # first Go version with legacy socket
mv "$tmp/old.sock" "$tmp/retired"
echo 'updated' > "$tmp/dns/deny.rpz"
echo '# newer version' >> "$tmp/setup/root/antizapret/parse.sh"
bash "$tmp/migrate"
grep -qx 'updated' "$tmp/dns/deny.rpz"
cmp "$app/parse.sh" "$tmp/setup/root/antizapret/parse.sh"
echo 'Native upgrade fixtures passed'
