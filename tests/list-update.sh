#!/bin/bash
# Offline fixture. All paths are under a temporary directory.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export sandbox="$tmp"
sed 's|^cd /root/antizapret$|cd "$sandbox"|' setup/root/antizapret/update.sh > "$tmp/update.sh"
grep -qF 'cd "$sandbox"' "$tmp/update.sh"
cd "$tmp"
mkdir download bin
echo "TELEGRAM_INCLUDE=y" > setup
printf '#!/bin/bash\nexit 0\n' >custom-update.sh
echo old >download/bol-van-domain.txt
echo previous >download/antifilter-download-domain.txt
echo '10.0.0.0/8' >download/telegram-ips.txt
echo '192.0.2.0/24' >download/google-ips.txt
cat >bin/curl <<'CURL'
#!/bin/bash
dest=${!#}
case "$dest" in
 *telegram-ips*) echo 192.0.2.1/32 >"$dest" ;;
 *antifilter-download*) exit 7 ;;
 *remove-hosts*) case "$fault" in
   network) exit 22 ;;
   empty) : >"$dest" ;;
   html) echo '<html>unavailable</html>' >"$dest" ;;
   *) echo sample.example >"$dest" ;;
 esac ;;
 *) echo sample.example >"$dest" ;;
esac
CURL
chmod +x bin/curl custom-update.sh
export PATH="$tmp/bin:$PATH"
for fault in network empty html; do
 if fault="$fault" bash update.sh >/dev/null 2>&1;then echo "accepted $fault";exit 1;fi
 grep -qx old download/bol-van-domain.txt
 grep -qx '10.0.0.0/8' download/telegram-ips.txt
 [[ -z $(find . -name '.download.*' -print -quit) ]]
done
fault=ok bash update.sh hosts >/dev/null
grep -qx sample.example download/bol-van-domain.txt
grep -qx previous download/antifilter-download-domain.txt
grep -qx '10.0.0.0/8' download/telegram-ips.txt
fault=ok bash update.sh ips >/dev/null
grep -qx '192.0.2.1/32' download/telegram-ips.txt
grep -qx sample.example download/bol-van-domain.txt
[[ ! -e download/google-ips.txt ]]
echo 'List refresh tests passed'
