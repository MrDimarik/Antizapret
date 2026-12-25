#!/bin/bash
set -eo pipefail
export LC_ALL=C
shopt -s nullglob

# Обработка ошибок
handle_error() {
	echo "$(lsb_release -ds) $(uname -r) $(date --iso-8601=seconds)"
	echo -e "\e[1;31mError at line $2: $3 (exit code $1)\e[0m"
	exit 1
}
trap 'handle_error $? $LINENO "$BASH_COMMAND"' ERR

rules_dir=/etc/antizapret/dns

zone_header() {
	printf '$TTL 86400\n@ SOA . . (1 1 1 1 86400)\n'
}

# Локальный direct-hosts должен быть корректным целиком. В общих списках
# допускаются одноуровневые имена, пропускаем испорченные строки выгрузок.
valid_hosts() {
	awk -v mode="$1" -v src="${2:-}" '
		function valid(name,   i,n,labels) {
			if (!length(name) || length(name) > 253 || name ~ /[^a-z0-9.-]|^[.-]|[.-]$|\.[.-]|-\./)
				return 0
			if (length(name) > 63) {
				n = split(name, labels, /\./)
				for (i = 1; i <= n; i++)
					if (length(labels[i]) > 63) return 0
			}
			return mode != "direct" || index(name, ".")
		}
		!NF { next }
		mode == "include" && $0 == "." { print; next }
		{
			sub(/\.$/, "")
			if (!valid($0)) {
				if (mode == "direct") {
					print "Invalid domain in " src " on line " NR > "/dev/stderr"
					exit 1
				}
				skipped++
				next
			}
			print
		}
		END { if (skipped) print "Skipped " skipped " malformed " mode " domain(s)" > "/dev/stderr" }
	'
}

# Если имя длиннее 251 байта, к нему уже нельзя добавить метку "*.".
host_records() {
	awk -v target="$1" '
		$0 == "." { print "*. CNAME " target; next }
		{ print $0 " CNAME " target }
		length($0) <= 251 { print "*." $0 " CNAME " target }
	'
}

publish_dns() (
	set -eo pipefail
	local staging file published=n
	local -a files=(deny.rpz deny2.rpz deny3.rpz proxy.rpz antizapret-exclude-hosts.txt)
	local -a changed=()
	staging="$(mktemp -d "$rules_dir/.stage.XXXXXX")"
	cleanup_stage() {
		# При ошибке mv откатываем уже заменённые файлы под той же блокировкой.
		if [[ "$published" == n ]]; then
			for file in "${changed[@]}"; do
				if [[ -f "$staging/.old-$file" && ! -e "$staging/$file" ]]; then
					mv -fT -- "$staging/.old-$file" "$rules_dir/$file" || {
						echo "Failed to restore $file. Backups retained in $staging" >&2
						return 1
					}
				fi
			done
		fi
		rm -rf -- "$staging"
	}
	trap cleanup_stage EXIT

	# Проверяем все семь файлов вместе. ASN обновляется отдельно через --update-asn.
	cp -- "$rules_dir/antizapret-asn-ranges.txt" "$staging/"
	for file in "${files[@]}"; do
		cp -- "$1/$file" "$staging/"
	done
	{
		zone_header
		sed -E 's/[#;].*//; s/^[[:space:]]+|[[:space:]]+$//g; s/.*/\L&/' config/direct-hosts.txt |
			valid_hosts direct config/direct-hosts.txt | sort -u | host_records .
		# An explicit exception to direct routing pins the upstream exit.
		if [[ -e config/upstream-hosts.txt ]]; then
			sed -E 's/[#;].*//; s/^[[:space:]]+|[[:space:]]+$//g; s/.*/\L&/' config/upstream-hosts.txt |
				valid_hosts direct config/upstream-hosts.txt | sort -u | host_records rpz-passthru.
		fi
	} > "$staging/direct-hosts.rpz"
	files+=(direct-hosts.rpz)
	./antizapret-proxy --check-config --rules-dir "$staging"

	# Читатель в Go удерживает LOCK_SH на том же каталоге.
	exec 8<"$rules_dir"
	flock -x 8
	for file in "${files[@]}"; do
		if ! cmp -s "$staging/$file" "$rules_dir/$file"; then
			chmod 0644 "$staging/$file"
			ln -- "$rules_dir/$file" "$staging/.old-$file"
			changed+=("$file")
		fi
	done
	for file in "${changed[@]}"; do
		mv -fT -- "$staging/$file" "$rules_dir/$file"
	done
	published=y
	exec 8<&-

	if (( ${#changed[@]} )) && [[ "$CLEAR_DNS_CACHE" == y && -e /run/antizapret/dns.ready ]]; then
		systemctl kill --kill-who=main -s HUP antizapret.service
	fi
)

cd /root/antizapret
# Режимы ip, hosts и direct-hosts используют общие рабочие файлы.
exec 9<.
flock -x 9
source setup
if [[ $# -eq 1 && "$1" == direct-hosts ]]; then
	publish_dns "$rules_dir"
	exit 0
fi

DO_IP= DO_HOST=
for arg; do
	case "$arg" in
		ip|ips) DO_IP=1 ;;
		host|hosts) DO_HOST=1 ;;
		*) echo "Ignored invalid parameter: $arg" ;;
	esac
done
[[ -z "$DO_IP$DO_HOST" ]] && DO_IP=1 DO_HOST=1

echo 'Parse AntiZapret VPN files:'

# Keep the boot files and exports for the other view on a partial refresh.
# Only publish completed output files. The directory lock serializes writers.
rm -rf -- temp
mkdir -p temp/out result
trap 'rm -rf -- temp' EXIT
trap 'exit 1' HUP INT TERM

replace_set() {
	local name="antizapret-$1" pending="az-next-$1"
	{
		echo "create $name hash:net -exist"
		echo "create $pending hash:net -exist"
		echo "flush $pending"
		awk -v name="$pending" '{ print "add", name, $0, "-exist" }' "temp/out/$1-ips.txt" || exit 1
	} | ipset restore
	ipset swap "$pending" "$name"
	ipset destroy "$pending"
}

publish_route() {
	local src=$1 dest=$2 tmp
	if cmp -s -- "$src" "$dest"; then return 0; fi
	tmp=$(mktemp -- "$dest.XXXXXX")
	if ! cp -- "$src" "$tmp" || ! chmod 0644 "$tmp" || ! mv -fT -- "$tmp" "$dest"; then
		rm -f -- "$tmp"
		return 1
	fi
}

# sed/awk accept a final line without LF. Never rewrite user configuration on a timer.

if [[ -n "$DO_IP" ]]; then
	echo 'IPs...'

	# Обрабатываем конфигурационные файлы
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' config/*exclude-ips.txt | sort -u > temp/exclude-ips.txt
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' discord-voice-ips.txt download/*ips.txt config/*include-ips.txt | sort -u > temp/include-ips.txt

	# Убираем IPv4-адреса из исключений
	comm -13 temp/exclude-ips.txt temp/include-ips.txt > temp/route-ips.txt

	# Обрабатываем конфигурационные файлы
	awk -F'[/.]' 'NF==5 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 && $5>=1 && $5<=32 {print}' temp/route-ips.txt > temp/out/route-ips.txt

	# Выводим результат
	echo "$(wc -l < temp/out/route-ips.txt) - route-ips.txt"

	# Обрабатываем список запрещенных сетей для форвардинга
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' config/*drop-ips.txt | sort -u \
	| awk -F'[/.]' 'NF==5 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 && $5>=1 && $5<=32 {print}' > temp/out/drop-ips.txt

	# Выводим результат
	echo "$(wc -l < temp/out/drop-ips.txt) - drop-ips.txt"

	# Обновляем ipset antizapret-drop
	replace_set drop

	# Обрабатываем список IP-источников, которым запрещены входящие подключения к серверу (INPUT)
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' config/*deny-ips.txt | sort -u \
	| awk -F'[/.]' 'NF==5 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 && $5>=1 && $5<=32 {print}' > temp/out/deny-ips.txt

	# Выводим результат
	echo "$(wc -l < temp/out/deny-ips.txt) - deny-ips.txt"

	# Обновляем ipset antizapret-deny
	replace_set deny

	[[ "$ALTERNATIVE_CLIENT_IP" == 'y' ]] && IP="${CLIENT_IP:-172}" || IP=10
	[[ "$ALTERNATIVE_FAKE_IP" == 'y' ]] && FAKE_IP="${FAKE_IP:-198.18}" || FAKE_IP="$IP.30"

	# Создаем файл для OpenVPN и файлы маршрутов для роутеров
	DNS_IP=94.140.14.14
	echo "push \"route $FAKE_IP.0.0 255.254.0.0\"" > temp/out/DEFAULT
	echo -e "route 0.0.0.0 128.0.0.0 net_gateway\nroute 128.0.0.0 128.0.0.0 net_gateway\nroute $FAKE_IP.0.0 255.254.0.0" > temp/out/tp-link-openvpn-routes.txt
	printf 'route add %s mask 255.255.255.255 0.0.0.0\nroute add %s mask 255.254.0.0 0.0.0.0\n' \
		"$DNS_IP" "$FAKE_IP.0.0" > temp/out/keenetic-wireguard-routes.txt
	echo "/ip route add dst-address=$DNS_IP/32 gateway=$IP.29.8.1 distance=1 comment=\"antizapret-wireguard\"" > temp/out/mikrotik-wireguard-routes.txt
	echo "/ip route add dst-address=$FAKE_IP.0.0/15 gateway=$IP.29.8.1 distance=1 comment=\"antizapret-wireguard\"" >> temp/out/mikrotik-wireguard-routes.txt
	# Convert all prefixes in one pass instead of spawning sipcalc and
	# several shells for each CIDR. Masks are exact for prefix lengths 1..32.
	awk -F/ -v gateway="$IP.29.8.1" '
		{
			mask=""
			for (i=0;i<4;i++) {
				n=$2-8*i
				octet=(n>=8 ? 255 : (n<=0 ? 0 : 256-2^(8-n)))
				mask=mask (i ? "." : "") octet
			}
			print "push \"route " $1 " " mask "\"" >> "temp/out/DEFAULT"
			print "route " $1 " " mask >> "temp/out/tp-link-openvpn-routes.txt"
			print "route add " $1 " mask " mask " 0.0.0.0" >> "temp/out/keenetic-wireguard-routes.txt"
			print "/ip route add dst-address=" $0 " gateway=" gateway " distance=1 comment=\"antizapret-wireguard\"" >> "temp/out/mikrotik-wireguard-routes.txt"
		}' temp/out/route-ips.txt

	# Обновляем файл DEFAULT в OpenVPN только если файл изменился
	mkdir -p /etc/openvpn/server/ccd
	publish_route temp/out/DEFAULT /etc/openvpn/server/ccd/DEFAULT

	# Создаем файл ips для WireGuard/AmneziaWG
	echo -n ", $FAKE_IP.0.0/15" > temp/out/ips
	awk '{printf ", %s", $0}' temp/out/route-ips.txt >> temp/out/ips

	# Обновляем файл ips в WireGuard/AmneziaWG только если файл изменился
	publish_route temp/out/ips /etc/wireguard/ips

	# Обрабатываем конфигурационные файлы
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' config/*forward-ips.txt temp/route-ips.txt | sort -u \
	| awk -F'[/.]' 'NF==5 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 && $5>=1 && $5<=32 {print}' > temp/out/forward-ips.txt

	# Выводим результат
	echo "$(wc -l < temp/out/forward-ips.txt) - forward-ips.txt"

	# Обновляем ipset antizapret-forward
	replace_set forward

	if [[ "$ATTACK_PROTECTION" == 'y' ]]; then
		# Обрабатываем конфигурационные файлы
		sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d' config/*allow-ips.txt | sort -u \
		| awk -F'[/.]' 'NF==5 && $1>=0 && $1<=255 && $2>=0 && $2<=255 && $3>=0 && $3<=255 && $4>=0 && $4<=255 && $5>=1 && $5<=32 {print}' > temp/out/allow-ips.txt

		# Выводим результат
		echo "$(wc -l < temp/out/allow-ips.txt) - allow-ips.txt"

		# Обновляем ipset antizapret-allow
		replace_set allow
	fi
fi

if [[ -n "$DO_HOST" ]]; then
	echo 'Hosts...'

	set -o pipefail
	for deny in deny deny2 deny3; do
		{
			zone_header
			sed 's/\r//g; /^;/d; /^$/d' download/*"$deny"-rpz.txt config/*"$deny"-rpz.txt
		} > "temp/out/$deny.rpz"
	done

	# Обрабатываем конфигурационные файлы
	sed -E 's/[\r[:space:]]+//g; /^\.$/!{/^[[:punct:]]/d;}; /^$/d; s/[]_~:/?#\[@!$&'\''()*+,;=].*//; s/.*/\L&/' download/*include-hosts.txt config/*include-hosts.txt | valid_hosts include > temp/include-hosts.txt
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d; s/[]_~:/?#\[@!$&'\''()*+,;=].*//; s/.*/\L&/' download/*exclude-hosts.txt config/*exclude-hosts.txt | valid_hosts exclude | sort -u > temp/exclude-hosts.txt
	sed -E 's/[\r[:space:]]+//g; /^[[:punct:]]/d; /^$/d; s/[]_~:/?#\[@!$&'\''()*+,;=].*//; s/.*/\L&/' download/*remove-hosts.txt config/*remove-hosts.txt | valid_hosts remove | sort -u > temp/remove-hosts.txt

	# Обрабатываем список заблокированных ресурсов
	# Удаляем лишнее и преобразуем доменные имена содержащие международные символы в формат Punycode
	[[ -n "$(compgen -G 'download/*domain.txt')" ]] && \
	sed -n 's/^[[:punct:]]\+//; s/[[:punct:]]\+$//; /\./{s/.*/\L&/; /^[а-яa-z0-9.-]\+$/{/[^.]\{64\}/!p}}' download/*domain.txt \
	| CHARSET=UTF-8 idn --no-tld | valid_hosts include >> temp/include-hosts.txt

	# Удаляем домены казино и букмекеров
	if [[ "$CLEAR_HOSTS" == 'y' ]]; then
		{ grep -Evi '[ck]a+[szc3]+[iley1]+n+[0-9o]|[vw][uy]+[l1]+[kc]a+n|[vw]a+[vw]+a+d+a|x-*bet|most-*bet|leon-*bet|rio-*bet|mel-*bet|ramen-*bet|marathon-*bet|max-*bet|bet-*win|gg-*bet|spin-*bet|banzai-*bet|1iks-*bet|x-*slot|sloto-*zal|max-*slot|bk-*leon|gold-*fishka|play-*fortuna|dragon-*money|poker-*dom|1-*win|crypto-*bos|free-*spin|fair-*spin|no-*deposit|igrovye|avtomaty|bookmaker|slottica|sykaaa|admiral-*x|x-*admiral|pin-*up|pari-*match|betting|partypoker|jackpot|bonus|azino[0-9-]|888-*starz|zooma[0-9-]|zenit-*bet|eldorado|slots|vodka|new-?retro|platinum|igrat|flagman|arkada|vpn|proxy|diplom|attestat|kupit|pra[vw]a|svidetelstv[ao]|armada|spra[vw]k[ai]|black-*sprut|zooma|^1[^0-9]{5}\.' temp/include-hosts.txt || [[ $? == 1 ]]; } | sort -u > temp/include-hosts2.txt
	else
		sort -u temp/include-hosts.txt > temp/include-hosts2.txt
	fi

	# Удаляем не существующие домены
	comm -13 temp/remove-hosts.txt temp/include-hosts2.txt > temp/include-hosts3.txt
	comm -13 temp/remove-hosts.txt temp/exclude-hosts.txt > temp/out/exclude-hosts.txt

	# Удаляем избыточные поддомены
	if [[ "$ROUTE_ALL" == 'y' ]]; then
		sed -E '/\..*\./ s/^([0-9]*www[0-9]*|hd[0-9]*|[0-9]+)\.//' temp/include-hosts3.txt > temp/include-hosts4.txt
	else
		# Добавляем исключённые домены для дальнейшего удаления избыточных доменов
		sed -E '/\..*\./ s/^([0-9]*www[0-9]*|hd[0-9]*|[0-9]+)\.//' temp/include-hosts3.txt temp/out/exclude-hosts.txt > temp/include-hosts4.txt
	fi

	# Удаляем избыточные домены
	rev temp/include-hosts4.txt | \
	sort -t '.' -k1,1 -k2,2 -k3,3 -k4,4 -k5,5 -k6,6 -k7,7 -k8,8 -k9,9 -k10,10 -k11,11 -k12,12 -k13,13 -k14,14 -k15,15 -k16,16 -k17,17 -k18,18 -k19,19 -k20,20 | \
	awk 'BEGIN { last = "" }
	{
		if (last != "" && index($0, last ".") == 1) {
			next
		}
		last = $0
		print $0
	}' | rev | sort -u > temp/include-hosts5.txt

	if [[ "$ROUTE_ALL" == 'y' ]]; then
		# Пустим все домены через AntiZapret VPN
		{ echo '.'; sed '/^\.$/d' temp/include-hosts5.txt; } > temp/out/include-hosts.txt
	else
		# Удаляем исключённые домены
		comm -23 temp/include-hosts5.txt temp/out/exclude-hosts.txt > temp/out/include-hosts.txt
	fi

	# Выводим результат
	echo "$(wc -l < temp/out/include-hosts.txt) - include-hosts.txt"
	echo "$(wc -l < temp/out/exclude-hosts.txt) - exclude-hosts.txt"

	# Общий снимок исключений для доменов и ASN.
	{
		sha256sum < temp/out/exclude-hosts.txt
		cat temp/out/exclude-hosts.txt
	} > temp/out/antizapret-exclude-hosts.txt

	{
		zone_header
		host_records . < temp/out/include-hosts.txt
		host_records rpz-passthru. < temp/out/exclude-hosts.txt
		sed 's/\r//g; /^;/d; /^$/d' config/*proxy-rpz.txt
	} > temp/out/proxy.rpz
	publish_dns temp/out
fi

for output in temp/out/*; do
	mv -fT -- "$output" "result/${output##*/}"
done
rm -rf -- temp
trap - EXIT HUP INT TERM
exec 9<&-
./custom-parse.sh "$@" || true

exit 0
