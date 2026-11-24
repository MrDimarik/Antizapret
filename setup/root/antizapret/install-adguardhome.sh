#!/bin/bash
set -e

version=v0.107.80
case "$(uname -m)" in
	x86_64) arch=amd64; checksum=28593bc761d71469abdbc6f39ca42cbed763ec92b63082c729177b037ed51d18 ;;
	aarch64) arch=arm64; checksum=d5e17d0d724418ddef8b7723ed8ade7eef4e621ec5b0e43a341859cca71a3d8f ;;
	armv7l) arch=armv7; checksum=760b941d49eaf92c3fd85ddd47f81530382f5cab8054165fd7f4089e1e9389dc ;;
	armv6l) arch=armv6; checksum=e42499af6434625506e13a64cbc281c65f94a956d5bdc6af0bfe4841d11729fd ;;
	i?86) arch=386; checksum=6f8dcf4b66bf0573e3cda13da3a56b7cf545e12d7ff34c9f1a97021f611e5fcd ;;
	*) echo 'Unsupported AdGuard Home architecture.' >&2; exit 2 ;;
esac

binary=/usr/local/lib/antizapret-adguardhome/AdGuardHome
state=/var/lib/antizapret-adguardhome
if [[ ! -x "$binary" ]] || ! "$binary" --version 2>&1 | grep -Fq "$version"; then
	stage="$(mktemp -d)"
	trap 'rm -rf -- "$stage"' EXIT
	archive="$stage/AdGuardHome.tar.gz"
	if [[ -n "$1" ]]; then
		cp -- "$1" "$archive"
	else
		curl -4fsSL --connect-timeout 15 --max-time 120 \
			"https://github.com/AdguardTeam/AdGuardHome/releases/download/$version/AdGuardHome_linux_$arch.tar.gz" -o "$archive"
	fi
	printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
	tar -xOzf "$archive" ./AdGuardHome/AdGuardHome > "$stage/AdGuardHome"
	install -D -m 755 "$stage/AdGuardHome" "$binary"
fi

if ! id -u antizapret-dns >/dev/null 2>&1; then
	useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin antizapret-dns
fi
install -d -m 750 -o antizapret-dns -g antizapret-dns "$state"
if [[ ! -e "$state/AdGuardHome.yaml" ]]; then
	install -m 640 -o antizapret-dns -g antizapret-dns /etc/antizapret/AdGuardHome.yaml "$state/AdGuardHome.yaml"
fi
runuser -u antizapret-dns -- "$binary" --check-config --config "$state/AdGuardHome.yaml" --work-dir "$state"
