#!/bin/bash
# Usage: bash build-native.sh OUT [--install-go]
# By default no packages are installed. A local binary requires its known SHA-256.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || -z "$1" || ( $# -eq 2 && "$2" != --install-go ) ]]; then
	echo 'Usage: bash build-native.sh OUT [--install-go]' >&2
	exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=$1
[[ "$out" == */* ]] || out="./$out"
[[ ! -d "$out" ]] || { echo "Output is a directory: $out" >&2; exit 2; }
tmp=$(mktemp -- "$out.tmp.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT

select_go() {
	local candidate version
	for candidate in go /usr/local/go/bin/go /usr/lib/go-*/bin/go; do
		command -v "$candidate" >/dev/null || continue
		version=$("$candidate" env GOVERSION 2>/dev/null) || continue
		if [[ $version =~ ^go([0-9]+)\.([0-9]+) ]] &&
			(( BASH_REMATCH[1] > 1 || BASH_REMATCH[2] >= 23 )); then
			go_bin=$(command -v "$candidate")
			return 0
		fi
	done
	return 1
}

if [[ -n "${ANTIZAPRET_PROXY_BIN:-}" ]]; then
	[[ "${ANTIZAPRET_PROXY_SHA256:-}" =~ ^[[:xdigit:]]{64}$ ]] || {
		echo 'Supply the expected ANTIZAPRET_PROXY_SHA256 for the prebuilt binary.' >&2
		exit 2
	}
	cp -- "$ANTIZAPRET_PROXY_BIN" "$tmp"
	sum=$(sha256sum < "$tmp")
	[[ "${sum%% *}" == "${ANTIZAPRET_PROXY_SHA256,,}" ]] || {
		echo 'AntiZapret proxy checksum mismatch.' >&2
		exit 1
	}
else
	export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
	if ! select_go && [[ "${2:-}" == --install-go ]]; then
		apt-get update
		# Older Ubuntu LTS releases can ship a pre-1.23 default golang-go.
		pkg=$(apt-cache search --names-only '^golang-1\.[0-9]+-go$' |
			awk -F '[.-]' '$3 + 0 >= 23 {print $1 "-" $2 "." $3 "-go"}' |
			sort -Vu | tail -n 1)
		apt-get install -y --no-install-recommends ca-certificates "${pkg:-golang-go}"
	fi
	if ! select_go; then
		echo 'Go >= 1.23 required. Install Go or set ANTIZAPRET_PROXY_BIN and ANTIZAPRET_PROXY_SHA256.' >&2
		exit 1
	fi
	module="$root/setup/root/antizapret/native"
	"$go_bin" -C "$module" test -mod=readonly ./...
	"$go_bin" -C "$module" build -mod=readonly -trimpath -buildvcs=false -o "$(realpath -- "$tmp")" .
fi
chmod 0755 "$tmp"
# Exercise the entry point before replacing anything on a running host.
"$tmp" --help >/dev/null 2>&1
mv -fT -- "$tmp" "$out"
trap - EXIT
sha256sum -- "$out"
