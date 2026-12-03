#!/bin/sh
# Regenerate ../../wireguard_hybrid_handshake.json from tailscale/wireguard-go a8c4fbf itself.
#
# geiserx_vectors_test.go is copied into package `device` of a scratch copy of wireguard-go and
# run there, so the vectors come from wireguard-go's own handshake code. Needs Go >= 1.26
# (testing/cryptotest.SetGlobalRandom). The output is deterministic: running this twice gives
# identical bytes.
#
# Usage: gen.sh [OUT]            fetch wireguard-go with `go mod download`
#        WG_GO_DIR=<checkout> gen.sh [OUT]   use a local checkout, which must be at a8c4fbf
set -eu

rev=a8c4fbf26d6c5a18b4275dac8e8a967af8a075d6
modver=v0.0.0-20261121000637-a8c4fbf26d6c
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../wireguard_hybrid_handshake.json}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac

if [ -n "${WG_GO_DIR:-}" ]; then
	head=$(git -C "$WG_GO_DIR" rev-parse HEAD)
	if [ "$head" != "$rev" ]; then
		echo "WG_GO_DIR is at $head, want $rev" >&2
		exit 1
	fi
	src=$WG_GO_DIR
else
	src=$(cd "$here" && GOFLAGS=-mod=mod go mod download -json "github.com/tailscale/wireguard-go@$modver" |
		sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -R "$src"/. "$tmp"/
chmod -R u+w "$tmp"
rm -rf "$tmp/.git"
cp "$here/geiserx_vectors_test.go" "$tmp/device/"
cd "$tmp"
GEISERX_WG_HYBRID_OUT=$out WG_GO_REV=$rev \
	go test -count=1 -tags geiserx_wg_hybrid -run '^TestGeiserXHybridVectors$' ./device
