#!/bin/sh
# Regenerate ts_tka/tests/data/tka_write_golden.json from tailscale.com v1.106.0 itself.
#
# Usage: gen.sh [OUT]                       fetch tailscale.com with `go mod download`
#        TS_GO_DIR=<checkout> gen.sh [OUT]  use a local checkout of tailscale.com v1.106.0
set -eu

version=v1.106.0
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../../../ts_tka/tests/data/tka_write_golden.json}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/ts"
if [ -n "${TS_GO_DIR:-}" ]; then
	if git -C "$TS_GO_DIR" rev-parse "$version^{tree}" >/dev/null 2>&1; then
		git -C "$TS_GO_DIR" archive "$version^{tree}" | tar -x -C "$tmp/ts"
	else
		cp -R "$TS_GO_DIR"/. "$tmp/ts"/
		chmod -R u+w "$tmp/ts"
	fi
else
	(cd "$tmp" && go mod download -json "tailscale.com@$version") >"$tmp/download.json"
	src=$(sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p' "$tmp/download.json")
	if [ -z "$src" ]; then
		echo "go mod download gave no tailscale.com $version source" >&2
		exit 1
	fi
	cp -R "$src"/. "$tmp/ts"/
	chmod -R u+w "$tmp/ts"
fi
if [ ! -f "$tmp/ts/tka/builder.go" ]; then
	echo "no tailscale.com $version source" >&2
	exit 1
fi

mkdir -p "$tmp/ts/cmd/geiserx-tka-write"
cp "$here/main.go" "$tmp/ts/cmd/geiserx-tka-write/"
(cd "$tmp/ts" && GOWORK=off go run -tags geiserx_tka_write ./cmd/geiserx-tka-write) >"$tmp/out.json"
mkdir -p "$(dirname "$out")"
mv "$tmp/out.json" "$out"
