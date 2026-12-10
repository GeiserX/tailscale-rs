#!/bin/sh
# Regenerate ts_control/testdata/register_resign.json from tailscale.com v1.106.0 itself.
#
# main.go is copied into a scratch copy of tailscale.com v1.106.0 and run there, so the
# signatures come from Go's tka package and the register messages from Go's encoding/json of
# tailcfg.Register{Request,Response}. The output is deterministic: running this twice gives
# identical bytes.
# The fixture is replaced only when the run succeeds.
#
# Usage: gen.sh [OUT]                       fetch tailscale.com with `go mod download`
#        TS_GO_DIR=<checkout> gen.sh [OUT]  use a local git clone, which must have the v1.106.0 tag;
#                                           the tree is taken from the tag, never the working tree
set -eu

version=v1.106.0
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../../../../ts_control/testdata/register_resign.json}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/ts"
if [ -n "${TS_GO_DIR:-}" ]; then
	# The tagged tree itself: edits and untracked files in the checkout cannot reach the fixture.
	git -C "$TS_GO_DIR" archive "$version^{tree}" | tar -x -C "$tmp/ts"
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
if [ ! -f "$tmp/ts/tka/sig.go" ]; then
	echo "no tailscale.com $version source" >&2
	exit 1
fi

mkdir "$tmp/ts/cmd/geiserx-register-resign"
cp "$here/main.go" "$tmp/ts/cmd/geiserx-register-resign/"
# GOWORK=off: a go.work above the scratch copy must not swap in other module sources.
(cd "$tmp/ts" && GOWORK=off go run -tags geiserx_register_resign ./cmd/geiserx-register-resign) >"$tmp/out.json"
mv "$tmp/out.json" "$out"
