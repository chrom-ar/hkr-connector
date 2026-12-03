#!/bin/sh
# Downloads the crun binaries internal/bundled/crun/crun.lock pins, and
# refuses any whose SHA-256 differs from it. A binary already in place with
# the right hash is kept.
set -eu

dir=$(cd "$(dirname "$0")/../internal/bundled/crun" && pwd)
version=$(awk '$1 == "version" { print $2 }' "$dir/crun.lock")

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

for arch in amd64 arm64; do
	want=$(awk -v a="$arch" '$1 == a { print $2 }' "$dir/crun.lock")
	out="$dir/$arch/crun"
	if [ -f "$out" ] && [ "$(sha256 "$out")" = "$want" ]; then
		continue
	fi
	tmp="$out.download"
	curl -fsSL -o "$tmp" "https://github.com/containers/crun/releases/download/$version/crun-$version-linux-$arch-disable-systemd"
	got=$(sha256 "$tmp")
	if [ "$got" != "$want" ]; then
		rm -f "$tmp"
		echo "crun $version $arch: sha256 $got, the lock says $want" >&2
		exit 1
	fi
	mv "$tmp" "$out"
done
