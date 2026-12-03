#!/bin/sh
# Writes what a release must carry for others' code, into third_party/:
#   THIRD_PARTY_LICENSES      the licences of everything in the binary
#   crun-<version>-source.tar crun's source, its libraries' and their recipe,
#                             as internal/bundled/crun/sources.lock pins them
set -eu

cd "$(dirname "$0")/.."
lock=internal/bundled/crun/sources.lock
sources=third_party/sources
licences=third_party/THIRD_PARTY_LICENSES
version=$(awk '$1 == "version" { print $2 }' internal/bundled/crun/crun.lock)

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch() { # SHA256 FILE URL
	if [ -f "$sources/$2" ] && [ "$(sha256 "$sources/$2")" = "$1" ]; then return; fi
	curl -fsSL --retry 3 -o "$sources/$2.download" "$3"
	got=$(sha256 "$sources/$2.download")
	if [ "$got" != "$1" ]; then
		echo "$2: sha256 $got, the lock says $1" >&2
		exit 1
	fi
	mv "$sources/$2.download" "$sources/$2"
}

title() { printf '\n%s\n%s\n\n' "$1" "--------------------------------------------------------------------------------"; }

# The licence files next to each Go package in the binary, up to its module.
go_licences() {
	title "Go standard library"
	root=$(go env GOROOT)
	if [ -f "$root/LICENSE" ]; then cat "$root/LICENSE"; else cat "$root/../LICENSE"; fi # Homebrew's is one up
	for arch in amd64 arm64; do
		GOOS=linux GOARCH=$arch CGO_ENABLED=0 go list -deps \
			-f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}} {{$.Dir}}{{end}}{{end}}' ./cmd/hkr-connector
	done | sort -u | while read -r module root dir; do
		while :; do
			for f in "$dir"/LICEN[SC]E* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS*; do
				if [ -f "$f" ]; then echo "$module ${f#"$root"/} $f"; fi
			done
			[ "$dir" = "$root" ] && break
			dir=$(dirname "$dir")
		done
	done | sort -u | while read -r module name file; do
		title "$module: $name"
		cat "$file"
	done
}

# The licence files of crun and what is built into it.
crun_licences() {
	awk '$2 ~ /\.tar\./ && $2 !~ /^nixpkgs-/ { print $2 }' "$lock" | while read -r archive; do
		tar tf "$sources/$archive" | grep -E '/(COPYING[^/]*|LICENSES?|License)$' | grep -v pam_cap | while read -r name; do
			title "crun: $name"
			tar xOf "$sources/$archive" "$name"
		done
	done
}

mkdir -p "$sources"
while read -r sha file url; do fetch "$sha" "$file" "$url"; done <"$lock"
{
	echo "hkr-connector contains the software below, under these licences."
	go_licences
	title "Docker's default seccomp profile (Apache License 2.0)"
	cat NOTICE
	crun_licences
} >"$licences"
# Only what the lock names, whatever else the directory holds.
awk '{ print $2 }' "$lock" | tar cf "third_party/crun-$version-source.tar" -C "$sources" -T -
