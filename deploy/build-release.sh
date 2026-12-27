#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Build the release archive for one version, Linux amd64 only.
# Usage: deploy/build-release.sh VERSION
#
# Output: dist/yamabiko-VERSION-linux-amd64.tar.gz, holding the CLI command
# (static, CGO-free), the licence and its notice, the licences of what the
# command is built from (THIRD-PARTY-LICENSES.txt), the README, the changelog,
# the example configs and the pages of docs/, and
# dist/SHA256SUMS-VERSION over the archive.
# Nothing of the build host or the time goes in: built twice from one checkout
# the archive is identical, and the binary depends on the source and the Go
# toolchain alone. (The text files are copied as checked out, so a checkout
# with other line endings gives another archive around the same binary.)
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:?usage: deploy/build-release.sh VERSION}
if [ $# -ne 1 ]; then
	echo "usage: deploy/build-release.sh VERSION" >&2
	exit 2
fi

ldflags="-s -w -X github.com/syksu/tsubasa/version.Version=${version}"

# The licences of what the given binary is built from: the Go standard
# library, and every module "go version -m" finds in it, with the licence and
# notice files its module carries. The author's own modules are under LICENSE.
third_party_licenses() {
	local modcache goroot mod path ver esc f found
	modcache=$(go env GOMODCACHE)
	goroot=$(go env GOROOT)
	echo "The command in this archive is built from the following, each under its own licence."
	echo
	echo "==== The Go standard library and runtime, $(go env GOVERSION)"
	echo
	cat "$goroot/LICENSE"
	go version -m "$@" | awk '$1 == "dep" { print $2 "@" $3 }' | grep -v '^github.com/syksu/' |
		LC_ALL=C sort -u | while read -r mod; do
		path=${mod%@*}
		ver=${mod#*@}
		# The module cache spells a capital letter as "!" and the lower-case one.
		esc=$(printf '%s' "$path" | sed 's/[A-Z]/!\L&/g')
		echo
		echo "==== $path $ver"
		found=0
		for f in "$modcache/$esc@$ver"/LICENSE* "$modcache/$esc@$ver"/LICENCE* \
			"$modcache/$esc@$ver"/COPYING* "$modcache/$esc@$ver"/NOTICE*; do
			[ -f "$f" ] || continue
			echo
			cat "$f"
			found=1
		done
		if [ "$found" != 1 ]; then
			echo "build-release: no licence file in the module cache for $mod" >&2
			exit 1
		fi
	done
}

mkdir -p dist
name="yamabiko-${version}-linux-amd64"
out="dist/${name}"
rm -rf "$out"
mkdir -p "$out"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -trimpath -ldflags "$ldflags" -o "$out/yamabiko" ./cmd/yamabiko
third_party_licenses "$out/yamabiko" > "$out/THIRD-PARTY-LICENSES.txt"
cp LICENSE NOTICE README.md CHANGELOG.md THREAT-MODEL.md yamabiko.example.toml "$out/"
mkdir -p "$out/docs"
cp docs/*.md "$out/docs/"
cp -r deploy "$out/deploy"
# Fixed order, owner, times and modes, and no timestamp in the gzip header:
# the archive depends on its contents alone.
pack=(tar -C dist --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-01-01 00:00:00Z')
"${pack[@]}" --mode='u=rwX,go=rX' --exclude="${name}/yamabiko" -cf "dist/${name}.tar" "$name"
"${pack[@]}" --mode=0755 -rf "dist/${name}.tar" "${name}/yamabiko"
gzip -n -9 < "dist/${name}.tar" > "dist/${name}.tar.gz"
rm "dist/${name}.tar"
rm -rf "$out"
echo "built dist/${name}.tar.gz"

shopt -s nullglob
(cd dist && sha256sum "yamabiko-${version}-"*.tar.gz > "SHA256SUMS-${version}")
echo
cat "dist/SHA256SUMS-${version}"
