#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Build the static (CGO-free) yamabiko CLI for Linux amd64.
# Usage: deploy/build-linux.sh
#
# Output: dist/amd64/yamabiko
set -euo pipefail
cd "$(dirname "$0")/.."

ldflags="-s -w"
out="dist/amd64"
mkdir -p "$out"
echo "building $out/yamabiko"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
	go build -trimpath -ldflags "$ldflags" -o "$out/yamabiko" ./cmd/yamabiko

echo
echo "done:"
ls -l "$out/yamabiko"
