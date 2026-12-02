#!/usr/bin/env bash
# Compiles every WASI probe under cmd/probes/ to internal/probes/bin/*.wasm.
# Run this after changing a probe's Go source; the compiled .wasm is
# committed and embedded into the mcp-xray binary via //go:embed.
#
# The build is reproducible: -trimpath strips every absolute path (the
# builder's home directory and username included) from the binary, and
# -buildvcs=false keeps the current commit and dirty-tree state out of
# it. So the same source and Go version produce byte-identical .wasm
# files on any machine, which is what lets CI check that the committed
# binaries really were built from the committed source.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p internal/probes/bin

for dir in cmd/probes/*/; do
  name="$(basename "$dir")"
  echo "building $name.wasm"
  GOOS=wasip1 GOARCH=wasm go build -trimpath -buildvcs=false -o "internal/probes/bin/$name.wasm" "./cmd/probes/$name"
done
