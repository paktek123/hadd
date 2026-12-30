#!/usr/bin/env bash
# Copyright hadd contributors 2026
# SPDX-License-Identifier: MIT
#
# Builds the sandboxed rdp recording decoder that hadd embeds. It is the same
# for every platform hadd is built for.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

echo "==> Building the rdp recording decoder..."
GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 "${GO_CMD:-go}" build \
    -trimpath -buildvcs=false -ldflags="-s -w" \
    -o internal/rdpbitmap/sandbox/module/decoder.wasm \
    ./internal/rdpbitmap/sandbox/guest
