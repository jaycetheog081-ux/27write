#!/bin/bash
# fetch_deps.sh — vendored dependencies, pinned.
# wasm3 is a pure-interpreter WebAssembly runtime: no JIT, so it works in a
# third-party iOS app where JavaScriptCore's own WASM tier is unavailable.
set -euo pipefail

WASM3_TAG=v0.5.0
DEST=vendor/wasm3

if [ -f "$DEST/source/wasm3.h" ]; then
    echo "wasm3 already present ($(cd "$DEST" && git describe --tags 2>/dev/null || echo pinned))"
    exit 0
fi

rm -rf "$DEST"
mkdir -p vendor
git clone --depth 1 --branch "$WASM3_TAG" https://github.com/wasm3/wasm3.git "$DEST"
rm -rf "$DEST/.git"
echo "wasm3 $WASM3_TAG -> $DEST"
