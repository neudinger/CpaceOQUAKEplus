#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output=$(mktemp -d)
trap 'rm -rf "$output"' EXIT
trap 'exit 1' HUP INT TERM

(
    cd "$here/../.."
    zvm run 0.17.0 build wasm-client wasm-server --prefix "$output" --cache-dir "$output/cache"
)

wasm="$output/wasm"
mkdir -p "$here/assets/cpace_oquake_plus"
install -m 0644 "$wasm/cpace_oquake_plus_client.wasm" "$wasm/cpace_oquake_plus_server.wasm" "$here/assets/"
install -m 0644 "$wasm/cpace_oquake_plus/"*.mjs "$here/assets/cpace_oquake_plus/"
