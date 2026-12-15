#!/usr/bin/env bash
# Builds the playground's WebAssembly module: the Rust core with the JSON
# interface of website/playground, compiled for wasm32-unknown-unknown, and
# its JavaScript glue written by wasm-bindgen into src/playground/pkg/
# (git-ignored), which the playground page imports.
#
# Needs the wasm32-unknown-unknown target (rustup target add
# wasm32-unknown-unknown) and the wasm-bindgen CLI at the version of
# playground/Cargo.lock (cargo install wasm-bindgen-cli --version =X --locked).
# Run by `pnpm build` and `pnpm start`; by hand: scripts/build_playground.sh

set -euo pipefail

website_dir="$(cd "$(dirname "$0")/.." && pwd)"
crate_dir="$website_dir/playground"
out_dir="$website_dir/src/playground/pkg"

expected="$(grep -A1 '^name = "wasm-bindgen"$' "$crate_dir/Cargo.lock" | sed -n 's/^version = "\(.*\)"$/\1/p')"
actual="$(wasm-bindgen --version | cut -d' ' -f2)"
if [[ "$expected" != "$actual" ]]; then
    echo "wasm-bindgen $actual found, $expected needed:" >&2
    echo "    cargo install wasm-bindgen-cli --version =$expected --locked" >&2
    exit 1
fi

cargo build --manifest-path "$crate_dir/Cargo.toml" --release --locked \
    --target wasm32-unknown-unknown
wasm-bindgen --target web --out-dir "$out_dir" --out-name leastward_playground \
    "$crate_dir/target/wasm32-unknown-unknown/release/leastward_playground.wasm"
