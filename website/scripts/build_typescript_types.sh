#!/usr/bin/env bash
# Builds what the TypeScript API reference is generated from: the packages
# of the TypeScript workspace installed from its lock file (typescript/),
# the type declarations of the core's WebAssembly module (a debug build,
# unless one is there already) and those of @leastward/core (tsc), which the
# middleware's sources import.
#
# Needs what typescript/leastward's build needs: the wasm32-unknown-unknown
# target and wasm-bindgen-cli at the version of the root Cargo.lock.
# Run by `pnpm build` and `pnpm start`; by hand: scripts/build_typescript_types.sh

set -euo pipefail

typescript_dir="$(cd "$(dirname "$0")/../../typescript" && pwd)"

cd "$typescript_dir"
pnpm install --frozen-lockfile

cd leastward
if [[ ! -f wasm/leastward_wasm.d.ts ]]; then
  pnpm build:wasm:dev
fi
pnpm exec tsc -p tsconfig.build.json
