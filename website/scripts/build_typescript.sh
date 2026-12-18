#!/usr/bin/env bash
# Builds the TypeScript packages the site uses: the workspace of typescript/
# installed from its lock file, then @leastward/core built for release (the
# core compiled to WebAssembly, and the package's JavaScript and type
# declarations). The playground runs the package; the TypeScript API
# reference is generated from the packages' sources, the middleware's
# importing the core's declarations.
#
# Needs what typescript/leastward's build needs: the wasm32-unknown-unknown
# target and wasm-bindgen-cli at the version of the root Cargo.lock.
# Run by `pnpm build` and `pnpm start`; by hand: scripts/build_typescript.sh

set -euo pipefail

typescript_dir="$(cd "$(dirname "$0")/../../typescript" && pwd)"

cd "$typescript_dir"
pnpm install --frozen-lockfile

cd leastward
pnpm build
