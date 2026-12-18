#!/usr/bin/env bash
# Packs @leastward/core and @leastward/mcp, as they are built in their
# directories, into packed/*.tgz, then unpacks each tarball into
# packed/core and packed/mcp, which package.json links: the smoke tests
# import the files a registry install would give, nothing else.
# --unpack-only unpacks tarballs already in packed/ (CI packs them in the
# build job).
#
# Usage, from typescript/smoke, once both packages are built:
#   bash scripts/pack.sh [--unpack-only]
#   pnpm install

set -euo pipefail

cd "$(dirname "$0")/.."

if [ "${1:-}" != --unpack-only ]; then
    rm -rf packed
    mkdir -p packed
    (cd ../leastward && pnpm pack --pack-destination ../smoke/packed)
    (cd ../mcp && pnpm pack --pack-destination ../smoke/packed)
fi

for name in core mcp; do
    tarball=$(ls packed/leastward-"$name"-*.tgz)
    rm -rf "packed/$name"
    mkdir -p "packed/$name"
    tar -xzf "$tarball" -C "packed/$name" --strip-components=1
done
