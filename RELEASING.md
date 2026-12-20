# Releasing Leastward

A release is a tag `v<version>` on `main`. Pushing it publishes, through
[`.github/workflows/release.yaml`](.github/workflows/release.yaml), the three Python
packages to PyPI, `leastward`, `leastward-gateway` and `leastward-issuer` (with the
consent page built in), the Rust core to crates.io, the crate `leastward`, and the
TypeScript packages to npm, `@leastward/core` and `@leastward/mcp`, then creates the
tag's GitHub release, its notes the version's section of
[`CHANGELOG.md`](CHANGELOG.md). Only maintainers release: the tag ruleset lets only
repository admins create `v*` tags.

## Versions

- All packages share the release's version: the Rust core (`rust/leastward`), the
  binding crates (`python/leastward`, `python/leastward/macros`,
  `typescript/leastward`), the Python package, the gateway, the issuer, the consent
  page and the two npm packages.
- The version follows [Semantic Versioning](https://semver.org/), apart from the
  profile's. Each release names the profile version it implements; the profile's own
  versions are in [`spec/CHANGELOG.md`](spec/CHANGELOG.md).
- The gateway and the issuer require `leastward` of the same minor version
  (`leastward==0.10.*`): a new minor version changes that requirement in both
  `pyproject.toml` files.

## Steps

1. **Prepare the release on a branch from `main`.**
   - Set the version in `rust/leastward/Cargo.toml`, `python/leastward/Cargo.toml`,
     `python/leastward/macros/Cargo.toml`, `python/leastward/pyproject.toml`,
     `deployments/gateway/pyproject.toml`, `deployments/issuer/pyproject.toml`,
     `deployments/issuer/studio/frontend/package.json`, `typescript/leastward/Cargo.toml`,
     `typescript/leastward/package.json` and `typescript/mcp/package.json`; for a new
     minor version, the `leastward` requirement of the gateway and the issuer too.
   - Refresh the lock files: `uv lock` and `cargo update -w` at the root,
     `cargo update -p leastward` in `rust/leastward/fuzz`,
     and `uv lock` in each `integrations/*` and `benchmarks/*` project that locks a
     Leastward package.
   - In [`CHANGELOG.md`](CHANGELOG.md), move the entries of Unreleased into
     `## [<version>] - <date>` (the day of the tag), opening with the profile version it
     implements, and update the links at the bottom.
   - In [`spec/CHANGELOG.md`](spec/CHANGELOG.md), if the section of that profile version
     still reads `(in progress)`, replace it with the day the version's last change
     reached `main`.
   - Update the version in the root README's "Status" section.

2. **Dry runs, when the packaging changed** since the last release. The Python
   packages go to TestPyPI when one of these changed: the `[project]` table or
   `license-files` of one of the three `pyproject.toml` files, a package's PyPI page
   (`README_PYPI.md`), `release.yaml`, the maturin, PyO3 or `uv_build` versions, the
   platforms built, or how the consent page is built into the issuer
   (`deployments/issuer/scripts/bundle_consent_page.py`).

   ```bash
   gh workflow run release.yaml --ref <branch> -f testpypi=true
   ```

   The run uploads the three packages as `<version>.dev<run number>` to TestPyPI
   ([leastward](https://test.pypi.org/project/leastward/),
   [leastward-gateway](https://test.pypi.org/project/leastward-gateway/),
   [leastward-issuer](https://test.pypi.org/project/leastward-issuer/)). Check the
   project pages (README, links, licence files), then install them in a clean
   environment:

   ```bash
   uv run --no-project --isolated --prerelease allow \
       --with leastward-gateway==<version>.dev<run number> \
       --with leastward-issuer==<version>.dev<run number> \
       --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match \
       python -c "import leastward._core, leastward_gateway, leastward_issuer as i; print(i.get_studio_dir())"
   ```

   The last line printed is the consent page built into the issuer.

   The crate has no test index: every run of `release.yaml`, the tag's included,
   packages it and builds it from the package alone, as crates.io would, without
   uploading (job `crate`). Run the same before opening the pull request when the
   crate's packaging changed: the `[package]` table of `rust/leastward/Cargo.toml`
   (its `include` list), `README_CRATE.md`, or a file the crate reads at build time
   (`include_bytes!`, `include_str!`).

   ```bash
   cargo package -p leastward --list            # the files published
   cargo publish -p leastward --dry-run --locked
   ```

   A file the build needs and the package leaves out fails the dry run; check the
   list for what it should not hold. crates.io shows `README_CRATE.md` as the crate's
   page.

   npm has no test registry either: every run of `release.yaml` builds, tests and
   packs the two TypeScript packages, then dry-runs their upload (job `npm-package`).
   Run the same before opening the pull request when their packaging changed: the
   `files` or `exports` of a `package.json`, a package's `README.md`, or how the
   WebAssembly module is built (`typescript/leastward/scripts/build_wasm.mjs`).

   ```bash
   cd typescript && pnpm install --frozen-lockfile && pnpm build
   (cd leastward && pnpm pack --pack-destination ../npm)
   (cd mcp && pnpm pack --pack-destination ../npm)
   for tarball in npm/*.tgz; do npm publish --dry-run --access public "$tarball"; done
   ```

   `pnpm pack` writes `@leastward/mcp`'s dependency on `@leastward/core`
   (`workspace:*`) as the version; `npm publish` of a package directory would not.
   npm shows each package's `README.md` as its page.

3. **Open the pull request and merge it** once its checks pass.

4. **Check the long run.** The nightly run of the long property tests and the fuzz
   targets ([`long_properties.yaml`](.github/workflows/long_properties.yaml), on
   GitHub) must have passed on the code being released.

5. **Tag the merge commit and push the tag.**

   ```bash
   git tag -a v<version> <merge commit> -m "Leastward <version>, implementing profile <profile version>"
   git push origin v<version>
   ```

   The `version` job of `release.yaml` fails if the tag does not name the version of
   the three `pyproject.toml` files, of `rust/leastward/Cargo.toml` and of the two
   npm packages' `package.json`.

6. **Approve the uploads.** Once the wheels and the source distributions are built,
   every wheel's tests pass and the dry runs of the crate and the npm packages pass,
   the `publish (PyPI)` job waits for the `pypi` environment's reviewer, the
   `publish (crates.io)` job for the `crates-io` environment's and the `publish (npm)`
   job for the `npm` environment's: in the run's page, **Review deployments**, select
   all three, then **Approve and deploy**.

7. **Check the release** on PyPI ([leastward](https://pypi.org/project/leastward/),
   [leastward-gateway](https://pypi.org/project/leastward-gateway/),
   [leastward-issuer](https://pypi.org/project/leastward-issuer/)), then
   `pip install leastward-gateway==<version> leastward-issuer==<version>` in a clean
   environment. Then on crates.io ([leastward](https://crates.io/crates/leastward)):
   the page, and the documentation docs.rs builds after the upload
   (`https://docs.rs/leastward/<version>`); `cargo add leastward@<version>` in a new
   project builds. Then on npm ([@leastward/core](https://www.npmjs.com/package/@leastward/core),
   [@leastward/mcp](https://www.npmjs.com/package/@leastward/mcp)): the pages, with
   their provenance, and `npm install @leastward/mcp@<version>` in a new project
   installs `@leastward/core` of the same version. Then the release on GitHub, created
   by the `GitHub release` job once the three uploads are done, and marked latest: its
   notes are the version's section of the changelog
   (`python3 scripts/release_notes.py <version>` prints them).

## When something goes wrong

- A failed build or test before the approval publishes nothing. Fix it on `main` and
  release the next patch version: a pushed tag is not moved.
- PyPI never accepts a version twice. A broken release is yanked (PyPI, the project's
  **Manage**, the release's **Options**, **Yank**) and replaced by the next patch
  version.
- Neither does crates.io. A broken crate is yanked (`cargo yank --version <version>
  leastward`, with a crates.io token of an owner of the crate) and replaced by the
  next patch version; yanking keeps it for the projects that lock it.
- Neither does npm, even after an unpublish. A broken version is deprecated
  (`npm deprecate @leastward/<name>@<version> "<reason>"`, logged in as an owner of
  the package) and replaced by the next patch version.
- The three uploads are separate jobs. If one fails after another succeeded, re-run
  the failed job from the run's page: the version is not on that registry yet. The
  npm job skips a package whose version is already on npm, so that a re-run after
  `@leastward/core` went up publishes `@leastward/mcp`. The GitHub release waits for
  the three, and runs again with the failed job.
