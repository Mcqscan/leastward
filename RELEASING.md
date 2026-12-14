# Releasing Leastward

A release is a tag `v<version>` on `main`. Pushing it publishes the Python package
`leastward` to PyPI, through [`.github/workflows/release.yaml`](.github/workflows/release.yaml).
The Rust crate, the gateway and the issuer are not published yet. Only maintainers
release: the tag ruleset lets only repository admins create `v*` tags.

## Versions

- All packages share the release's version: the Rust core (`rust/leastward`), the
  binding crates (`python/leastward`, `python/leastward/macros`), the Python package,
  the gateway, the issuer and the consent page.
- The version follows [Semantic Versioning](https://semver.org/), apart from the
  profile's. Each release names the profile version it implements; the profile's own
  versions are in [`spec/CHANGELOG.md`](spec/CHANGELOG.md).

## Steps

1. **Prepare the release on a branch from `main`.**
   - Set the version in `rust/leastward/Cargo.toml`, `python/leastward/Cargo.toml`,
     `python/leastward/macros/Cargo.toml`, `python/leastward/pyproject.toml`,
     `deployments/gateway/pyproject.toml`, `deployments/issuer/pyproject.toml` and
     `deployments/issuer/studio/frontend/package.json`.
   - Refresh the lock files: `uv lock` and `cargo update -w` at the root,
     `cargo update -p leastward` in `rust/leastward/fuzz`, and `uv lock` in each
     `integrations/*` and `benchmarks/*` project that locks a Leastward package.
   - In [`CHANGELOG.md`](CHANGELOG.md), move the entries of Unreleased into
     `## [<version>] - <date>` (the day of the tag), opening with the profile version it
     implements, and update the links at the bottom.
   - Update the version in the root README's "Status" section.

2. **Dry run on TestPyPI, when the packaging changed** since the last release: the
   `[project]` table or `license-files` of `python/leastward/pyproject.toml`, the
   package's README, `release.yaml`, the maturin or PyO3 versions, or the platforms built.

   ```bash
   gh workflow run release.yaml --ref <branch> -f testpypi=true
   ```

   The run uploads `<version>.dev<run number>` to
   [TestPyPI](https://test.pypi.org/project/leastward/). Check the project page (README,
   links, licence files), then install it in a clean environment:

   ```bash
   uv run --no-project --isolated --with leastward==<version>.dev<run number> \
       --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match \
       python -c "import leastward._core"
   ```

3. **Open the pull request and merge it** once its checks pass.

4. **Check the long run.** The nightly run of the long property tests and the fuzz
   targets (`scripts/long_tests.sh`) must have passed on the code being released.

5. **Tag the merge commit and push the tag.**

   ```bash
   git tag -a v<version> <merge commit> -m "Leastward <version>, implementing profile <profile version>"
   git push origin v<version>
   ```

   The `version` job of `release.yaml` fails if the tag does not name the version of
   `python/leastward/pyproject.toml`.

6. **Approve the upload.** Once the wheels and the source distribution are built and
   every wheel's tests pass, the `publish (PyPI)` job waits for the `pypi` environment's
   reviewer: in the run's page, **Review deployments**, then **Approve and deploy**.

7. **Check the release** on [PyPI](https://pypi.org/project/leastward/), then
   `pip install leastward==<version>` in a clean environment.

## When something goes wrong

- A failed build or test before the approval publishes nothing. Fix it on `main` and
  release the next patch version: a pushed tag is not moved.
- PyPI never accepts a version twice. A broken release is yanked (PyPI, the project's
  **Manage**, the release's **Options**, **Yank**) and replaced by the next patch
  version.
