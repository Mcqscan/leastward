# Contributing to Leastward

## Development setup

The Python subprojects (`python/leastward`, `deployments/gateway`, `deployments/issuer`,
`demo/notes_server`, `demo/notes_embedded`) form one `uv` workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.
`python/leastward` builds its native module from the Rust core (`rust/leastward`, in the
Cargo workspace of the root `Cargo.toml`), so `uv sync` needs a Rust toolchain
([rustup](https://rustup.rs/)); it rebuilds the module when the Rust sources change.
`cargo test` at the root runs the core's tests and its vectors runner.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace subproject, with dev tools |
| `uv sync --package leastward-gateway` | the gateway and what it needs |
| `cd deployments/gateway && uv run pytest` | same, for one subproject, then runs its tests |
| `cd integrations/google_adk && uv sync` | the framework and the ADK integration, in its own `.venv` |

The `integrations` and `benchmarks` stay outside the workspace, each with its own
`uv.lock`, so their dependencies never constrain core packages; the benchmarks take the
core library as an editable path dependency. `demo/notes_server_2025`, the demo's server
on `mcp` 1.x, and `demo/browser_tests` (Playwright) stay outside too.
The consent page is a pnpm project (`deployments/issuer/studio/frontend`).
The documentation site is one too (`website`, `pnpm start`); it builds `@leastward/core`
(`typescript/leastward`), which its playground runs and its API reference documents, and
which needs `rustup target add wasm32-unknown-unknown` and the `wasm-bindgen` CLI at the
version of the root `Cargo.lock` (`cargo install wasm-bindgen-cli --version =<version> --locked`).

## Git hooks

[pre-commit](https://pre-commit.com) runs the checks of `.pre-commit-config.yaml`.
Install once per clone (needs `pre-commit`, e.g. `uv tool install pre-commit`):

```bash
pre-commit install
git config blame.ignoreRevsFile .git-blame-ignore-revs   # optional: blame skips bulk commits
```

| Stage | Checks |
| ----- | ------ |
| commit (staged files) | whitespace and final newline, YAML/TOML/JSON syntax, merge markers, large files, private keys, secrets (`gitleaks`), `ruff check` (settings in the root `pyproject.toml`), `uv.lock` in sync, `cargo fmt` |
| push (touched subprojects) | `pytest` in `python/leastward`, `deployments/gateway`, `deployments/issuer` (also when the Rust core changes; not for Markdown files); `tsc` and `eslint` in `deployments/issuer/studio/frontend` |

`pre-commit run --all-files` runs the commit checks on everything;
`git commit --no-verify` / `git push --no-verify` skip them.

## Pull requests

For a larger change, an issue first helps agree on the approach. A vulnerability goes
through [`SECURITY.md`](SECURITY.md), never a public issue or pull request.

Before you open the pull request:

- Run the tests of the subprojects you changed (the push hook runs most of them).
- If you changed what the demo is built from (`python/leastward`, `rust/`,
  `deployments/`, `demo/`, the lock files), run the demo's smoke tests and browser tests
  (see [`demo/README.md`](demo/README.md)).
- A change to a conformance vector or a normative rule of the profile makes a new profile
  version: record it in [`spec/CHANGELOG.md`](spec/CHANGELOG.md).
- A change of behaviour gets an entry under Unreleased in [`CHANGELOG.md`](CHANGELOG.md).

If something is missing, we will point it out in review.

By contributing, you agree that your contributions are licensed under the project's
licences: Apache-2.0 for the code, CC BY 4.0 for the profile (`spec/`).

## Use of AI tools

AI assistants are used in the development of Leastward to edit its profile, source code,
tests and most of its documentation. The original idea and problem statement, all
strategic decisions and most tactical ones are made by people. To check the result, the
project has an extensive test suite: coverage-guided fuzzing of the Rust core,
property-based tests and the conformance vectors of the profile. The project also
features end-to-end tests of the demo, which also lets anyone set up the whole flow
quickly and watch it work.

AI-assisted contributions are therefore accepted, on the same terms as any other: the
person who opens the pull request is its author, however it was written.

- Review the whole change before you open the pull request, so that you can explain any
  part of it in review (exception are automatically generated files, see [section](#automatically-generated-files) below).
- Run the tests of the subprojects the change touches, and add tests for new behaviour.
  When the pull request template asks for it, run the demo too.
- Make sure it can be published under the project's licences (Apache-2.0 for the code,
  CC BY 4.0 for `spec/`): it reproduces no third-party code or text under other terms,
  and the tool's terms of use let you license its output.
- A person opens pull requests, issues and vulnerability reports, never an agent on its
  own. Report only a vulnerability you have reproduced.

The "Pull requests" section above lists what else a pull request needs.

## Automatically generated files
Files written by the repository's own scripts are not to be edited by hand nor reviewed
line by line:
- the conformance vectors (`spec/vectors/`),
- the constraint models (`python/leastward/src/leastward/caveats/models.py`),
- the compression dictionaries (`spec/compression/`),
- the lock files.

Review the change to the script or the manifest, regenerate, and never edit the output by hand.
