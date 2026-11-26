# Contributing to AgentDiet

## Development setup

The Python subprojects (`python/agentdiet`, `deployments/gateway`, `deployments/issuer`,
`demo/notes_server`, `demo/notes_embedded`) form one `uv` workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.
`python/agentdiet` builds its native module from the Rust core (`rust/agentdiet`, in the
Cargo workspace of the root `Cargo.toml`), so `uv sync` needs a Rust toolchain
([rustup](https://rustup.rs/)); it rebuilds the module when the Rust sources change.
`cargo test` at the root runs the core's tests and its vectors runner.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace subproject, with dev tools |
| `uv sync --package agentdiet-gateway` | the gateway and what it needs |
| `cd deployments/gateway && uv run pytest` | same, for one subproject, then runs its tests |
| `cd integrations/google_adk && uv sync` | the framework and the ADK integration, in its own `.venv` |

The `integrations` and `benchmarks` stay outside the workspace, each with its own
`uv.lock`, so their dependencies never constrain core packages; the benchmarks take the
core library as an editable path dependency. `demo/notes_server_2025`, the demo's server
on `mcp` 1.x, and `demo/browser_tests` (Playwright) stay outside too.
The consent page is a pnpm project (`deployments/issuer/studio/frontend`).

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
| push (touched subprojects) | `cargo clippy` and `cargo test` for the Rust crates; `pytest` in `python/agentdiet`, `deployments/gateway`, `deployments/issuer` (also when the Rust core changes); `tsc` and `eslint` in `deployments/issuer/studio/frontend` |

`pre-commit run --all-files` runs the commit checks on everything;
`git commit --no-verify` / `git push --no-verify` skip them.
