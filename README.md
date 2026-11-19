# AgentDiet

Fine-grained authorization for AI agent tool calls over MCP (Model Context
Protocol), with bearer tokens that can only be narrowed.
Based on Biscuit token, part of HyperOpen X project.

## Structure
Consists of several logically split subprojects, each having their own documentation.
Here is the summary of each:

| Directory | Contents |
| --------- | -------- |
| [spec](spec) | the AgentDiet profile: how tool calls are authorized with Biscuit tokens, with its conformance vectors |
| [python/agentdiet](python/agentdiet) | core library `agentdiet`, reference implementation of the profile: caveat compiler, tool schemas, token verification and call authorization, embedded mode for MCP SDK servers |
| [deployments/issuer](deployments/issuer) | OAuth 2.1 authorization server that issues the tokens, with its consent page (React, [studio](deployments/issuer/studio)) |
| [deployments/gateway](deployments/gateway) | MCP gateway: verifies and authorizes tokens, proxies to MCP servers |
| [integrations](integrations) | integrations with agent frameworks (Google ADK) and an MCP server in embedded mode |
| [demo](demo) | Docker Compose demo of the whole flow |
| [benchmarks/overhead](benchmarks/overhead/README.md) | overhead microbenchmarks of the core library: verification, authorization, token size, compile and sign times, with results |

## Install

The Python subprojects (`python/agentdiet`, `deployments/gateway`, `deployments/issuer`,
`demo/notes_server`, `demo/notes_embedded`) form one `uv` workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace subproject, with dev tools |
| `uv sync --package agentdiet-gateway` | the gateway and what it needs |
| `cd deployments/gateway && uv run pytest` | same, for one subproject, then runs its tests |
| `cd integrations/google_adk && uv sync` | the framework and the ADK integration, in its own `.venv` |

The `integrations` and `benchmarks/overhead` stay outside the workspace, so their
dependencies never constrain core packages; `benchmarks/overhead` takes the core library
as an editable path dependency. `demo/notes_server_2025`, the demo's server on `mcp` 1.x,
stays outside too (own `uv.lock`).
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
| commit (staged files) | whitespace and final newline, YAML/TOML/JSON syntax, merge markers, large files, private keys, secrets (`gitleaks`), `ruff check` (settings in the root `pyproject.toml`), `uv.lock` in sync |
| push (touched subprojects) | `pytest` in `python/agentdiet`, `deployments/gateway`, `deployments/issuer`; `tsc` and `eslint` in `deployments/issuer/studio/frontend` |

`pre-commit run --all-files` runs the commit checks on everything;
`git commit --no-verify` / `git push --no-verify` skip them.

## Demo

```bash
docker compose -f demo/compose.yaml up --build -d
uv run demo/scripts/smoke_test.py                       # server on 2026-07-28
uv run demo/scripts/smoke_test.py --server notes_2025   # server on 2025-11-25
uv run demo/scripts/smoke_test.py --server notes_embedded   # embedded mode, no gateway
```

See [demo/README.md](demo/README.md).
