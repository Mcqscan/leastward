# AgentDiet

Fine-grained authorization for AI agent tool calls over MCP (Model Context
Protocol), with bearer tokens that can only be narrowed.
Based on Biscuit token, part of HyperOpen X project.

## Structure
Consists of several logically split subprojects, each having their own documentation.
Here is the summary of each:

| Directory | Contents |
| --------- | -------- |
| [framework](framework) | core library `agentdiet`: caveat compiler, tool schemas, token verification and call authorization, embedded mode for MCP SDK servers |
| [issuer](issuer) | OAuth 2.1 authorization server that issues the tokens |
| [studio](studio) | consent page (React) served by the issuer |
| [gateway](gateway) | MCP gateway: verifies and authorizes tokens, proxies to MCP servers |
| [recipes](recipes) | integrations with agent frameworks (Google ADK) and an MCP server in embedded mode |
| [demo](demo) | Docker Compose demo of the whole flow |

## Install

The Python subprojects (`framework`, `gateway`, `issuer`,
`demo/notes_server`, `demo/notes_embedded`) form one `uv` workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace subproject, with dev tools |
| `uv sync --package agentdiet-gateway` | the gateway and what it needs |
| `cd gateway && uv run pytest` | same, for one subproject, then runs its tests |
| `cd recipes/google_adk && uv sync` | the framework and the ADK recipe, in the recipe's own `.venv` |

The `recipes` stay outside the workspace, so their frameworks never constrain
core packages. So does `demo/notes_server_2025`, the demo's server on `mcp` 1.x
(own `uv.lock`).
The consent page is a pnpm project (`studio/frontend`).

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
| push (touched subprojects) | `pytest` in `framework`, `gateway`, `issuer`; `tsc` and `eslint` in `studio/frontend` |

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
