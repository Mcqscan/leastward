# AgentDiet

Fine-grained authorization for AI agent tool calls over MCP (Model Context
Protocol), with bearer tokens that can only be narrowed.
Based on Biscuit token, part of HyperOpen X project.

## Structure
Consists of several logically split subprojects, each having their own documentation.
Here is the summary of each:

| Directory | Contents |
| --------- | -------- |
| [ad_framework_python](ad_framework_python) | core library `agentdiet`: caveat compiler, tool schemas, authorization helpers |
| [ad_issuer](ad_issuer) | OAuth 2.1 authorization server that issues the tokens |
| [ad_studio](ad_studio) | consent page (React) served by the issuer |
| [ad_gateway](ad_gateway) | MCP gateway: verifies and authorizes tokens, proxies to MCP servers |
| [ad_recipes](ad_recipes) | integrations with agent frameworks (Google ADK) |
| [ad_demo](ad_demo) | Docker Compose demo of the whole flow |

## Install

The Python subprojects (`ad_framework_python`, `ad_gateway`, `ad_issuer`,
`ad_demo/notes_server`) form one `uv` workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace subproject, with dev tools |
| `uv sync --package agentdiet-gateway` | the gateway and what it needs |
| `cd ad_gateway && uv run pytest` | same, for one subproject, then runs its tests |
| `cd ad_recipes/google_adk && uv sync` | the framework and the ADK recipe, in the recipe's own `.venv` |

The `ad_recipes` stay outside the workspace, so their frameworks never constrain
core packages.
The consent page is a pnpm project (`ad_studio/frontend`).

## Demo

```bash
docker compose -f ad_demo/compose.yaml up --build -d
uv run ad_demo/scripts/smoke_test.py
```

See [ad_demo/README.md](ad_demo/README.md).
