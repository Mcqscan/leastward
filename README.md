# AgentDiet

Fine-grained authorization for AI agent tool calls over MCP (Model Context
Protocol), with Biscuit tokens that agents can only narrow. Each subproject
has its own README.

| Directory | Contents |
| --------- | -------- |
| [ad_framework_python](ad_framework_python) | core library `agentdiet`: caveat compiler, tool schemas, authorization helpers |
| [ad_issuer](ad_issuer) | OAuth 2.1 authorization server that issues the tokens |
| [ad_studio](ad_studio) | consent page (React) served by the issuer |
| [ad_gateway](ad_gateway) | MCP gateway: verifies and authorizes tokens, proxies to MCP servers |
| [ad_recipes](ad_recipes) | integrations with agent frameworks (Google ADK) |
| [ad_demo](ad_demo) | Docker Compose demo of the whole flow |

## Install

The Python projects (`ad_framework_python`, `ad_gateway`, `ad_issuer`,
`ad_demo/notes_server`) form one [uv](https://docs.astral.sh/uv/) workspace:
one `uv.lock`, one `.venv` at the root. Each stays a separate package.

| Command | Installs |
| ------- | -------- |
| `uv sync --all-packages` | every workspace project, with dev tools |
| `uv sync --package agentdiet-gateway` | the gateway and what it needs |
| `cd ad_gateway && uv run pytest` | same, for one project, then runs its tests |
| `cd ad_recipes/google_adk && uv sync` | the framework and the ADK recipe, in the recipe's own `.venv` |

`uv sync` is exact: a narrower sync removes the other projects' dependencies
from `.venv` (`--inexact` keeps them). Run tests per project: the
`tests/conftest.py` files collide in a single run.

The recipes stay outside the workspace, so their frameworks never constrain
the gateway or the issuer. The consent page is a pnpm project
(`ad_studio/frontend`).

## Demo

```bash
docker compose -f ad_demo/compose.yaml up --build -d
uv run ad_demo/scripts/smoke_test.py
```

See [ad_demo/README.md](ad_demo/README.md).
