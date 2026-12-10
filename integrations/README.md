# integrations

Integrations of the `leastward` framework (`../python/leastward`) with
third-party agent frameworks.

Each subfolder is an independent uv project with its own `pyproject.toml`,
`uv.lock` and `.venv`, outside the repository's uv workspace, so their
dependencies never constrain the gateway or the issuer. Run `uv` commands
from inside the subfolder.

| Folder        | Framework                              |
|---------------|----------------------------------------|
| `google_adk/` | Google ADK (Agent Development Kit)     |
| `mcp_server/` | MCP Python SDK server, embedded mode (no gateway) |
| `pydantic_ai/` | Pydantic AI in code mode (`CodeMode` of `pydantic-ai-harness`) |

## Code mode

When an agent writes code that calls tools, each call the code makes is
authorized like a direct call: by the gateway or an embedded-mode server for
MCP tools, by `@ward` for Python functions. This holds wherever the tools run
on the host, outside the code's sandbox, so the sandbox never holds the
token; Anthropic's and OpenAI's programmatic tool calling work this way (the
application runs each call the code makes), and so does Pydantic AI's
CodeMode (`pydantic_ai/`). A server that exposes a single "run code" tool
hides the individual calls from a gateway in front of it: place the gateway
behind it.
