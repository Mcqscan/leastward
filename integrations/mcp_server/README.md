# mcp_server

Embedded mode: an MCP (Model Context Protocol) server built with the MCP
Python SDK that verifies AgentDiet tokens and authorizes its own calls, without
a gateway, and serves each user their own data. `server.py` is a to-do server
with one list per token `user`.

## Wiring

```python
authorization = ServerAuthorization("todos", "http://localhost:8400/mcp",
                                    "http://localhost:8200", {1: issuer})
server = MCPServer("todos", token_verifier=authorization.token_verifier,
                   auth=authorization.auth_settings)

@server.tool()
def todos_list() -> list[str]:
    return todo_list_by_user_dict.setdefault(get_verified_token().user, [])

authorization.protect(server)
```

What it gives, the same as the gateway (see the framework's README,
"Embedded mode"):

- protected resource metadata naming the issuer, so standard MCP clients find
  where to get a token;
- 401 for missing, untrusted or expired tokens;
- `tools/list` limited to the tools the token allows, calls checked against
  the token before the tool runs (refusals come back to the model with the
  reason), other methods and clients on protocol revisions before
  2026-07-28 refused;
- the verified token in tool handlers, with its `user`, which only the
  issuer writes: a narrowed token keeps it.

## Issuer side

List the server in the issuer's configuration, with the same name and
resource URI:

```json
"resource_servers": {
  "todos": {"resource": "http://localhost:8400/mcp", "url": "http://localhost:8400/mcp"}
}
```

and give the server the issuer's public key (`TODOS_ISSUER_PUBLIC_KEY`). It
trusts the issuer with catalog access, so the issuer can read its tools.

## Run

```bash
uv sync
TODOS_ISSUER_PUBLIC_KEY=ed25519/<hex> uv run python server.py   # 127.0.0.1:8400
uv run pytest
```

The demo (`../../demo`) runs the same setup in Docker Compose with a notes
server per user (`notes_embedded`).
