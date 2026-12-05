"""
Intention:
    Recipe: an MCP (Model Context Protocol) server built with the MCP Python
    SDK that verifies Leastward Biscuit tokens and authorizes its own calls
    (embedded mode, no gateway), and serves each user their own data: a
    to-do list per token `user`.

Implementation details:
    - the Leastward wiring is `make_server`'s first and last lines:
      `ServerAuthorization` gives `MCPServer` its token verifier and auth
      settings (protected resource metadata naming the issuer, 401 for
      rejected tokens), then `protect` adds the listing and call checks.
      Tool handlers read the verified token with `get_verified_token()`.
    - the server name (`todos`) is the `mcp:server` value the issuer grants
      tools under; the issuer lists the server under `resource_servers`
      with the same name and `resource` URI, and the server trusts the
      issuer's key with catalog access so the issuer can read the tools.
    - `user` comes from the token's authority block, which only the issuer
      writes (section 7.2 of the profile): a narrowed (attenuated) token
      keeps it.
    - to-dos live in memory, lost on restart.
    - configuration from the environment: `TODOS_ISSUER_PUBLIC_KEY`
      (`ed25519/<hex>`), `TODOS_ISSUER_KEY_ID` (default 1),
      `TODOS_RESOURCE_URI` (default `http://localhost:8400/mcp`),
      `TODOS_AUTHORIZATION_SERVER` (default `http://localhost:8200`).

Usage tips:
    TODOS_ISSUER_PUBLIC_KEY=ed25519/<hex> uv run python server.py   # 127.0.0.1:8400
    # issuer config: "resource_servers": {"todos": {
    #     "resource": "http://localhost:8400/mcp", "url": "http://localhost:8400/mcp"}}
"""

import os

import uvicorn
from leastward.biscuit import PublicKey
from leastward.mcp_server import ServerAuthorization, get_verified_token
from leastward.resource_server import TrustedIssuer
from mcp.server.mcpserver import MCPServer

SERVER_NAME = "todos"


def make_server(authorization):
    """Return the to-do MCP server, protected by authorization."""
    server = MCPServer(SERVER_NAME, token_verifier=authorization.token_verifier,
                       auth=authorization.auth_settings)
    todo_list_by_user_dict = {}

    def get_todo_list():
        return todo_list_by_user_dict.setdefault(get_verified_token().user, [])

    @server.tool()
    def todos_list() -> list[str]:
        """List your to-dos."""
        return get_todo_list()

    @server.tool()
    def todos_add(text: str) -> str:
        """Add a to-do to your list."""
        get_todo_list().append(text)
        return f"added: {text}"

    authorization.protect(server)
    return server


def make_authorization():
    """Return the ServerAuthorization configured from the environment."""
    key_id = int(os.environ.get("TODOS_ISSUER_KEY_ID", "1"))
    issuer = TrustedIssuer("issuer", key_id, PublicKey(os.environ["TODOS_ISSUER_PUBLIC_KEY"]),
                           frozenset({SERVER_NAME}), catalog=True)
    return ServerAuthorization(
        SERVER_NAME, os.environ.get("TODOS_RESOURCE_URI", "http://localhost:8400/mcp"),
        os.environ.get("TODOS_AUTHORIZATION_SERVER", "http://localhost:8200"), {key_id: issuer})


if __name__ == "__main__":
    uvicorn.run(make_server(make_authorization()).streamable_http_app(),
                host="127.0.0.1", port=8400)
