"""Quickstart example of the main README: a token for an MCP tool call.

The issuer grants the tool `query_orders` with constraints on its arguments,
an agent narrows the token for a sub-agent without calling the issuer, and the
server (or the gateway) authorizes one call within the constraints and refuses
one beyond them.

Implementation details:
    - a throwaway `KeyPair()` signs the token; real deployments load the root
      key from secret storage.
    - the main README and the package's PyPI page
      (`python/leastward/README_PYPI.md`) show the same code without the
      `try`/`except` around the refused call; keep the three in step.

Usage tips:
    uv sync --package leastward
    uv run python python/leastward/examples/mcp_tool_call.py
"""

from leastward.biscuit import KeyPair
from leastward.caveats import caveats
from leastward.resource_server import resource_server

# the tool's inputSchema, from the server's tools/list
schema = {
    "type": "object",
    "properties": {
        "status": {"type": "string"},
        "amount": {"type": "number"},
    },
}
schema_by_tool_dict = {("orders", "query_orders"): schema}

# issuer: grant the tool, with constraints on its arguments
key_pair = KeyPair()
token = caveats.compile_grant_block(
    [caveats.ToolPolicy(server="orders", tool="query_orders", constraints=[
        caveats.OneOf(path=["status"], values=["open", "shipped"]),
        caveats.AtMost(path=["amount"], max=100),
    ])],
    schema_by_tool_dict,
).build(key_pair.private_key)

# agent: narrow it for a sub-agent, offline
token = token.append(caveats.compile_caveat_block(
    [caveats.ToolPolicy(server="orders", tool="query_orders", constraints=[
        caveats.AtMost(path=["amount"], max=20),
    ])],
    schema_by_tool_dict,
))

# server or gateway: authorize each tools/call
uri = "https://orders.example.com/mcp"   # the server's MCP endpoint

# call within the constraints: allowed
resource_server.authorize_call(
    token, "orders", "query_orders", {"status": "open", "amount": 15}, schema, uri,
)
print("amount 15: allowed")

# call beyond the constraints: denied
try:
    resource_server.authorize_call(
        token, "orders", "query_orders", {"status": "open", "amount": 50}, schema, uri,
    )
except resource_server.CallDeniedError as error:
    print(f"amount 50: denied ({error})")
