"""
Intention:
    Readable, runnable usage example for `leastward.tool_schema.tool_schema`:
    issue a Biscuit token granting one MCP (Model Context Protocol) tool,
    verify it, print the Datalog projected from an example `tools/call`, and
    authorize the call with `ts.authorize_call()` for an allowed tool and for
    a tool without a right. Linear and assertion-free; behaviour is verified
    in `tests/test_tool_schema.py`.

Implementation details:
    - a throwaway `KeyPair()` signs the token; real deployments load the
      root key from secret storage.
    - the token holds only `right("orders.b.com", "query_orders")`, so
      `delete_orders` falls through to the `deny if true` policy.
    - the token is parsed and verified once in `main()` (request layer);
      `ts.authorize_call()` then runs per tool call.
    - the printed Datalog comes from a separate `ts.get_fact_list()` call, so
      its `time(...)` fact may differ slightly from the authorized one.
    - only `AuthorizationError` is caught, so API breakage surfaces as an
      exception (`tests/test_examples.py` runs this script as a smoke test).
      Production code should treat any exception from authorization as deny.

Usage tips:
    uv sync
    uv run python examples/tool_schema_demo.py
"""

from leastward.biscuit import AuthorizationError, Biscuit, BiscuitBuilder, KeyPair
from leastward.tool_schema import tool_schema as ts

SERVER_NAME = "orders.b.com"

TOOL_SCHEMA = {
    "type": "object",
    "properties": {
        "customer":    {"type": "string"},
        "since":       {"type": "string", "format": "date-time"},
        "limit":       {"type": "integer"},
        "min_total":   {"type": "number"},
        "status_list": {"type": "array", "items": {"type": "string"}},
        "note":        {"type": ["string", "null"]},
    },
}

TOOL_ARGUMENTS = {
    "customer": "alice",
    "since": "2026-01-01T00:00:00Z",
    "limit": 10,
    "min_total": 12.5,
    "status_list": ["open", "shipped"],
    "note": None,
}


def print_call_outcome(token, server_name, tool_name, arguments_dict, schema_dict):
    """Print the projected Datalog and authorization outcome of one call."""
    fact_list = ts.get_fact_list(server_name, tool_name, arguments_dict, schema_dict)
    print(f"--- {server_name} / {tool_name} ---")
    print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))

    try:
        ts.authorize_call(token, server_name, tool_name, arguments_dict, schema_dict)
    except AuthorizationError as error:
        print(f"result: deny ({error})\n")
        return
    print("result: allow\n")


def main():
    """Issue a token, then authorize an allowed and a denied tools/call."""
    # throwaway key pair: real root keys come from secret storage
    root_key_pair = KeyPair()
    # lw:compiler: the compiler version authorizers require (here written by
    # hand; `leastward.caveats.compile_grant_block` writes it)
    token_b64 = BiscuitBuilder(
        "right({server}, {tool}); lw:compiler({version})",
        {"server": SERVER_NAME, "tool": "query_orders", "version": ts.MIN_COMPILER_VERSION},
    ).build(root_key_pair.private_key).to_base64()

    # request layer: verify the token once, then authorize each tools/call
    token = Biscuit.from_base64(token_b64, root_key_pair.public_key)

    # granted by right("orders.b.com", "query_orders") in the token
    print_call_outcome(token, SERVER_NAME, "query_orders", TOOL_ARGUMENTS, TOOL_SCHEMA)

    # no matching right: falls through to `deny if true`
    print_call_outcome(token, SERVER_NAME, "delete_orders", TOOL_ARGUMENTS, TOOL_SCHEMA)


if __name__ == "__main__":
    main()
