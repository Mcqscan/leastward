"""
Intention:
    End-to-end tests of the gateway in front of a live MCP (Model Context
    Protocol) server: discovery filtering, authorized and refused tool calls,
    token verification and issuer trust, attenuation, protocol validation,
    passthrough of non-tool methods, and credential translation.

Implementation details:
    - fixtures and helpers come from `tests/conftest.py`: the upstream server
      (`orders` without passthrough, `billing` with passthrough, same
      upstream), issuers `studio` (key id 1, both servers) and `other`
      (key id 2, `billing` only), `make_token`, `mcp_post`, `read_message`.
    - refusals are checked at the level the agent sees them: HTTP status,
      JSON-RPC error code, or tool result with `isError`.
    - forwarded calls are checked on the upstream side too: the upstream
      header log must show the gateway's credentials, never the agent's
      token.

Usage tips:
    uv run pytest -v
"""

from datetime import UTC, datetime, timedelta

from agentdiet.caveats import caveats as cv
from biscuit_auth import Biscuit, BlockBuilder
from conftest import PROTOCOL_VERSION, UPSTREAM_SECRET, mcp_post, read_message

QUERY_POLICY = cv.ToolPolicy("orders", "query_orders", [cv.AtMost(["amount"], 100,
                                                                 required=False)])
DELETE_POLICY = cv.ToolPolicy("orders", "delete_orders", [cv.Equals(["customer"], "alice")])


def call_tool(gateway, token, tool, arguments_dict, server="orders"):
    response = mcp_post(gateway, "tools/call", {"name": tool, "arguments": arguments_dict},
                        token, server=server)
    return response, read_message(response)


def assert_tool_error(response, message, fragment):
    assert response.status_code == 200
    assert message["result"]["isError"] is True
    assert fragment in message["result"]["content"][0]["text"]


# discovery

def test_tools_list_shows_granted_tools_only(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]))
    result = read_message(response)["result"]
    assert [tool["name"] for tool in result["tools"]] == ["query_orders"]
    assert result["cacheScope"] == "private"
    assert "inputSchema" in result["tools"][0]


def test_tools_list_ignores_rights_added_by_appended_blocks(gateway, make_token,
                                                            studio_key_pair):
    token = _append_raw_block(make_token([QUERY_POLICY]), studio_key_pair.public_key,
                              'right("orders", "delete_orders");')
    response = mcp_post(gateway, "tools/list", {}, token)
    tool_name_list = [tool["name"] for tool in read_message(response)["result"]["tools"]]
    assert tool_name_list == ["query_orders"]
    response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


def test_discover_reduces_capabilities_without_passthrough(gateway, make_token):
    response = mcp_post(gateway, "server/discover", {}, make_token([QUERY_POLICY]))
    result = read_message(response)["result"]
    assert result["capabilities"] == {"tools": {}}
    assert result["supportedVersions"] == [PROTOCOL_VERSION]


def test_discover_keeps_capabilities_with_passthrough(gateway, make_token):
    response = mcp_post(gateway, "server/discover", {}, make_token([QUERY_POLICY]),
                        server="billing")
    assert "resources" in read_message(response)["result"]["capabilities"]


def test_tools_list_cursor_is_rejected(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {"cursor": "x"}, make_token([QUERY_POLICY]))
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32602


# tool calls

def test_allowed_call_is_forwarded_with_gateway_credentials(gateway, make_token, upstream):
    token = make_token([QUERY_POLICY])
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 50})
    assert response.status_code == 200
    assert message["result"].get("isError") is not True
    assert "orders of alice" in message["result"]["content"][0]["text"]
    forwarded_list = [header_dict for header_dict in upstream["header_log_list"]
                      if header_dict.get("mcp-method") == "tools/call"]
    assert len(forwarded_list) == 1
    assert forwarded_list[0]["authorization"] == f"Bearer {UPSTREAM_SECRET}"
    assert forwarded_list[0]["mcp-name"] == "query_orders"
    assert all(token not in value for header_dict in upstream["header_log_list"]
               for value in header_dict.values())


def test_call_failing_caveat_is_tool_error(gateway, make_token, upstream):
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "query_orders",
                                  {"customer": "alice", "amount": 500})
    assert_tool_error(response, message, "call denied by token")
    assert not any(header_dict.get("mcp-method") == "tools/call"
                   for header_dict in upstream["header_log_list"])


def test_call_with_wrong_argument_type_is_tool_error(gateway, make_token):
    # without schema validation, [500] would not match the optional limit
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "query_orders",
                                  {"customer": "alice", "amount": [500]})
    assert_tool_error(response, message, "invalid arguments")


def test_call_missing_required_argument_is_tool_error(gateway, make_token):
    response, message = call_tool(gateway, make_token([DELETE_POLICY]), "delete_orders", {})
    assert_tool_error(response, message, "invalid arguments")


def test_call_of_ungranted_tool_is_unknown_tool(gateway, make_token):
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "delete_orders",
                                  {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602
    assert "Unknown tool" in message["error"]["message"]


def test_call_of_nonexistent_tool_is_unknown_tool(gateway, make_token):
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "drop_tables", {})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


def test_attenuated_token_refuses_removed_tool(gateway, make_token):
    token = make_token([QUERY_POLICY, DELETE_POLICY], caveat_policy_list=[
        cv.ToolPolicy("orders", "query_orders", [cv.AtMost(["amount"], 20, required=False)]),
    ])
    response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert_tool_error(response, message, "call denied by token")
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 50})
    assert_tool_error(response, message, "call denied by token")
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 10})
    assert message["result"].get("isError") is not True


def test_expired_token_is_tool_error(gateway, make_token):
    # current behaviour, see TODO.md (the spec wants 401)
    token = make_token([QUERY_POLICY], expires_at=datetime.now(UTC) - timedelta(minutes=1))
    response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})
    assert_tool_error(response, message, "call denied by token")


# token verification and issuer trust

def test_missing_token_is_401(gateway):
    response = mcp_post(gateway, "tools/list", {}, None)
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer ")


def test_malformed_token_is_401(gateway):
    assert mcp_post(gateway, "tools/list", {}, "not-a-token").status_code == 401


def test_unknown_root_key_id_is_401(gateway, make_token):
    assert mcp_post(gateway, "tools/list", {},
                    make_token([QUERY_POLICY], root_key_id=7)).status_code == 401


def test_token_signed_by_wrong_key_is_401(gateway, make_token, other_key_pair):
    # key id 1 names studio, but the token is signed with other's key
    token = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=1)
    assert mcp_post(gateway, "tools/list", {}, token).status_code == 401


def test_issuer_not_trusted_for_server_is_401(gateway, make_token, other_key_pair):
    token = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=2)
    assert mcp_post(gateway, "tools/list", {}, token, server="orders").status_code == 401
    billing_policy = cv.ToolPolicy("billing", "query_orders", [])
    token = make_token([billing_policy], key_pair=other_key_pair, root_key_id=2)
    response = mcp_post(gateway, "tools/list", {}, token, server="billing")
    assert response.status_code == 200


def test_basic_scheme_is_401(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, None, header_dict={
        "Authorization": f"Basic {make_token([QUERY_POLICY])}"})
    assert response.status_code == 401


# protocol validation

def test_protocol_version_header_mismatch_is_rejected(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]),
                        header_dict={"MCP-Protocol-Version": "2025-11-25"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


def test_unsupported_protocol_version_in_body_and_header(gateway, make_token):
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": '
            '{"io.modelcontextprotocol/protocolVersion": "2025-11-25", '
            '"io.modelcontextprotocol/clientCapabilities": {}}}}')
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]), body=body,
                        header_dict={"MCP-Protocol-Version": "2025-11-25"})
    assert response.status_code == 400
    error_dict = response.json()["error"]
    assert error_dict["code"] == -32022
    assert error_dict["data"]["supported"] == [PROTOCOL_VERSION]


def test_mcp_name_header_mismatch_is_rejected(gateway, make_token):
    response = mcp_post(gateway, "tools/call",
                        {"name": "query_orders", "arguments": {"customer": "alice"}},
                        make_token([QUERY_POLICY]), header_dict={"Mcp-Name": "delete_orders"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


def test_duplicate_json_keys_are_rejected(gateway, make_token):
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
            '"name": "query_orders", "arguments": {"customer": "alice", "amount": 1, '
            '"amount": 500}, "_meta": {"io.modelcontextprotocol/protocolVersion": '
            f'"{PROTOCOL_VERSION}", "io.modelcontextprotocol/clientCapabilities": {{}}}}}}}}')
    response = mcp_post(gateway, "tools/call", {"name": "query_orders"},
                        make_token([QUERY_POLICY]), body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32700


def test_notification_is_rejected(gateway, make_token):
    body = '{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}'
    response = mcp_post(gateway, "notifications/cancelled", {}, make_token([QUERY_POLICY]),
                        body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32600


def test_origin_header_is_403(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]),
                        header_dict={"Origin": "http://evil.example"})
    assert response.status_code == 403


def test_get_is_405(gateway):
    assert gateway.get("/orders/mcp").status_code == 405


def test_unknown_server_is_404(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]),
                        server="nowhere")
    assert response.status_code == 404


# non-tool methods

def test_non_tool_method_without_passthrough_is_method_not_found(gateway, make_token):
    response = mcp_post(gateway, "resources/read", {"uri": "orders://all"},
                        make_token([QUERY_POLICY]))
    assert response.status_code == 404
    assert response.json()["error"]["code"] == -32601


def test_non_tool_method_with_passthrough_is_forwarded(gateway, make_token):
    token = make_token([cv.ToolPolicy("billing", "query_orders", [])])
    response = mcp_post(gateway, "resources/read", {"uri": "orders://all"}, token,
                        server="billing")
    assert response.status_code == 200
    message = read_message(response)
    assert message["result"]["contents"][0]["text"] == "all orders"


def _append_raw_block(token_b64, public_key, block_source):
    """Append a raw Datalog block to a token, as any holder can."""
    token = Biscuit.from_base64(token_b64, public_key)
    return token.append(BlockBuilder(block_source)).to_base64()
