"""
Intention:
    End-to-end tests of the gateway in front of a live MCP (Model Context
    Protocol) server: discovery filtering (by the authority block and by
    caveat blocks), catalog access (`catalog(server)` lists every tool but
    grants no call; only for issuers with `catalog: true`), the server list
    (`GET /servers`, `catalog_index(true)`, per issuer), tool list refresh,
    authorized and refused tool calls (with the reason for the agent), the
    configured authorizer time limit (a stop there answered 503, not refused),
    the listing settings (description
    and keywords switched separately), the audience fact (`mcp:resource`),
    protected resource metadata (RFC 9728, readable from any origin) and its
    URL in 401 challenges,
    audit events (call decisions, listings, token rejections, invalid
    requests, argument
    copies on opt-in, a failing sink logged or, fail-closed, refusing the
    call), budgets (`max_calls`, `total_at_most`: spent in the configured
    ledger before forwarding, exhausted budgets refused with cause
    `budget`, an SQLite ledger shared by two gateways and unavailable when
    locked, budgeted tools refused without a ledger, expired entries
    deleted periodically, past a failure),
    token verification (either text form of the token: compressed
    or plain), expiry (401 on every method) and
    issuer trust, attenuation, protocol validation (including `Mcp-Param-*`
    headers), passthrough of non-tool methods (only for tokens listing a
    tool of the server: audience, rights, caveats; not catalog tokens),
    credential translation, and
    upstream failures (unreachable at startup, unreachable later, restarted:
    the gateway reconnects and refetches the tools).

Implementation details:
    - fixtures and helpers come from `tests/conftest.py`: the upstream server
      (`orders` without passthrough, `billing` with passthrough, same
      upstream), issuers `issuer` (key id 1, both servers, catalog trust)
      and `other` (key id 2, `billing` only, no catalog trust),
      `make_token`, `mcp_post`, `read_message`.
    - refusals are checked at the level the agent sees them: HTTP status,
      JSON-RPC error code, or tool result with `isError`, plus the reason
      when the same status could come from another failure.
    - forwarded requests are checked on the upstream side too: the upstream
      header log must show the gateway's credentials, never the agent's
      token or other agent headers.
    - `_make_raw_token` signs raw Datalog with the `issuer` key (or another
      key pair and key id), to grant tools without a schema (broken or
      added at runtime) or to hold catalog facts.
    - the upstream failure tests run their own upstream and gateway, and
      stop (and restart) the upstream after the gateway started. Reconnect
      and relisten delays are shortened for the restart test.

Usage tips:
    uv run pytest -v
"""

import logging
import socket
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import anyio
import pytest
from leastward import compression
from leastward.audit import audit
from leastward.biscuit import Biscuit, BiscuitBuilder, BlockBuilder
from leastward.budgets import LedgerUnavailableError
from leastward.caveats import caveats as cv
from leastward.resource_server import resource_server as rs
from leastward_gateway import app as app_module
from leastward_gateway import upstream as upstream_module
from leastward_gateway.app import create_app
from leastward_gateway.config_loader import load_config
from leastward_gateway.upstream import UpstreamError
from conftest import (
    AUTHORIZATION_SERVER,
    PROTOCOL_VERSION,
    PUBLIC_BASE_URL,
    UPSTREAM_SECRET,
    RequireBearer,
    ServerThread,
    make_upstream_server,
    mcp_post,
    read_message,
)
from mcp.server.subscriptions import InMemorySubscriptionBus
from starlette.testclient import TestClient

QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders", constraints=[cv.AtMost(path=["amount"], max=100,
                                                                 required=False)])
DELETE_POLICY = cv.ToolPolicy(server="orders", tool="delete_orders", constraints=[cv.Equals(path=["customer"], value="alice")])
COUNT_POLICY = cv.ToolPolicy(server="orders", tool="count_orders", constraints=[])
_META = ('"_meta": {"io.modelcontextprotocol/protocolVersion": "' + PROTOCOL_VERSION
         + '", "io.modelcontextprotocol/clientCapabilities": {}}')
_REFRESH_TIMEOUT_S = 5
ORDERS_METADATA_URL = f"{PUBLIC_BASE_URL}/.well-known/oauth-protected-resource/orders/mcp"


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
                                                            issuer_key_pair):
    token = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                              'right("orders", "delete_orders");')
    response = mcp_post(gateway, "tools/list", {}, token)
    tool_name_list = [tool["name"] for tool in read_message(response)["result"]["tools"]]
    assert tool_name_list == ["query_orders"]
    response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


def test_catalog_token_lists_all_tools(gateway, issuer_key_pair):
    token = _make_raw_token(issuer_key_pair, 'catalog("orders");')
    response = mcp_post(gateway, "tools/list", {}, token)
    assert sorted(_get_tool_name_list(response)) == ["count_orders", "delete_orders",
                                                     "query_orders"]
    assert read_message(response)["result"]["cacheScope"] == "private"


def test_catalog_token_cannot_call_tools(gateway, issuer_key_pair):
    token = _make_raw_token(issuer_key_pair, 'catalog("orders");')
    response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


def test_catalog_of_other_server_does_not_list_tools(gateway, issuer_key_pair):
    token = _make_raw_token(issuer_key_pair, 'catalog("billing");')
    assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == []


def test_catalog_added_by_appended_block_is_ignored(gateway, make_token, issuer_key_pair):
    token = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                              'catalog("orders");')
    assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == ["query_orders"]


def test_catalog_of_issuer_without_catalog_trust_is_ignored(gateway, other_key_pair):
    token = _make_raw_token(other_key_pair, 'catalog("billing"); right("billing", '
                            '"query_orders");', root_key_id=2)
    response = mcp_post(gateway, "tools/list", {}, token, server="billing")
    assert _get_tool_name_list(response) == ["query_orders"]


def get_servers(gateway, token, header_dict=None):
    header_dict = dict(header_dict or {})
    if token is not None:
        header_dict["Authorization"] = f"Bearer {token}"
    return gateway.get("/servers", headers=header_dict)


def test_server_list_shows_servers_of_issuer(config_dict, write_config, issuer_key_pair,
                                            other_key_pair):
    config_dict["issuers"]["other"]["catalog"] = True
    with TestClient(create_app(load_config(write_config(config_dict)))) as client:
        token = _make_raw_token(issuer_key_pair, "catalog_index(true);")
        response = get_servers(client, token)
        assert response.status_code == 200
        assert sorted(response.json()["servers"]) == ["billing", "orders"]
        token = _make_raw_token(other_key_pair, "catalog_index(true);", root_key_id=2)
        assert get_servers(client, token).json() == {"servers": ["billing"]}


@pytest.mark.parametrize(("description", "keywords"), [
    (False, False), (True, False), (False, True)])
def test_listing_settings(config_dict, write_config, upstream, make_token, description,
                          keywords):
    config_dict.update({"listing_constraint_description": description,
                        "listing_constraint_keywords": keywords})
    with TestClient(create_app(load_config(write_config(config_dict)))) as client:
        tool_list = read_message(mcp_post(client, "tools/list", {},
                                          make_token([QUERY_POLICY])))["result"]["tools"]
    tool = next(tool for tool in anyio.run(upstream["server"].list_tools)
                if tool.name == "query_orders")
    original_dict = tool.model_dump(mode="json", by_alias=True, exclude_none=True)

    assert [tool["name"] for tool in tool_list] == ["query_orders"]
    assert (tool_list[0]["description"] != original_dict["description"]) is description
    assert (tool_list[0]["inputSchema"] != original_dict["inputSchema"]) is keywords


def test_server_list_of_issuer_without_catalog_trust_is_403(gateway, other_key_pair):
    token = _make_raw_token(other_key_pair, "catalog_index(true);", root_key_id=2)
    response = get_servers(gateway, token)
    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]


def test_server_list_without_catalog_index_is_403(gateway, make_token):
    response = get_servers(gateway, make_token([QUERY_POLICY]))
    assert response.status_code == 403
    assert "insufficient_scope" in response.headers["www-authenticate"]


def test_server_list_ignores_catalog_index_of_appended_blocks(gateway, make_token,
                                                              issuer_key_pair):
    token = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                              "catalog_index(true);")
    assert get_servers(gateway, token).status_code == 403


def test_server_list_without_token_is_401(gateway):
    assert get_servers(gateway, None).status_code == 401
    assert get_servers(gateway, "not-a-token").status_code == 401


def test_server_list_with_origin_is_403(gateway, issuer_key_pair):
    token = _make_raw_token(issuer_key_pair, "catalog_index(true);")
    response = get_servers(gateway, token, {"Origin": "http://evil.example"})
    assert response.status_code == 403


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


def test_tools_list_hides_tools_removed_by_attenuation(gateway, make_token):
    token = make_token([QUERY_POLICY, DELETE_POLICY], caveat_policy_list=[QUERY_POLICY])
    response = mcp_post(gateway, "tools/list", {}, token)
    assert _get_tool_name_list(response) == ["query_orders"]


def test_schema_drift_hides_the_tool_and_names_the_cause(gateway, issuer_key_pair,
                                                        schema_by_tool_dict):
    # compiled when `amount` was an integer: its bound would now be read in
    # another unit, so the token no longer covers the tool
    old_schema_dict = {**schema_by_tool_dict[("orders", "query_orders")]}
    old_schema_dict["properties"] = {**old_schema_dict["properties"],
                                     "amount": {"type": "integer"}}
    builder = cv.compile_grant_block([QUERY_POLICY, DELETE_POLICY], {
        **schema_by_tool_dict, ("orders", "query_orders"): old_schema_dict})
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()

    result = read_message(mcp_post(gateway, "tools/list", {}, token))["result"]
    assert [tool["name"] for tool in result["tools"]] == ["delete_orders"]
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 5})
    assert_tool_error(response, message, "call denied by token: issuer grant: the schema of "
                                         'the tool "query_orders" changed since the token was '
                                         "issued; get a new token")
    # the binding is per tool: the other tool's schema did not change
    _, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert message["result"]["isError"] is False


def test_tools_list_shows_tools_with_argument_caveats(gateway, make_token):
    # DELETE_POLICY has a required argument check, in both blocks
    token = make_token([QUERY_POLICY, DELETE_POLICY],
                       caveat_policy_list=[QUERY_POLICY, DELETE_POLICY])
    response = mcp_post(gateway, "tools/list", {}, token)
    assert _get_tool_name_list(response) == ["query_orders", "delete_orders"]


def test_tools_list_hides_tool_with_raw_argument_check(gateway, make_token, issuer_key_pair):
    # raw Datalog without the listing alternative fails closed
    token = _append_raw_block(make_token([QUERY_POLICY, DELETE_POLICY]),
                              issuer_key_pair.public_key,
                              'check if mcp:tool("query_orders") or '
                              'mcp:arg(["customer"], "alice");')
    response = mcp_post(gateway, "tools/list", {}, token)
    assert _get_tool_name_list(response) == ["query_orders"]
    response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


def test_tools_with_invalid_schemas_are_dropped(gateway, issuer_key_pair, caplog):
    # an invalid JSON Schema is dropped by the gateway (logged at startup);
    # an invalid x-mcp-header is already dropped by the SDK client
    message_list = [record.getMessage() for record in caplog.get_records("setup")
                    if record.levelno == logging.WARNING]
    assert any("tool 'broken_schema' left out" in message for message in message_list)
    token = _make_raw_token(issuer_key_pair, 'right("orders", "broken_schema"); '
                            'right("orders", "broken_header"); right("orders", "query_orders");')
    response = mcp_post(gateway, "tools/list", {}, token)
    assert _get_tool_name_list(response) == ["query_orders"]
    response, message = call_tool(gateway, token, "broken_schema", {"n": 1})
    assert response.status_code == 400
    assert "Unknown tool" in message["error"]["message"]


def test_tools_list_is_refreshed_on_change_notification(gateway, issuer_key_pair, upstream):
    def added_tool() -> str:
        return "added"

    token = _make_raw_token(issuer_key_pair, 'right("orders", "added_tool");')
    assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == []
    upstream["server"].add_tool(added_tool)
    try:
        upstream["publish_tools_changed"]()
        deadline = time.monotonic() + _REFRESH_TIMEOUT_S
        while not _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)):
            assert time.monotonic() < deadline, "tool list not refreshed"
            time.sleep(0.05)
        assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == ["added_tool"]
    finally:
        upstream["server"].remove_tool("added_tool")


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


def test_agent_headers_are_not_forwarded(gateway, make_token, upstream):
    response = mcp_post(gateway, "tools/call",
                        {"name": "query_orders", "arguments": {"customer": "alice"}},
                        make_token([QUERY_POLICY]), header_dict={
                            "Cookie": "session=agent", "X-Forwarded-For": "10.0.0.1",
                            "X-Agent": "agent"})
    assert response.status_code == 200
    forwarded_list = [header_dict for header_dict in upstream["header_log_list"]
                      if header_dict.get("mcp-method") == "tools/call"]
    assert len(forwarded_list) == 1
    assert not {"cookie", "x-forwarded-for", "x-agent"} & forwarded_list[0].keys()


def test_mcp_param_header_is_checked_and_forwarded(gateway, make_token, upstream):
    response = mcp_post(gateway, "tools/call", {"name": "count_orders",
                                                "arguments": {"region": "eu"}},
                        make_token([COUNT_POLICY]), header_dict={"Mcp-Param-Region": "eu"})
    assert response.status_code == 200
    assert read_message(response)["result"]["content"][0]["text"] == "orders in eu: 3"
    forwarded_list = [header_dict for header_dict in upstream["header_log_list"]
                      if header_dict.get("mcp-method") == "tools/call"]
    assert forwarded_list[0]["mcp-param-region"] == "eu"


def test_mcp_param_header_mismatch_is_rejected(gateway, make_token, upstream):
    response = mcp_post(gateway, "tools/call", {"name": "count_orders",
                                                "arguments": {"region": "eu"}},
                        make_token([COUNT_POLICY]), header_dict={"Mcp-Param-Region": "us"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020
    assert "Mcp-Param-Region" in response.json()["error"]["message"]
    assert not any(header_dict.get("mcp-method") == "tools/call"
                   for header_dict in upstream["header_log_list"])


def test_non_object_arguments_are_invalid_params(gateway, make_token):
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
            '"name": "query_orders", "arguments": "alice", ' + _META + '}}')
    response = mcp_post(gateway, "tools/call", {"name": "query_orders"},
                        make_token([QUERY_POLICY]), body=body)
    assert response.status_code == 400
    assert response.json()["error"]["message"] == "params.arguments must be an object"


def test_call_failing_caveat_is_tool_error(gateway, make_token, upstream):
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "query_orders",
                                  {"customer": "alice", "amount": 500})
    assert_tool_error(response, message, "call denied by token")
    assert message["result"]["content"][0]["text"] == (
        "call denied by token: issuer grant: `amount` = 500 is not at most 100")
    assert not any(header_dict.get("mcp-method") == "tools/call"
                   for header_dict in upstream["header_log_list"])


def test_configured_time_limit_is_used(config_dict, write_config, make_token, upstream,
                                       monkeypatch):
    seen_list = []
    original = app_module.decide_and_spend_async

    async def record(*args, **kwargs):
        seen_list.append(kwargs["max_time"])
        return await original(*args, **kwargs)

    monkeypatch.setattr(app_module, "decide_and_spend_async", record)
    config_dict["authorizer_max_time_ms"] = 50
    with TestClient(create_app(load_config(write_config(config_dict)))) as client:
        _, message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                               {"customer": "alice"})
    assert message["result"]["isError"] is False
    assert seen_list == [timedelta(milliseconds=50)]


def test_call_stopped_at_the_time_limit_is_a_server_error(gateway, make_token, upstream,
                                                         monkeypatch):
    # a stop at the safety net says nothing of the token: a transient error
    async def stopped(*args, **kwargs):
        return rs.CallDecision(rs.LIMIT, rs.LIMIT_REASON)

    monkeypatch.setattr(app_module, "decide_and_spend_async", stopped)
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "query_orders",
                                  {"customer": "alice"})
    assert response.status_code == 503
    assert message["error"] == {"code": -32603, "message": rs.LIMIT_REASON}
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
        cv.ToolPolicy(server="orders", tool="query_orders", constraints=[cv.AtMost(path=["amount"], max=20, required=False)]),
    ])
    response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 50})
    assert_tool_error(response, message, "call denied by token")
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 10})
    assert response.status_code == 200
    assert message["result"].get("isError") is not True
    assert "orders of alice" in message["result"]["content"][0]["text"]


def test_audience_bound_token_works_on_its_server(gateway, make_token):
    token = make_token([QUERY_POLICY], resource=f"{PUBLIC_BASE_URL}/orders/mcp")
    assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == ["query_orders"]
    response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})
    assert response.status_code == 200
    assert message["result"].get("isError") is not True


def test_audience_bound_token_is_401_on_other_server(gateway, make_token):
    token = make_token([QUERY_POLICY, cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])],
                       resource=f"{PUBLIC_BASE_URL}/billing/mcp")
    for response in [mcp_post(gateway, "tools/list", {}, token),
                     mcp_post(gateway, "tools/call",
                              {"name": "query_orders", "arguments": {"customer": "alice"}},
                              token)]:
        assert response.status_code == 401
        www_authenticate = response.headers["www-authenticate"]
        assert 'error="invalid_token"' in www_authenticate
        assert "token is for another server" in www_authenticate


# audit events

@pytest.fixture
def audited(config_dict, write_config, upstream):
    """Return a gateway client and the list of audit events it emits."""
    def start(sink=None, fail_closed=False, audit_arguments=False):
        event_list = []
        config_dict["audit_fail_closed"] = fail_closed
        config_dict["servers"]["orders"]["audit_arguments"] = audit_arguments
        app = create_app(load_config(write_config(config_dict)),
                         audit_sink=sink or event_list.append)
        return TestClient(app), event_list
    return start


def test_denied_call_emits_call_decided(audited, make_token):
    client, event_list = audited()
    with client:
        call_tool(client, make_token([QUERY_POLICY], user="alice"), "query_orders",
                  {"customer": "alice", "amount": 500})
    (event,) = event_list
    assert event["event"] == "call_decided"
    assert event["emitter"] == {"kind": "gateway", "name": PUBLIC_BASE_URL, "profile": audit.PROFILE_VERSION}
    assert event["token"]["user"] == "alice"
    assert event["token"]["issuer_key_id"] == 1
    assert event["call"]["tool"] == "query_orders"
    assert "arguments" not in event["call"]
    assert len(event["call"]["arguments_hash"]) == 64
    assert (event["decision"], event["cause"]) == ("deny", "checks")
    assert event["failed_checks"] == [{"origin": 0, "type": "at_most", "path": ["amount"],
                                       "reason": "`amount` = 500 is not at most 100"}]
    assert event["reason"] == "issuer grant: `amount` = 500 is not at most 100"


def test_allowed_call_emits_and_copies_arguments_on_opt_in(audited, make_token):
    client, event_list = audited(audit_arguments=True)
    with client:
        call_tool(client, make_token([QUERY_POLICY]), "query_orders", {"customer": "alice"})
    (event,) = event_list
    assert event["decision"] == "allow"
    assert event["call"]["arguments"] == {"customer": "alice"}


def test_unknown_tool_call_emits_without_reason(audited, make_token):
    client, event_list = audited()
    with client:
        call_tool(client, make_token([QUERY_POLICY]), "delete_orders", {"customer": "bob"})
    (event,) = event_list
    assert (event["decision"], event["cause"]) == ("deny", "unknown_tool")
    assert "reason" not in event


def test_listing_emits_listing_served(audited, make_token):
    client, event_list = audited()
    with client:
        mcp_post(client, "tools/list", {}, make_token([QUERY_POLICY, COUNT_POLICY]))
    (event,) = event_list
    assert event["event"] == "listing_served"
    assert event["tools"] == ["query_orders", "count_orders"]
    assert event["catalog"] is False


def test_rejected_tokens_emit_token_rejected(audited, make_token):
    client, event_list = audited()
    with client:
        mcp_post(client, "tools/list", {}, make_token([QUERY_POLICY], expires_at=EXPIRED_AT))
        mcp_post(client, "tools/list", {}, "garbage")
        mcp_post(client, "tools/list", {}, None)
    expired, malformed = event_list
    assert (expired["class"], expired["server"]) == ("expired", "orders")
    assert expired["token"]["issuer_key_id"] == 1
    assert malformed["class"] == "malformed_or_untrusted"
    assert "token" not in malformed


def test_too_costly_token_is_401_and_emits_token_rejected(audited, make_token,
                                                          issuer_key_pair):
    # a rule: refused before any evaluation
    token = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                              "derived($x) <- right($s, $x);")
    client, event_list = audited()
    with client:
        response = mcp_post(client, "tools/list", {}, token)
    assert response.status_code == 401
    assert rs.TOO_COSTLY_TEXT in response.headers["www-authenticate"]
    (event,) = event_list
    assert (event["class"], event["server"]) == ("too_costly", "orders")


@pytest.mark.parametrize(("arguments_text", "header_dict", "request_class", "method"), [
    ('{"amount": 1, "amount": 500}', None, "duplicate_name", None),
    ('{"customer": "\\ud800"}', None, "surrogate", None),
    ('null', None, "invalid_params", "tools/call"),
    ('{"customer": "alice"}', {"Mcp-Name": "delete_orders"}, "header_mismatch", "tools/call"),
    ('{"customer": "alice", "amount": NaN}', None, "parse_error", None),
])
def test_invalid_requests_emit_request_rejected(audited, make_token, arguments_text,
                                                header_dict, request_class, method):
    client, event_list = audited()
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
            '"name": "query_orders", "arguments": ' + arguments_text + ', ' + _META + '}}')
    with client:
        response = mcp_post(client, "tools/call", {"name": "query_orders"},
                            make_token([QUERY_POLICY], user="alice"), body=body,
                            header_dict=header_dict)
    assert response.status_code == 400
    (event,) = event_list
    assert event["event"] == "request_rejected"
    assert (event["class"], event["method"]) == (request_class, method)
    assert event["token"]["user"] == "alice"
    assert event["server"] == "orders"


def test_unsupported_protocol_version_emits_nothing(audited, make_token):
    client, event_list = audited()
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": '
            '{"io.modelcontextprotocol/protocolVersion": "2025-11-25", '
            '"io.modelcontextprotocol/clientCapabilities": {}}}}')
    with client:
        response = mcp_post(client, "tools/list", {}, make_token([QUERY_POLICY]), body=body,
                            header_dict={"MCP-Protocol-Version": "2025-11-25"})
    assert response.json()["error"]["code"] == -32022
    assert event_list == []


def test_failing_sink_is_logged_and_the_call_served(audited, make_token, caplog):
    def fail(_event):
        raise RuntimeError("collector down")

    client, _ = audited(sink=fail)
    with client:
        _, message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                               {"customer": "alice"})
    assert message["result"]["isError"] is False
    assert any(record.name == "leastward.audit" for record in caplog.records)


def test_failing_sink_refuses_the_call_when_fail_closed(audited, make_token, upstream):
    def fail(_event):
        raise RuntimeError("collector down")

    client, _ = audited(sink=fail, fail_closed=True)
    with client:
        upstream["header_log_list"].clear()
        _, message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                               {"customer": "alice"})
    assert message["error"]["code"] == -32603
    assert not [header_dict for header_dict in upstream["header_log_list"]
                if header_dict.get("mcp-method") == "tools/call"]


# budgets

def budgeted(config_dict, write_config, ledger_dict=None):
    """Return a gateway client with a budget ledger, and its audit events."""
    event_list = []
    config_dict["budget_ledger"] = ledger_dict or {"type": "memory"}
    app = create_app(load_config(write_config(config_dict)), audit_sink=event_list.append)
    return TestClient(app), event_list


def count_forwarded_calls(upstream):
    return len([header_dict for header_dict in upstream["header_log_list"]
                if header_dict.get("mcp-method") == "tools/call"])


def test_max_calls_refuses_the_call_past_its_limit(config_dict, write_config, make_token,
                                                     upstream):
    token = make_token([cv.ToolPolicy(server="orders", tool="query_orders",
                                      constraints=[cv.MaxCalls(max=2)])])
    client, event_list = budgeted(config_dict, write_config)
    with client:
        upstream["header_log_list"].clear()
        message_list = [call_tool(client, token, "query_orders", {"customer": "alice"})
                        for _ in range(3)]

    assert [message["result"]["isError"] for _, message in message_list] == [False, False, True]
    assert_tool_error(*message_list[2], "budget exhausted: at most 2 calls of this tool, 2 made")
    assert count_forwarded_calls(upstream) == 2
    assert [(event["decision"], event.get("cause")) for event in event_list] == [
        ("allow", None), ("allow", None), ("deny", "budget")]


def test_total_at_most_counts_the_amounts_over_calls(config_dict, write_config, make_token):
    token = make_token([cv.ToolPolicy(server="orders", tool="query_orders",
                                      constraints=[cv.TotalAtMost(path=["amount"], max=100)])])
    client, _ = budgeted(config_dict, write_config)
    with client:
        _, first = call_tool(client, token, "query_orders", {"customer": "a", "amount": 60})
        response, second = call_tool(client, token, "query_orders",
                                     {"customer": "a", "amount": 60})
        _, third = call_tool(client, token, "query_orders", {"customer": "a", "amount": 40})

    assert first["result"]["isError"] is False
    assert_tool_error(response, second, "60 spent, this call 60")
    assert third["result"]["isError"] is False


def test_without_a_ledger_a_budgeted_tool_is_listed_but_refused(gateway, make_token):
    token = make_token([cv.ToolPolicy(server="orders", tool="query_orders",
                                      constraints=[cv.MaxCalls(max=2)])])

    listed = read_message(mcp_post(gateway, "tools/list", {}, token))["result"]["tools"]
    response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})

    assert [tool_dict["name"] for tool_dict in listed] == ["query_orders"]
    assert_tool_error(response, message, "this server keeps no budget ledger")


def test_an_sqlite_ledger_is_shared_by_two_gateways(config_dict, write_config, make_token,
                                                      tmp_path):
    ledger_dict = {"type": "sqlite", "path": str(tmp_path / "budgets.sqlite3")}
    token = make_token([cv.ToolPolicy(server="orders", tool="query_orders",
                                      constraints=[cv.MaxCalls(max=1)])])
    first_client, _ = budgeted(config_dict, write_config, ledger_dict)
    second_client, _ = budgeted(config_dict, write_config, ledger_dict)
    with first_client, second_client:
        _, first = call_tool(first_client, token, "query_orders", {"customer": "alice"})
        response, second = call_tool(second_client, token, "query_orders",
                                     {"customer": "alice"})

    assert first["result"]["isError"] is False
    assert_tool_error(response, second, "budget exhausted")


def test_a_locked_sqlite_ledger_is_unavailable(config_dict, write_config, make_token,
                                               tmp_path, upstream):
    path = tmp_path / "budgets.sqlite3"
    ledger_dict = {"type": "sqlite", "path": str(path), "timeout_seconds": 0.05}
    token = make_token([cv.ToolPolicy(server="orders", tool="query_orders",
                                      constraints=[cv.MaxCalls(max=5)])])
    client, event_list = budgeted(config_dict, write_config, ledger_dict)
    with client:
        locker = sqlite3.connect(path, isolation_level=None)
        locker.execute("BEGIN IMMEDIATE")
        try:
            upstream["header_log_list"].clear()
            response, message = call_tool(client, token, "query_orders", {"customer": "a"})
        finally:
            locker.execute("ROLLBACK")
            locker.close()

    assert_tool_error(response, message, "try the call again later")
    assert not message["result"]["content"][0]["text"].startswith("call denied by token")
    assert count_forwarded_calls(upstream) == 0
    assert event_list[-1]["cause"] == "ledger_unavailable"


def test_expired_entries_are_deleted_periodically_past_a_failure():
    class Ledger:
        def __init__(self):
            self.call_count = 0

        def delete_expired(self, now):
            self.call_count += 1
            if self.call_count == 1:
                raise LedgerUnavailableError("locked")
            return 0

    ledger = Ledger()

    async def run():
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(app_module._delete_expired_periodically, ledger, 0.01)
            with anyio.fail_after(5):
                while ledger.call_count < 3:
                    await anyio.sleep(0.01)
            task_group.cancel_scope.cancel()

    anyio.run(run)

    assert ledger.call_count >= 3


# token text: compressed or plain

def _compress(token_b64, key_pair):
    """Return the compressed form of a plain token."""
    return compression.compress_token(Biscuit.from_base64(token_b64, key_pair.public_key))


def test_compressed_token_lists_and_calls(gateway, make_token, issuer_key_pair):
    token = _compress(make_token([QUERY_POLICY]), issuer_key_pair)

    response = mcp_post(gateway, "tools/list", {}, token)
    assert _get_tool_name_list(response) == ["query_orders"]
    response, message = call_tool(gateway, token, "query_orders",
                                  {"customer": "alice", "amount": 50})
    assert response.status_code == 200
    assert message["result"].get("isError") is not True


def test_compressed_catalog_index_token_lists_servers(gateway, issuer_key_pair):
    token = _compress(_make_raw_token(issuer_key_pair, "catalog_index(true);"),
                      issuer_key_pair)

    response = get_servers(gateway, token)
    assert response.status_code == 200
    assert sorted(response.json()["servers"]) == ["billing", "orders"]


@pytest.mark.parametrize("prefix", ["leastward-deflate-3.", "leastward-deflate-2.____"])
def test_compressed_token_that_does_not_decode_is_401(gateway, make_token, issuer_key_pair,
                                                      prefix):
    stream = _compress(make_token([QUERY_POLICY]), issuer_key_pair).partition(".")[2]
    token = prefix + stream

    response = mcp_post(gateway, "tools/list", {}, token)
    assert response.status_code == 401
    assert get_servers(gateway, token).status_code == 401


# expiry

EXPIRED_AT = datetime.now(UTC) - timedelta(minutes=1)


def assert_expired(response):
    assert response.status_code == 401
    www_authenticate = response.headers["www-authenticate"]
    assert 'error="invalid_token"' in www_authenticate
    assert "token expired" in www_authenticate
    if response.request.url.path.endswith("/mcp"):
        assert f'resource_metadata="{ORDERS_METADATA_URL}"' in www_authenticate


def test_expired_token_call_is_401(gateway, make_token):
    token = make_token([QUERY_POLICY], expires_at=EXPIRED_AT)
    assert_expired(mcp_post(gateway, "tools/call", {"name": "query_orders",
                                                    "arguments": {"customer": "alice"}}, token))


def test_expired_token_list_is_401(gateway, make_token):
    token = make_token([QUERY_POLICY], expires_at=EXPIRED_AT)
    assert_expired(mcp_post(gateway, "tools/list", {}, token))


def test_expired_token_discover_is_401(gateway, make_token):
    token = make_token([QUERY_POLICY], expires_at=EXPIRED_AT)
    assert_expired(mcp_post(gateway, "server/discover", {}, token))


def test_expired_token_server_list_is_401(gateway, issuer_key_pair):
    token = _make_raw_token(issuer_key_pair, "catalog_index(true); "
                            "check if time($t), $t <= 2020-01-01T00:00:00Z;")
    assert_expired(get_servers(gateway, token))


def test_expired_caveat_block_is_401(gateway, make_token):
    token = make_token([QUERY_POLICY], caveat_policy_list=[QUERY_POLICY],
                       caveat_expires_at=EXPIRED_AT)
    assert_expired(mcp_post(gateway, "tools/call", {"name": "query_orders",
                                                    "arguments": {"customer": "alice"}}, token))


def test_raw_expiry_of_other_shape_is_not_401(gateway, make_token, issuer_key_pair):
    # not recognized as expiry: a plain denial, which hides the tool
    token = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                              "check if time($now), $now <= 2020-01-01T00:00:00Z;")
    assert _get_tool_name_list(mcp_post(gateway, "tools/list", {}, token)) == []
    response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})
    assert response.status_code == 400
    assert message["error"]["code"] == -32602


# token verification and issuer trust

def test_missing_token_is_401_without_error_code(gateway):
    response = mcp_post(gateway, "tools/list", {}, None)
    assert response.status_code == 401
    assert (response.headers["www-authenticate"]
            == f'Bearer resource_metadata="{ORDERS_METADATA_URL}"')


def test_malformed_token_is_401(gateway):
    response = mcp_post(gateway, "tools/list", {}, "not-a-token")
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith(
        f'Bearer resource_metadata="{ORDERS_METADATA_URL}", error="invalid_token"')


def test_unknown_root_key_id_is_401(gateway, make_token):
    assert mcp_post(gateway, "tools/list", {},
                    make_token([QUERY_POLICY], root_key_id=7)).status_code == 401


def test_token_of_an_outdated_compiler_is_401_with_the_reason(gateway, issuer_key_pair):
    # compiled before the projection check and the schema bindings
    builder = BiscuitBuilder('right("orders", "query_orders"); lw:compiler(1);')
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()
    for response in [
        mcp_post(gateway, "tools/list", {}, token),
        mcp_post(gateway, "tools/call", {"name": "query_orders",
                                         "arguments": {"customer": "alice"}}, token),
    ]:
        assert response.status_code == 401
        assert ('error="invalid_token", error_description="token compiled by an outdated '
                'issuer; get a new token"') in response.headers["www-authenticate"]


def test_token_signed_by_wrong_key_is_401(gateway, make_token, other_key_pair):
    # key id 1 names issuer, but the token is signed with other's key
    token = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=1)
    assert mcp_post(gateway, "tools/list", {}, token).status_code == 401


def test_issuer_not_trusted_for_server_is_401(gateway, make_token, other_key_pair):
    token = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=2)
    assert mcp_post(gateway, "tools/list", {}, token, server="orders").status_code == 401
    billing_policy = cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])
    token = make_token([billing_policy], key_pair=other_key_pair, root_key_id=2)
    response = mcp_post(gateway, "tools/list", {}, token, server="billing")
    assert response.status_code == 200


def test_basic_scheme_is_401(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, None, header_dict={
        "Authorization": f"Basic {make_token([QUERY_POLICY])}"})
    assert response.status_code == 401


def test_two_authorization_headers_are_401(gateway, make_token):
    token = make_token([QUERY_POLICY])
    response = gateway.post("/orders/mcp", content="{}", headers=[
        ("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")])
    assert response.status_code == 401
    assert "exactly one Authorization header" in response.headers["www-authenticate"]


# protected resource metadata (RFC 9728)

def test_resource_metadata(gateway):
    response = gateway.get("/.well-known/oauth-protected-resource/orders/mcp")
    assert response.status_code == 200
    assert response.json() == {
        "resource": f"{PUBLIC_BASE_URL}/orders/mcp",
        "authorization_servers": [AUTHORIZATION_SERVER],
        "bearer_methods_supported": ["header"],
    }


def test_resource_metadata_allows_any_origin(gateway):
    response = gateway.get("/.well-known/oauth-protected-resource/orders/mcp",
                           headers={"Origin": "http://localhost:6274"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "*"
    assert "access-control-allow-credentials" not in response.headers


def test_resource_metadata_preflight(gateway):
    response = gateway.options("/.well-known/oauth-protected-resource/orders/mcp", headers={
        "Origin": "http://localhost:6274", "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "mcp-protocol-version"})
    assert response.status_code == 204
    assert response.headers["access-control-allow-origin"] == "*"
    assert response.headers["access-control-allow-methods"] == "GET"
    assert response.headers["access-control-allow-headers"] == "mcp-protocol-version"


def test_resource_metadata_of_unknown_server_is_404(gateway):
    response = gateway.get("/.well-known/oauth-protected-resource/nope/mcp")
    assert response.status_code == 404


def test_server_list_401_names_no_resource_metadata(gateway):
    response = get_servers(gateway, "not-a-token")
    assert response.status_code == 401
    assert "resource_metadata" not in response.headers["www-authenticate"]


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


def test_duplicate_json_keys_are_an_invalid_request(gateway, make_token):
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
            '"name": "query_orders", "arguments": {"customer": "alice", "amount": 1, '
            '"amount": 500}, ' + _META + '}}')
    response = mcp_post(gateway, "tools/call", {"name": "query_orders"},
                        make_token([QUERY_POLICY]), body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32600
    assert "duplicate member name 'amount'" in response.json()["error"]["message"]


def test_nan_is_rejected(gateway, make_token):
    body = ('{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {'
            '"name": "query_orders", "arguments": {"customer": "alice", "amount": NaN}, '
            + _META + '}}')
    response = mcp_post(gateway, "tools/call", {"name": "query_orders"},
                        make_token([QUERY_POLICY]), body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32700
    assert "not JSON" in response.json()["error"]["message"]


def test_notification_is_rejected(gateway, make_token):
    body = '{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}}'
    response = mcp_post(gateway, "notifications/cancelled", {}, make_token([QUERY_POLICY]),
                        body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32600


def test_boolean_id_is_rejected(gateway, make_token):
    body = '{"jsonrpc": "2.0", "id": true, "method": "tools/list", "params": {' + _META + '}}'
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]), body=body)
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32600


def test_origin_header_is_403(gateway, make_token):
    response = mcp_post(gateway, "tools/list", {}, make_token([QUERY_POLICY]),
                        header_dict={"Origin": "http://evil.example"})
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers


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


def test_non_tool_method_with_passthrough_is_forwarded(gateway, make_token, upstream):
    token = make_token([cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])])
    response = mcp_post(gateway, "resources/read", {"uri": "orders://all"}, token,
                        server="billing")
    assert response.status_code == 200
    message = read_message(response)
    assert message["result"]["contents"][0]["text"] == "all orders"
    forwarded_list = [header_dict for header_dict in upstream["header_log_list"]
                      if header_dict.get("mcp-method") == "resources/read"]
    assert len(forwarded_list) == 1
    assert forwarded_list[0]["authorization"] == f"Bearer {UPSTREAM_SECRET}"
    assert all(token not in value for header_dict in upstream["header_log_list"]
               for value in header_dict.values())


def test_passthrough_refuses_token_bound_to_other_server(gateway, make_token, upstream):
    token = make_token([QUERY_POLICY, cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])],
                       resource=f"{PUBLIC_BASE_URL}/orders/mcp")
    response = mcp_post(gateway, "resources/read", {"uri": "orders://all"}, token,
                        server="billing")
    assert response.status_code == 401


def test_passthrough_refuses_token_without_rights_on_server(gateway, make_token, upstream):
    _assert_passthrough_refused(gateway, make_token([QUERY_POLICY]), upstream)


def test_passthrough_refuses_token_whose_caveats_remove_every_tool(gateway, make_token,
                                                                    upstream):
    token = make_token([QUERY_POLICY, cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])],
                       caveat_policy_list=[QUERY_POLICY])
    _assert_passthrough_refused(gateway, token, upstream)


def test_passthrough_refuses_catalog_token(gateway, issuer_key_pair, upstream):
    token = _make_raw_token(issuer_key_pair, 'catalog("billing");')
    _assert_passthrough_refused(gateway, token, upstream)


# upstream failures

def test_server_rejecting_gateway_credentials_is_502(gateway, make_token, upstream,
                                                     monkeypatch):
    monkeypatch.setattr(upstream["auth"], "secret", "rotated")
    response, message = call_tool(gateway, make_token([QUERY_POLICY]), "query_orders",
                                  {"customer": "alice"})
    assert response.status_code == 502
    assert message["error"]["message"] == "server rejected the gateway's credentials"


def test_unreachable_server_is_502(config_dict, write_config, make_token):
    server_thread = ServerThread(RequireBearer(make_upstream_server().streamable_http_app(),
                                               []))
    server_thread.start()
    try:
        config_dict["servers"]["orders"]["url"] = server_thread.url
        with TestClient(create_app(load_config(write_config(config_dict)))) as client:
            server_thread.stop()
            response, message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                                          {"customer": "alice"})
    finally:
        server_thread.stop()
    assert response.status_code == 502
    assert message["error"]["message"] == "server unavailable"


def test_unreachable_server_at_startup_fails(config_dict, write_config):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    config_dict["servers"]["orders"]["url"] = f"http://127.0.0.1:{port}/mcp"
    app = create_app(load_config(write_config(config_dict)))
    # raised from the lifespan's task group
    with (pytest.RaisesGroup(pytest.RaisesExc(UpstreamError, match="cannot connect: .*Connect")),
          TestClient(app)):
        pass


def test_gateway_reconnects_after_server_restart(config_dict, write_config, issuer_key_pair,
                                                 monkeypatch):
    monkeypatch.setattr(upstream_module, "_RECONNECT_DELAY_S", 0.1)
    monkeypatch.setattr(upstream_module, "_RELISTEN_DELAY_S", 0.1)

    def added_tool() -> str:
        return "added"

    # change notifications on: the gateway holds a listen stream, which breaks
    server_thread = ServerThread(RequireBearer(make_upstream_server(
        InMemorySubscriptionBus()).streamable_http_app(), []))
    server_thread.start()
    restarted_thread = None
    token = _make_raw_token(issuer_key_pair, 'right("orders", "added_tool");')
    try:
        config_dict["servers"]["orders"]["url"] = server_thread.url
        with TestClient(create_app(load_config(write_config(config_dict)))) as client:
            server_thread.stop()
            # down for a while: requests to it fail (listen again, reconnect)
            time.sleep(0.5)
            restarted_server = make_upstream_server(InMemorySubscriptionBus())
            restarted_server.add_tool(added_tool)
            restarted_thread = ServerThread(RequireBearer(
                restarted_server.streamable_http_app(), []), port=server_thread.port)
            restarted_thread.start()
            deadline = time.monotonic() + _REFRESH_TIMEOUT_S
            while not _get_tool_name_list(mcp_post(client, "tools/list", {}, token)):
                assert time.monotonic() < deadline, "tool list not refetched after restart"
                time.sleep(0.05)
            response, message = call_tool(client, token, "added_tool", {})
    finally:
        server_thread.stop()
        if restarted_thread is not None:
            restarted_thread.stop()
    assert response.status_code == 200
    assert message["result"]["content"][0]["text"] == "added"


def _get_tool_name_list(response):
    """Return the tool names of a tools/list response."""
    return [tool["name"] for tool in read_message(response)["result"]["tools"]]


def _assert_passthrough_refused(gateway, token, upstream):
    """Check a non-tool method on `billing` is refused and not forwarded."""
    # count only this method: the control connection may reconnect meanwhile
    def count_forwarded():
        return sum(header_dict.get("mcp-method") == "resources/read"
                   for header_dict in upstream["header_log_list"])

    forwarded_count = count_forwarded()
    response = mcp_post(gateway, "resources/read", {"uri": "orders://all"}, token,
                        server="billing")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == -32601
    assert "not allowed by the token" in response.json()["error"]["message"]
    assert count_forwarded() == forwarded_count


def _make_raw_token(key_pair, authority_source, root_key_id=1):
    """Return a base64 token whose authority block is raw Datalog.

    The block also gets the current `lw:compiler` version, without which
    the gateway denies every call and listing.
    """
    builder = BiscuitBuilder(f"lw:compiler({cv.COMPILER_VERSION}); {authority_source}")
    builder.set_root_key_id(root_key_id)
    return builder.build(key_pair.private_key).to_base64()


def _append_raw_block(token_b64, public_key, block_source):
    """Append a raw Datalog block to a token, as any holder can."""
    token = Biscuit.from_base64(token_b64, public_key)
    return token.append(BlockBuilder(block_source)).to_base64()
