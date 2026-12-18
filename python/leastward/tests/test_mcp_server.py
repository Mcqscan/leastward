"""Tests for the embedded mode (`leastward.mcp_server.mcp_server`).

An MCP (Model Context Protocol) SDK `MCPServer` protected by
`ServerAuthorization`, reached over Streamable HTTP. The annotated listing
itself is tested in `tests/test_listing.py` and the gateway's conformance
tests.

Implementation details:
    - the server `orders` has tools `query_orders(customer, amount)`,
      `delete_orders(customer)` and `whoami()` (returns the token's `user`
      through `get_verified_token`), and a prompt, to check that non-tool
      methods are refused.
    - token schemas are the server's own `inputSchema`s.
    - issuers: `issuer` (root key id 1, trusted for `orders`, catalog trust)
      and `other` (root key id 2, trusted for `billing` only).
    - the app runs in a Starlette `TestClient` used as a context manager,
      so the SDK's session manager runs; DNS rebinding protection is off
      (the test client's host is `testserver`).
    - a test of the ledger cleanup waits for `time.monotonic()` to move past
      the server's construction: on Windows it moves in ticks of about 15 ms,
      so a call in the same tick finds no time elapsed.

Usage tips:
    uv run pytest tests/test_mcp_server.py
"""

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta

import anyio
import pytest
from leastward import _core, compression
from leastward.audit import audit
from leastward.biscuit import Biscuit, BiscuitBuilder, Check, KeyPair
from leastward.budgets import InMemoryLedger, SqliteLedger
from leastward.caveats import caveats as cv
from leastward.mcp_server.mcp_server import ServerAuthorization, get_verified_token
from leastward.resource_server import resource_server as rs
from leastward.resource_server.resource_server import TrustedIssuer
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types.jsonrpc import INTERNAL_ERROR
from starlette.testclient import TestClient

PROTOCOL_VERSION = "2026-07-28"
RESOURCE_URI = "https://orders.example/mcp"
AUTHORIZATION_SERVER = "https://issuer.example"
METADATA_URL = "https://orders.example/.well-known/oauth-protected-resource/mcp"
QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders",
                             constraints=[cv.AtMost(path=["amount"], max=100, required=False)])
DELETE_POLICY = cv.ToolPolicy(server="orders", tool="delete_orders",
                              constraints=[cv.Equals(path=["customer"], value="alice")])
WHOAMI_POLICY = cv.ToolPolicy(server="orders", tool="whoami", constraints=[])
_NO_REBINDING_PROTECTION = TransportSecuritySettings(enable_dns_rebinding_protection=False)


def make_server(authorization, protect=True):
    """Return an MCPServer `orders` protected by authorization."""
    mcp = MCPServer("orders", token_verifier=authorization.token_verifier,
                    auth=authorization.auth_settings)

    @mcp.tool()
    def query_orders(customer: str, amount: float = 0) -> str:
        return f"orders of {customer} up to {amount}"

    @mcp.tool()
    def delete_orders(customer: str) -> str:
        return f"deleted orders of {customer}"

    @mcp.tool()
    def whoami() -> str:
        return str(get_verified_token().user)

    @mcp.prompt()
    def summary() -> str:
        return "Summarize the orders."

    if protect:
        authorization.protect(mcp)
    return mcp


@pytest.fixture(scope="module")
def issuer_key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def other_key_pair():
    return KeyPair()


def get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair):
    return {
        1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"}),
                         catalog=True),
        2: TrustedIssuer("other", 2, other_key_pair.public_key, frozenset({"billing"})),
    }


@pytest.fixture
def audit_event_list():
    return []


@pytest.fixture
def authorization(issuer_key_pair, other_key_pair, audit_event_list):
    return ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER,
                               get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair),
                               audit_sink=audit_event_list.append)


@pytest.fixture
def server(authorization):
    return make_server(authorization)


@pytest.fixture
def client(server):
    app = server.streamable_http_app(transport_security=_NO_REBINDING_PROTECTION)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def schema_by_tool_dict(server):
    return {("orders", tool.name): tool.input_schema
            for tool in anyio.run(server.list_tools)}


@pytest.fixture
def make_token(issuer_key_pair, schema_by_tool_dict):
    """Return a builder of base64 tokens granting tool policies."""
    def make(tool_policy_list, key_pair=None, root_key_id=1, expires_at=None, user=None,
             resource=None, caveat_policy_list=None):
        builder = cv.compile_grant_block(tool_policy_list, schema_by_tool_dict,
                                         expires_at=expires_at, user=user)
        if resource is not None:
            builder.add_check(Check("check if mcp:resource({resource})",
                                    {"resource": resource}))
        builder.set_root_key_id(root_key_id)
        token = builder.build((key_pair or issuer_key_pair).private_key)
        if caveat_policy_list is not None:
            token = token.append(cv.compile_caveat_block(caveat_policy_list,
                                                         schema_by_tool_dict))
        return token.to_base64()
    return make


def mcp_post(client, method, params_dict, token, protocol_version=PROTOCOL_VERSION):
    """Send one MCP request and return the HTTP response."""
    request_dict = {
        "jsonrpc": "2.0", "id": 1, "method": method,
        "params": {**params_dict, "_meta": {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
        "Mcp-Method": method,
    }
    if isinstance(params_dict.get("name"), str):
        headers["Mcp-Name"] = params_dict["name"]
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return client.post("/mcp", content=json.dumps(request_dict), headers=headers)


def read_message(response):
    """Return the JSON-RPC response carried by a JSON or SSE HTTP body."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data_list = [line[len("data:"):].strip() for line in response.text.splitlines()
                     if line.startswith("data:")]
        return next(message for message in map(json.loads, data_list) if "id" in message)
    return response.json()


def call_tool(client, token, name, arguments_dict):
    """Send tools/call and return the JSON-RPC response."""
    return read_message(mcp_post(client, "tools/call",
                                 {"name": name, "arguments": arguments_dict}, token))


def list_tool_names(client, token):
    """Send tools/list and return the listed tool names."""
    message = read_message(mcp_post(client, "tools/list", {}, token))
    return {tool["name"] for tool in message["result"]["tools"]}


def test_protected_resource_metadata_names_the_issuer(client):
    response = client.get("/.well-known/oauth-protected-resource/mcp")

    assert response.status_code == 200
    assert response.json()["resource"] == RESOURCE_URI
    assert response.json()["authorization_servers"] == [AUTHORIZATION_SERVER]


def test_missing_token_is_401_with_metadata(client):
    response = mcp_post(client, "tools/list", {}, None)

    assert response.status_code == 401
    assert f'resource_metadata="{METADATA_URL}"' in response.headers["www-authenticate"]


def _make_outdated_token(issuer_key_pair):
    """Return a token compiled by compiler 1, before schema bindings."""
    builder = BiscuitBuilder('right("orders", "query_orders"); lw:compiler(1);')
    builder.set_root_key_id(1)
    return builder.build(issuer_key_pair.private_key).to_base64()


@pytest.mark.parametrize("token_kind", ["garbage", "untrusted", "expired", "unknown key",
                                        "outdated compiler"])
def test_rejected_token_is_401(client, make_token, issuer_key_pair, other_key_pair,
                               token_kind):
    token = {
        "garbage": lambda: "not-a-token",
        "untrusted": lambda: make_token([QUERY_POLICY], key_pair=other_key_pair,
                                        root_key_id=2),
        "expired": lambda: make_token([QUERY_POLICY],
                                      expires_at=datetime.now(tz=UTC) - timedelta(minutes=1)),
        "unknown key": lambda: make_token([QUERY_POLICY], root_key_id=9),
        "outdated compiler": lambda: _make_outdated_token(issuer_key_pair),
    }[token_kind]()
    response = mcp_post(client, "tools/list", {}, token)

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert f'resource_metadata="{METADATA_URL}"' in response.headers["www-authenticate"]


def test_tokens_rejected_until_protect(issuer_key_pair):
    # its own ServerAuthorization: the `server` fixture protects the shared one
    authorization = ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
        1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"})),
    })
    mcp = make_server(authorization, protect=False)
    builder = BiscuitBuilder('right("orders", "whoami");')
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()
    app = mcp.streamable_http_app(transport_security=_NO_REBINDING_PROTECTION)
    with TestClient(app) as test_client:
        assert mcp_post(test_client, "tools/list", {}, token).status_code == 401


@pytest.fixture
def verification_list(monkeypatch):
    """Record every call of the core's verification."""
    call_list = []
    verify = _core.rs_verify_token

    def counting(*argument_list):
        call_list.append(argument_list)
        return verify(*argument_list)

    monkeypatch.setattr(_core, "rs_verify_token", counting)
    return call_list


def test_token_is_verified_once_across_requests(client, make_token, verification_list):
    token = make_token([QUERY_POLICY])

    list_tool_names(client, token)
    call_tool(client, token, "query_orders", {"customer": "alice", "amount": 5})

    # the SDK's verifier and the middleware each verify every request
    assert len(verification_list) == 1


def test_token_cache_off_verifies_every_time(issuer_key_pair, other_key_pair, make_token,
                                             verification_list):
    authorization = ServerAuthorization(
        "orders", RESOURCE_URI, AUTHORIZATION_SERVER,
        get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair), token_cache=False)
    token = make_token([QUERY_POLICY])
    app = make_server(authorization).streamable_http_app(
        transport_security=_NO_REBINDING_PROTECTION)

    with TestClient(app) as test_client:
        list_tool_names(test_client, token)
        list_tool_names(test_client, token)

    assert authorization.token_cache is None
    assert len(verification_list) == 4


def test_token_cache_size_is_set(issuer_key_pair, other_key_pair):
    authorization = ServerAuthorization(
        "orders", RESOURCE_URI, AUTHORIZATION_SERVER,
        get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair), token_cache_size=1024)

    assert authorization.token_cache.max_size == 1024


@pytest.mark.parametrize("size", [0, -1, True, 1.5, "100"])
def test_invalid_token_cache_size_is_refused(issuer_key_pair, size):
    with pytest.raises(ValueError, match="token_cache_size"):
        ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
            1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"})),
        }, token_cache_size=size)


def test_token_past_block_limit_is_401(authorization, client, make_token, audit_event_list):
    authorization.token_max_blocks = 1
    response = mcp_post(client, "tools/list", {},
                        make_token([QUERY_POLICY], caveat_policy_list=[QUERY_POLICY]))

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    (event,) = audit_event_list
    assert (event["event"], event["class"]) == ("token_rejected", "too_costly")
    assert "token" not in event


@pytest.mark.parametrize("max_blocks", [0, -1, True, 1.5, "8"])
def test_invalid_token_max_blocks_is_refused(issuer_key_pair, max_blocks):
    with pytest.raises(ValueError, match="max_blocks"):
        ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
            1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"})),
        }, token_max_blocks=max_blocks)


def test_new_issuers_empty_the_token_cache(authorization, client, make_token):
    token = make_token([QUERY_POLICY])
    list_tool_names(client, token)
    assert len(authorization.token_cache) == 1

    authorization.issuer_by_key_id_dict = {}

    assert len(authorization.token_cache) == 0
    assert mcp_post(client, "tools/list", {}, token).status_code == 401


def test_issuers_are_copied(issuer_key_pair, other_key_pair, make_token):
    issuer_by_key_id_dict = get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair)
    authorization = ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER,
                                        issuer_by_key_id_dict)
    token = make_token([QUERY_POLICY])

    # a change in place does not reach the server's copy
    issuer_by_key_id_dict.clear()

    assert authorization.verify(token).issuer.name == "issuer"
    assert len(authorization.issuer_by_key_id_dict) == 2


def test_protect_twice_is_an_error(authorization, server):
    with pytest.raises(RuntimeError):
        authorization.protect(server)


@pytest.mark.parametrize("max_length", [0, -1, True, 1.5, "600"])
def test_invalid_listing_description_length_is_refused(issuer_key_pair, max_length):
    with pytest.raises(ValueError, match="listing_constraint_description_max_length"):
        ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
            1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"})),
        }, listing_constraint_description_max_length=max_length)


def test_discover_shows_tools_only(client, make_token):
    message = read_message(mcp_post(client, "server/discover", {}, make_token([QUERY_POLICY])))

    assert message["result"]["capabilities"] == {"tools": {}}
    assert message["result"]["supportedVersions"] == [PROTOCOL_VERSION]


def test_tools_list_shows_granted_tools(client, make_token):
    message = read_message(mcp_post(client, "tools/list", {}, make_token([QUERY_POLICY])))

    assert [tool["name"] for tool in message["result"]["tools"]] == ["query_orders"]
    assert message["result"]["cacheScope"] == "private"


def test_tools_list_drops_tools_removed_by_caveat_block(client, make_token):
    token = make_token([QUERY_POLICY, DELETE_POLICY], caveat_policy_list=[DELETE_POLICY])

    assert list_tool_names(client, token) == {"delete_orders"}


def test_token_for_another_endpoint_is_401(client, make_token):
    assert list_tool_names(client, make_token([QUERY_POLICY],
                                              resource=RESOURCE_URI)) == {"query_orders"}
    token = make_token([QUERY_POLICY], resource="https://other.example/mcp")

    assert mcp_post(client, "tools/list", {}, token).status_code == 401


def test_catalog_token_lists_all_tools(client, issuer_key_pair):
    builder = BiscuitBuilder('catalog("orders");')
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()

    assert list_tool_names(client, token) == {"query_orders", "delete_orders", "whoami"}
    # a catalog grants no call
    assert call_tool(client, token, "whoami", {})["error"]["code"] == -32602


def test_compressed_token_lists_and_calls(client, make_token, issuer_key_pair):
    token = compression.compress_token(Biscuit.from_base64(make_token([QUERY_POLICY]),
                                                           issuer_key_pair.public_key))

    message = read_message(mcp_post(client, "tools/list", {}, token))
    assert [tool["name"] for tool in message["result"]["tools"]] == ["query_orders"]
    message = call_tool(client, token, "query_orders", {"customer": "alice", "amount": 50})
    assert message["result"]["isError"] is False
    assert mcp_post(client, "tools/list", {}, "leastward-deflate-3." + token.partition(".")[2]
                    ).status_code == 401


def test_allowed_call_runs_the_tool(client, make_token):
    message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                        {"customer": "alice", "amount": 50})

    assert message["result"]["isError"] is False
    assert message["result"]["content"][0]["text"] == "orders of alice up to 50.0"


def test_denied_call_is_a_tool_error(client, make_token):
    message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                        {"customer": "alice", "amount": 500})

    assert message["result"]["isError"] is True
    assert message["result"]["content"][0]["text"].startswith("call denied by token")


def test_caveat_block_narrows_calls(client, make_token):
    caveat_policy = cv.ToolPolicy(server="orders", tool="delete_orders",
                                  constraints=[cv.Equals(path=["customer"], value="bob")])
    token = make_token([cv.ToolPolicy(server="orders", tool="delete_orders", constraints=[])],
                       caveat_policy_list=[caveat_policy])

    assert call_tool(client, token, "delete_orders",
                     {"customer": "bob"})["result"]["isError"] is False
    assert call_tool(client, token, "delete_orders",
                     {"customer": "alice"})["result"]["isError"] is True


def test_schema_drift_hides_the_tool_and_names_the_cause(client, issuer_key_pair,
                                                        schema_by_tool_dict):
    old_schema_dict = {**schema_by_tool_dict[("orders", "query_orders")]}
    old_schema_dict["properties"] = {**old_schema_dict["properties"],
                                     "amount": {"type": "integer"}}
    builder = cv.compile_grant_block([QUERY_POLICY, DELETE_POLICY], {
        **schema_by_tool_dict, ("orders", "query_orders"): old_schema_dict})
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()

    assert list_tool_names(client, token) == {"delete_orders"}
    message = call_tool(client, token, "query_orders", {"customer": "alice", "amount": 5})
    assert message["result"]["isError"] is True
    assert message["result"]["content"][0]["text"] == (
        'call denied by token: issuer grant: the schema of the tool "query_orders" changed '
        "since the token was issued; get a new token")
    assert call_tool(client, token, "delete_orders",
                     {"customer": "alice"})["result"]["isError"] is False


def test_invalid_arguments_are_a_tool_error(client, make_token):
    message = call_tool(client, make_token([QUERY_POLICY]), "query_orders",
                        {"customer": "alice", "amount": "lots"})

    assert message["result"]["isError"] is True
    assert message["result"]["content"][0]["text"].startswith("invalid arguments")


@pytest.mark.parametrize("tool_name", ["delete_orders", "no_such_tool"])
def test_unlisted_tool_is_unknown(client, make_token, tool_name):
    message = call_tool(client, make_token([QUERY_POLICY]), tool_name, {"customer": "alice"})

    assert message["error"]["code"] == -32602
    assert message["error"]["message"] == f"Unknown tool: {tool_name}"


def test_handler_gets_the_token_user(client, make_token):
    message = call_tool(client, make_token([WHOAMI_POLICY], user="alice"), "whoami", {})

    assert message["result"]["content"][0]["text"] == "alice"


def test_non_tool_methods_are_refused(client, make_token):
    message = read_message(mcp_post(client, "prompts/list", {}, make_token([QUERY_POLICY])))

    assert message["error"]["code"] == -32601


def test_older_revision_is_refused(client, make_token):
    request_dict = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "old-client", "version": "1.0"},
    }}
    response = client.post("/mcp", content=json.dumps(request_dict), headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {make_token([QUERY_POLICY])}",
    })

    assert read_message(response)["error"]["code"] == -32022


def test_denied_call_explains_itself(client, make_token):
    message = read_message(mcp_post(client, "tools/call", {
        "name": "query_orders", "arguments": {"customer": "alice", "amount": 500}},
        make_token([QUERY_POLICY])))
    assert message["result"]["isError"] is True
    assert message["result"]["content"][0]["text"] == (
        "call denied by token: issuer grant: `amount` = 500 is not at most 100")


def test_authorizer_max_time_is_used(issuer_key_pair, other_key_pair, make_token):
    authorization = ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
        1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"})),
    }, authorizer_max_time=timedelta(microseconds=1))
    app = make_server(authorization).streamable_http_app(
        transport_security=_NO_REBINDING_PROTECTION)
    with TestClient(app) as test_client:
        message = read_message(mcp_post(test_client, "tools/list", {},
                                        make_token([QUERY_POLICY])))
        assert message["error"] == {"code": INTERNAL_ERROR, "message": rs.LIMIT_REASON}
        message = call_tool(test_client, make_token([QUERY_POLICY]), "query_orders",
                            {"customer": "alice"})
        assert message["error"] == {"code": INTERNAL_ERROR, "message": rs.LIMIT_REASON}


# audit events

def test_call_emits_call_decided(client, make_token, audit_event_list):
    call_tool(client, make_token([QUERY_POLICY], user="alice"), "query_orders",
              {"customer": "alice", "amount": 500})

    (event,) = [event for event in audit_event_list if event["event"] == "call_decided"]
    assert event["emitter"] == {"kind": "server", "name": RESOURCE_URI, "profile": audit.PROFILE_VERSION}
    assert event["token"]["user"] == "alice"
    assert (event["decision"], event["cause"]) == ("deny", "checks")
    assert event["failed_checks"][0]["type"] == "at_most"
    assert "arguments" not in event["call"]


def test_listing_emits_listing_served(client, make_token, audit_event_list):
    list_tool_names(client, make_token([QUERY_POLICY, WHOAMI_POLICY]))

    (event,) = [event for event in audit_event_list if event["event"] == "listing_served"]
    assert event["tools"] == ["query_orders", "whoami"]
    assert event["server"] == "orders"


def test_rejected_token_emits_token_rejected(client, make_token, audit_event_list):
    mcp_post(client, "tools/list", {},
             make_token([QUERY_POLICY], expires_at=datetime.now(UTC) - timedelta(minutes=1)))

    (event,) = audit_event_list
    assert (event["event"], event["class"]) == ("token_rejected", "expired")
    assert event["token"]["issuer_key_id"] == 1


def test_invalid_params_emit_request_rejected(client, make_token, audit_event_list):
    mcp_post(client, "tools/call", {"name": "query_orders", "arguments": None},
             make_token([QUERY_POLICY]))

    (event,) = [event for event in audit_event_list if event["event"] == "request_rejected"]
    assert (event["class"], event["method"]) == ("invalid_params", "tools/call")


def test_arguments_are_copied_on_opt_in(issuer_key_pair, other_key_pair, make_token):
    event_list = []
    authorization = ServerAuthorization(
        "orders", RESOURCE_URI, AUTHORIZATION_SERVER,
        get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair),
        audit_sink=event_list.append, audit_arguments=True)
    app = make_server(authorization).streamable_http_app(
        transport_security=_NO_REBINDING_PROTECTION)
    with TestClient(app) as test_client:
        call_tool(test_client, make_token([QUERY_POLICY]), "query_orders", {"customer": "bob"})

    (event,) = event_list
    assert event["call"]["arguments"] == {"customer": "bob"}


def test_failing_sink_refuses_the_call_when_fail_closed(issuer_key_pair, other_key_pair,
                                                        make_token):
    def fail(_event):
        raise RuntimeError("collector down")

    authorization = ServerAuthorization(
        "orders", RESOURCE_URI, AUTHORIZATION_SERVER,
        get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair), audit_sink=fail,
        audit_fail_closed=True)
    app = make_server(authorization).streamable_http_app(
        transport_security=_NO_REBINDING_PROTECTION)
    with TestClient(app) as test_client:
        message = call_tool(test_client, make_token([QUERY_POLICY]), "query_orders",
                            {"customer": "bob"})

    assert message["error"]["code"] == -32603


# budgets

MAX_TWO_CALLS_POLICY = cv.ToolPolicy(server="orders", tool="query_orders",
                                     constraints=[cv.MaxCalls(max=2)])


def start_budgeted(issuer_key_pair, other_key_pair, audit_event_list, **kwargs):
    """Return a test client of a server built with ServerAuthorization's kwargs."""
    authorization = ServerAuthorization(
        "orders", RESOURCE_URI, AUTHORIZATION_SERVER,
        get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair),
        audit_sink=audit_event_list.append, **kwargs)
    app = make_server(authorization).streamable_http_app(
        transport_security=_NO_REBINDING_PROTECTION)
    return TestClient(app)


def get_text(message):
    return message["result"]["content"][0]["text"]


def test_max_calls_refuses_the_call_past_its_limit(issuer_key_pair, other_key_pair,
                                                     make_token, audit_event_list):
    token = make_token([MAX_TWO_CALLS_POLICY])
    with start_budgeted(issuer_key_pair, other_key_pair, audit_event_list,
                        ledger=InMemoryLedger()) as test_client:
        message_list = [call_tool(test_client, token, "query_orders", {"customer": "alice"})
                        for _ in range(3)]

    assert [message["result"]["isError"] for message in message_list] == [False, False, True]
    assert "budget exhausted: at most 2 calls of this tool, 2 made" in get_text(message_list[2])
    assert [(event["decision"], event.get("cause")) for event in audit_event_list
            if event["event"] == "call_decided"] == [
        ("allow", None), ("allow", None), ("deny", "budget")]


def test_without_a_ledger_a_budgeted_tool_is_listed_but_refused(client, make_token):
    token = make_token([MAX_TWO_CALLS_POLICY])

    message = call_tool(client, token, "query_orders", {"customer": "alice"})

    assert list_tool_names(client, token) == {"query_orders"}
    assert message["result"]["isError"] is True
    assert "this server keeps no budget ledger" in get_text(message)


def test_a_locked_sqlite_ledger_is_unavailable(issuer_key_pair, other_key_pair, make_token,
                                               audit_event_list, tmp_path):
    path = tmp_path / "budgets.sqlite3"
    ledger = SqliteLedger(path, timeout=0.05)
    with start_budgeted(issuer_key_pair, other_key_pair, audit_event_list,
                        ledger=ledger) as test_client:
        locker = sqlite3.connect(path, isolation_level=None)
        locker.execute("BEGIN IMMEDIATE")
        try:
            message = call_tool(test_client, make_token([MAX_TWO_CALLS_POLICY]),
                                "query_orders", {"customer": "alice"})
        finally:
            locker.execute("ROLLBACK")
            locker.close()

    assert message["result"]["isError"] is True
    assert get_text(message).startswith("this server cannot count the token's budgets")
    assert audit_event_list[-1]["cause"] == "ledger_unavailable"


class CleanupRecordingLedger(InMemoryLedger):
    """An `InMemoryLedger` that records the thread of each `delete_expired`."""

    def __init__(self):
        super().__init__()
        self.thread_list = []
        self.called = threading.Event()

    def delete_expired(self, now):
        self.thread_list.append(threading.current_thread())
        self.called.set()
        return super().delete_expired(now)


def test_expired_entries_are_deleted_in_a_thread_once_the_interval_passed(
        issuer_key_pair, other_key_pair, make_token, audit_event_list):
    ledger = CleanupRecordingLedger()
    with start_budgeted(issuer_key_pair, other_key_pair, audit_event_list, ledger=ledger,
                        ledger_cleanup_interval=timedelta(microseconds=1)) as test_client:
        constructed_at = time.monotonic()
        while time.monotonic() <= constructed_at:
            time.sleep(0.001)

        call_tool(test_client, make_token([QUERY_POLICY]), "query_orders",
                  {"customer": "alice"})
        assert ledger.called.wait(5)

    assert ledger.thread_list[0] is not threading.main_thread()


def test_expired_entries_wait_for_the_interval(issuer_key_pair, other_key_pair, make_token,
                                               audit_event_list):
    ledger = CleanupRecordingLedger()
    with start_budgeted(issuer_key_pair, other_key_pair, audit_event_list,
                        ledger=ledger) as test_client:
        call_tool(test_client, make_token([QUERY_POLICY]), "query_orders",
                  {"customer": "alice"})

    assert ledger.thread_list == []


def test_a_ledger_without_delete_expired_is_left_alone(issuer_key_pair, other_key_pair,
                                                       make_token, audit_event_list):
    class Ledger:
        def __init__(self):
            self.ledger = InMemoryLedger()

        def try_spend(self, entry_list):
            return self.ledger.try_spend(entry_list)

    with start_budgeted(issuer_key_pair, other_key_pair, audit_event_list, ledger=Ledger(),
                        ledger_cleanup_interval=timedelta(microseconds=1)) as test_client:
        message = call_tool(test_client, make_token([MAX_TWO_CALLS_POLICY]), "query_orders",
                            {"customer": "alice"})

    assert message["result"]["isError"] is False


@pytest.mark.parametrize("interval", [timedelta(0), timedelta(seconds=-1), 60])
def test_invalid_ledger_cleanup_interval(issuer_key_pair, other_key_pair, interval):
    with pytest.raises(ValueError, match="ledger_cleanup_interval"):
        ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER,
                            get_issuer_by_key_id_dict(issuer_key_pair, other_key_pair),
                            ledger_cleanup_interval=interval)
