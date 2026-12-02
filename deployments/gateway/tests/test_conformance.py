"""
Intention:
    Conformance of the two deployment shapes of Leastward: the same requests
    and tokens sent to the gateway (fronting an MCP (Model Context Protocol)
    server) and to the same server in embedded mode
    (`leastward.mcp_server.ServerAuthorization`) must get the same answers:
    status codes, error codes, listed tools, refusal reasons, expiry,
    audience and catalog tokens, decisions and refusal texts of the typed
    string constraints, and the constraint-aware listing (description
    suffix and schema keywords, none for catalog tokens, calls still
    decided by the token). A token that works through one works through
    the other.

Implementation details:
    - lives with the gateway's tests because the gateway depends on the
      framework: only here can both targets be built.
    - the `target` fixture is parametrized: `gateway` is the `gateway`
      fixture of `conftest.py` (server `orders`); `embedded` is the
      upstream server's tools (without the two broken-schema tools, which
      the gateway drops from its catalog) in an `MCPServer` protected by
      `ServerAuthorization`, served at the same path (`/orders/mcp`) and
      with the same resource URI and metadata URL as the gateway's
      `orders`, trusting the same issuers.
    - known differences, not checked here: the 401's `error_description`
      (the gateway gives the reason; the SDK says "Authentication
      required") and its error code without `Authorization` header (the
      SDK sends `invalid_token`); a token expiring between verification and
      a call (gateway: 401; embedded: refusal).

Usage tips:
    uv run pytest tests/test_conformance.py
"""

from datetime import UTC, datetime, timedelta

import pytest
from leastward.biscuit import BiscuitBuilder
from leastward.caveats import caveats as cv
from leastward.mcp_server.mcp_server import ServerAuthorization
from leastward.resource_server.listing import DESCRIPTION_HEADER
from leastward.resource_server.resource_server import TrustedIssuer
from conftest import (
    AUTHORIZATION_SERVER,
    PROTOCOL_VERSION,
    PUBLIC_BASE_URL,
    make_upstream_server,
    mcp_post,
    read_message,
)
from mcp.server.transport_security import TransportSecuritySettings
from starlette.testclient import TestClient

RESOURCE_URI = f"{PUBLIC_BASE_URL}/orders/mcp"
METADATA_URL = f"{PUBLIC_BASE_URL}/.well-known/oauth-protected-resource/orders/mcp"
QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders", constraints=[cv.AtMost(path=["amount"], max=100,
                                                                 required=False)])
DELETE_POLICY = cv.ToolPolicy(server="orders", tool="delete_orders", constraints=[cv.Equals(path=["customer"], value="alice")])


@pytest.fixture
def embedded(issuer_key_pair, other_key_pair):
    authorization = ServerAuthorization("orders", RESOURCE_URI, AUTHORIZATION_SERVER, {
        1: TrustedIssuer("issuer", 1, issuer_key_pair.public_key,
                         frozenset({"orders", "billing"}), catalog=True),
        2: TrustedIssuer("other", 2, other_key_pair.public_key, frozenset({"billing"})),
    })
    server = make_upstream_server(with_broken_tools=False, server_kwargs={
        "token_verifier": authorization.token_verifier, "auth": authorization.auth_settings})
    authorization.protect(server)
    app = server.streamable_http_app(
        streamable_http_path="/orders/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
    with TestClient(app) as client:
        yield client


@pytest.fixture(params=["gateway", "embedded"])
def target(request):
    return request.getfixturevalue(request.param)


def _list_tool_names(client, token):
    message = read_message(mcp_post(client, "tools/list", {}, token))
    return {tool["name"] for tool in message["result"]["tools"]}


def _get_tool(client, token, name):
    tool_list = read_message(mcp_post(client, "tools/list", {}, token))["result"]["tools"]
    return next(tool for tool in tool_list if tool["name"] == name)


def _call(client, token, name, arguments_dict):
    return mcp_post(client, "tools/call", {"name": name, "arguments": arguments_dict}, token)


def _past():
    return datetime.now(tz=UTC) - timedelta(minutes=1)


def test_metadata_names_the_issuer(target):
    response = target.get("/.well-known/oauth-protected-resource/orders/mcp")

    assert response.status_code == 200
    assert response.json()["resource"] == RESOURCE_URI
    assert response.json()["authorization_servers"] == [AUTHORIZATION_SERVER]


def test_missing_token_is_401(target):
    response = mcp_post(target, "tools/list", {}, None)

    assert response.status_code == 401
    assert f'resource_metadata="{METADATA_URL}"' in response.headers["www-authenticate"]


@pytest.mark.parametrize("token_kind", ["garbage", "untrusted issuer", "expired",
                                        "expired caveat block"])
def test_rejected_token_is_401(target, make_token, other_key_pair, token_kind):
    token = {
        "garbage": lambda: "not-a-token",
        "untrusted issuer": lambda: make_token([QUERY_POLICY], key_pair=other_key_pair,
                                               root_key_id=2),
        "expired": lambda: make_token([QUERY_POLICY], expires_at=_past()),
        "expired caveat block": lambda: make_token([QUERY_POLICY],
                                                   caveat_policy_list=[QUERY_POLICY],
                                                   caveat_expires_at=_past()),
    }[token_kind]()
    response = mcp_post(target, "tools/call",
                        {"name": "query_orders", "arguments": {"customer": "alice"}}, token)

    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["www-authenticate"]
    assert f'resource_metadata="{METADATA_URL}"' in response.headers["www-authenticate"]


def test_discover_shows_tools_only(target, make_token):
    result = read_message(mcp_post(target, "server/discover", {},
                                   make_token([QUERY_POLICY])))["result"]

    assert result["capabilities"] == {"tools": {}}
    assert result["supportedVersions"] == [PROTOCOL_VERSION]


def test_tools_list_shows_listed_tools(target, make_token):
    response = mcp_post(target, "tools/list", {}, make_token([QUERY_POLICY, DELETE_POLICY],
                                                             caveat_policy_list=[DELETE_POLICY]))
    result = read_message(response)["result"]

    assert [tool["name"] for tool in result["tools"]] == ["delete_orders"]
    assert result["cacheScope"] == "private"


def test_tools_list_shows_the_token_constraints(target, make_token):
    token = make_token([QUERY_POLICY, DELETE_POLICY])
    tool_by_name_dict = {tool["name"]: tool for tool in
                         read_message(mcp_post(target, "tools/list", {}, token))["result"]["tools"]}

    query_tool = tool_by_name_dict["query_orders"]
    assert query_tool["description"] == (
        "Query the orders of a customer.\n\n"
        f"{DESCRIPTION_HEADER}\n- `amount`: at most 100 (when present)")
    assert query_tool["inputSchema"]["properties"]["amount"]["maximum"] == 100
    delete_tool = tool_by_name_dict["delete_orders"]
    assert delete_tool["inputSchema"]["properties"]["customer"]["const"] == "alice"
    assert delete_tool["inputSchema"]["required"] == ["customer"]


def test_annotated_listing_is_the_same(gateway, embedded, make_token):
    token = make_token([QUERY_POLICY, DELETE_POLICY, EMAIL_POLICY],
                       caveat_policy_list=[DELETE_POLICY])
    listing_list = []
    for client in (gateway, embedded):
        tool_list = read_message(mcp_post(client, "tools/list", {}, token))["result"]["tools"]
        listing_list.append({tool["name"]: (tool["description"], tool["inputSchema"])
                             for tool in tool_list})

    assert listing_list[0] == listing_list[1]


def test_catalog_listing_is_not_annotated(target, issuer_key_pair, make_token):
    builder = BiscuitBuilder('catalog("orders");')
    builder.set_root_key_id(1)
    catalog_token = builder.build(issuer_key_pair.private_key).to_base64()
    granted_token = make_token([QUERY_POLICY])
    catalog_tool = _get_tool(target, catalog_token, "query_orders")

    assert DESCRIPTION_HEADER not in catalog_tool["description"]
    assert "maximum" not in catalog_tool["inputSchema"]["properties"]["amount"]
    assert DESCRIPTION_HEADER in _get_tool(target, granted_token, "query_orders")["description"]


def test_calls_are_checked_against_the_server_schema(target, make_token):
    # the listed `maximum` informs the model; the token's check decides
    result = read_message(_call(target, make_token([QUERY_POLICY]), "query_orders",
                                {"customer": "alice", "amount": 150}))["result"]

    assert result["isError"] is True
    assert "`amount` = 150 is not at most 100" in result["content"][0]["text"]


def test_audience(target, make_token):
    assert _list_tool_names(target, make_token([QUERY_POLICY],
                                               resource=RESOURCE_URI)) == {"query_orders"}

    # a token for another endpoint is a token error, so the client gets a new one
    token = make_token([QUERY_POLICY], resource=f"{PUBLIC_BASE_URL}/billing/mcp")
    assert mcp_post(target, "tools/list", {}, token).status_code == 401
    assert _call(target, token, "query_orders", {"customer": "alice"}).status_code == 401


def test_catalog_token_lists_every_tool_but_grants_no_call(target, issuer_key_pair):
    builder = BiscuitBuilder('catalog("orders");')
    builder.set_root_key_id(1)
    token = builder.build(issuer_key_pair.private_key).to_base64()

    assert _list_tool_names(target, token) == {"query_orders", "delete_orders", "count_orders"}
    assert read_message(_call(target, token, "query_orders",
                              {"customer": "alice"}))["error"]["code"] == -32602


def test_allowed_call(target, make_token):
    response = _call(target, make_token([QUERY_POLICY]), "query_orders",
                     {"customer": "alice", "amount": 50})
    result = read_message(response)["result"]

    assert response.status_code == 200
    assert result["isError"] is False
    assert result["content"][0]["text"] == "orders of alice up to 50.0"


def test_denied_call(target, make_token):
    result = read_message(_call(target, make_token([QUERY_POLICY, DELETE_POLICY]),
                                "delete_orders", {"customer": "bob"}))["result"]

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("call denied by token: ")


def test_caveat_block_narrows_calls(target, make_token):
    caveat_policy = cv.ToolPolicy(server="orders", tool="query_orders",
                                  constraints=[cv.AtMost(path=["amount"], max=20, required=False)])
    token = make_token([QUERY_POLICY], caveat_policy_list=[caveat_policy])

    assert read_message(_call(target, token, "query_orders",
                              {"customer": "alice", "amount": 20}))["result"]["isError"] is False
    assert read_message(_call(target, token, "query_orders",
                              {"customer": "alice", "amount": 50}))["result"]["isError"] is True


EMAIL_POLICY = cv.ToolPolicy(server="orders", tool="query_orders",
                            constraints=[cv.EmailInDomain(path=["customer"], domains=["foo.com"])])


@pytest.mark.parametrize(("customer", "expected_error"), [
    ("alice@foo.com", False),
    ("ALICE@FOO.COM", False),
    ("alice@evil.com", True),
    ("alice@foo.com, bob@evil.com", True),
    ("Alice <alice@foo.com>", True),
])
def test_typed_constraint_decisions(target, make_token, customer, expected_error):
    result = read_message(_call(target, make_token([EMAIL_POLICY]), "query_orders",
                                {"customer": customer}))["result"]
    assert result["isError"] is expected_error


def test_typed_constraint_refusal_is_the_same(gateway, embedded, make_token):
    token = make_token([EMAIL_POLICY])
    text_list = [read_message(_call(client, token, "query_orders",
                                    {"customer": "alice@evil.com"}))["result"]["content"][0]
                 ["text"] for client in (gateway, embedded)]
    assert text_list[0] == text_list[1]
    assert text_list[0] == (
        'call denied by token: issuer grant: `customer` = "alice@evil.com" is not one bare '
        "email address in foo.com; send one bare address per item or argument, "
        "e.g. name@foo.com")


def test_invalid_arguments(target, make_token):
    result = read_message(_call(target, make_token([QUERY_POLICY]), "query_orders",
                                {"customer": "alice", "amount": "lots"}))["result"]

    assert result["isError"] is True
    assert result["content"][0]["text"].startswith("invalid arguments: ")


@pytest.mark.parametrize("tool_name", ["delete_orders", "no_such_tool"])
def test_unlisted_tool_is_unknown(target, make_token, tool_name):
    response = _call(target, make_token([QUERY_POLICY]), tool_name, {"customer": "alice"})
    error_dict = read_message(response)["error"]

    assert response.status_code == 400
    assert error_dict["code"] == -32602
    assert error_dict["message"] == f"Unknown tool: {tool_name}"


def test_non_tool_method_is_refused(target, make_token):
    response = mcp_post(target, "resources/list", {}, make_token([QUERY_POLICY]))

    assert response.status_code == 404
    assert read_message(response)["error"]["code"] == -32601
