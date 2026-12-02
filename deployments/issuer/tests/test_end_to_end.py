"""
Intention:
    End-to-end test of the issuer with a live gateway and a live upstream
    MCP (Model Context Protocol) server: the issuer reads the server's tools
    through the gateway with its internal catalog tokens, a fake MCP client
    obtains a token through the authorization flow (fake IdP login, consent
    API), and the gateway enforces it: only the approved tools are listed,
    calls within the approved constraints reach the upstream server, others
    are refused, and the token does not work on another server of the
    gateway. The same flow with an embedded server (resource server without
    gateway, `leastward.mcp_server`): the issuer reads its tools from it
    directly with a catalog token, and the server enforces the token.

Implementation details:
    - the upstream server and its helpers come from the gateway's
      `tests/conftest.py`, loaded under the module name
      `gateway_test_support` (the name `conftest` is taken): tools
      `query_orders(customer, amount)`, `delete_orders(customer)`,
      `count_orders(region)`, two broken tools the gateway drops; it
      requires the gateway's bearer token `UPSTREAM_SECRET`.
    - the gateway (dev dependency `leastward-gateway`, editable) runs under
      uvicorn in a thread, on a socket bound first so its
      `public_base_url` is its real URL. It trusts the issuer's key
      (root key id 1) with `catalog: true` for servers `orders` and
      `billing`, both in front of the same upstream.
    - the issuer reads tools from the gateway only (no tools file); the
      upstream and gateway run once per module.
    - the embedded server is the same upstream server (without the broken
      tools) protected by `ServerAuthorization` as server `shop`, trusting
      the issuer's key with catalog access; it runs under uvicorn on a
      socket bound first, its resource URI being its real `/mcp` URL. The
      issuer's config lists it in `resource_servers` next to the gateway.

Usage tips:
    uv run pytest tests/test_end_to_end.py -v
"""

import importlib.util
import json
from pathlib import Path

import httpx
import pytest
from leastward.mcp_server.mcp_server import ServerAuthorization
from leastward.resource_server.resource_server import TrustedIssuer
from leastward_gateway.app import create_app as create_gateway_app
from leastward_gateway.config_loader import load_config as load_gateway_config
from leastward_issuer.app import create_app
from leastward_issuer.config_loader import load_config
from conftest import (
    ISSUER_URL,
    get_query_dict,
    log_in,
    make_pkce_pair,
    start_authorization,
)
from fake_idp import ServerThread, bind_free_socket
from starlette.testclient import TestClient

_GATEWAY_CONFTEST = Path(__file__).resolve().parents[2] / "gateway" / "tests" / "conftest.py"
_spec = importlib.util.spec_from_file_location("gateway_test_support", _GATEWAY_CONFTEST)
gateway_test_support = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gateway_test_support)

_UPSTREAM_TOKEN_ENV = "LW_ISSUER_E2E_UPSTREAM_TOKEN"


@pytest.fixture(scope="module")
def gateway_url(tmp_path_factory, signing_key_pair):
    """Run the upstream server and the gateway; yield the gateway's URL."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setenv(_UPSTREAM_TOKEN_ENV, gateway_test_support.UPSTREAM_SECRET)
        upstream_app = gateway_test_support.make_upstream_server().streamable_http_app()
        upstream_thread = ServerThread(gateway_test_support.RequireBearer(upstream_app, []))
        upstream_thread.start()
        server_dict = {"url": f"{upstream_thread.base_url}/mcp",
                       "bearer_token_env": _UPSTREAM_TOKEN_ENV}
        sock, url = bind_free_socket()
        config_path = tmp_path_factory.mktemp("gateway") / "gateway.json"
        config_path.write_text(json.dumps({
            "public_base_url": url,
            "authorization_server": ISSUER_URL,
            "issuers": {"issuer": {"root_key_id": 1,
                                   "public_key": repr(signing_key_pair.public_key),
                                   "servers": ["orders", "billing"], "catalog": True}},
            "servers": {"orders": server_dict, "billing": server_dict},
        }))
        gateway_thread = ServerThread(create_gateway_app(load_gateway_config(config_path)), sock)
        gateway_thread.start()
        try:
            yield url
        finally:
            gateway_thread.stop()
            upstream_thread.stop()


@pytest.fixture(scope="module")
def embedded_url(signing_key_pair):
    """Run the upstream server's tools as embedded server `shop`; yield its URL."""
    sock, url = bind_free_socket()
    resource_uri = f"{url}/mcp"
    authorization = ServerAuthorization("shop", resource_uri, ISSUER_URL, {
        1: TrustedIssuer("issuer", 1, signing_key_pair.public_key, frozenset({"shop"}),
                         catalog=True)})
    server = gateway_test_support.make_upstream_server(with_broken_tools=False, server_kwargs={
        "token_verifier": authorization.token_verifier, "auth": authorization.auth_settings})
    authorization.protect(server)
    server_thread = ServerThread(server.streamable_http_app(), sock)
    server_thread.start()
    try:
        yield url
    finally:
        server_thread.stop()


@pytest.fixture
def issuer(config_dict, write_config, fake_idp, gateway_url, embedded_url):
    """The issuer, reading tools through the gateway and from the embedded server."""
    del config_dict["tools_file"]
    config_dict["gateway"] = {"public_base_url": gateway_url, "url": gateway_url}
    config_dict["resource_servers"] = {"shop": {"resource": f"{embedded_url}/mcp",
                                                "url": f"{embedded_url}/mcp"}}
    config_dict["idp"]["issuer"] = fake_idp.issuer
    with TestClient(create_app(load_config(write_config(config_dict))),
                    base_url=ISSUER_URL) as client:
        yield client


def get_token(issuer, resource_uri, policy_list, lifetime_seconds=600):
    """Run the whole flow through the consent API; return the access token."""
    code_verifier, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge,
                                                    resource=resource_uri))
    path = f"/consent/api/requests/{request_id}"
    detail_dict = issuer.get(path).json()
    response = issuer.post(f"{path}/approve", json={"policies": policy_list,
                                                    "lifetime_seconds": lifetime_seconds},
                           headers={"X-CSRF-Token": detail_dict["csrf_token"],
                                    "Origin": ISSUER_URL})
    assert response.status_code == 200, response.text
    code = get_query_dict(response.json()["redirect_uri"])["code"]
    response = issuer.post("/token", data={"grant_type": "authorization_code", "code": code,
                                           "client_id": "inspector",
                                           "code_verifier": code_verifier,
                                           "resource": resource_uri})
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def call_tool(gateway, token, tool, arguments_dict, server="orders"):
    """Send tools/call to /<server>/mcp (None: /mcp, an embedded server)."""
    response = gateway_test_support.mcp_post(gateway, "tools/call",
                                             {"name": tool, "arguments": arguments_dict},
                                             token, server=server)
    return response, gateway_test_support.read_message(response)


def list_tools(gateway, token, server="orders"):
    """Send tools/list to /<server>/mcp (None: /mcp, an embedded server)."""
    response = gateway_test_support.mcp_post(gateway, "tools/list", {}, token, server=server)
    return [tool["name"] for tool in gateway_test_support.read_message(response)["result"]
            ["tools"]]


def test_consent_shows_tools_read_through_gateway(issuer, gateway_url):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge,
                                                    resource=f"{gateway_url}/orders/mcp"))
    detail_dict = issuer.get(f"/consent/api/requests/{request_id}").json()
    assert sorted(tool["name"] for tool in detail_dict["tools"]) == [
        "count_orders", "delete_orders", "query_orders"]


def test_unknown_gateway_server_is_invalid_target(issuer, gateway_url):
    _, code_challenge = make_pkce_pair()
    response = start_authorization(issuer, code_challenge,
                                   resource=f"{gateway_url}/nowhere/mcp")
    assert get_query_dict(response.headers["location"])["error"] == "invalid_target"


def test_issued_token_is_enforced_by_gateway(issuer, gateway_url):
    token = get_token(issuer, f"{gateway_url}/orders/mcp", [
        {"server": "orders", "tool": "query_orders", "constraints": [
            {"type": "equals", "path": ["customer"], "value": "alice"}]},
        {"server": "orders", "tool": "count_orders"},
    ])
    with httpx.Client(base_url=gateway_url) as gateway:
        assert sorted(list_tools(gateway, token)) == ["count_orders", "query_orders"]

        response, message = call_tool(gateway, token, "query_orders", {"customer": "alice"})
        assert response.status_code == 200
        assert message["result"].get("isError") is not True
        assert "orders of alice" in message["result"]["content"][0]["text"]

        response, message = call_tool(gateway, token, "query_orders", {"customer": "bob"})
        assert message["result"]["isError"] is True
        assert "call denied by token" in message["result"]["content"][0]["text"]

        response, message = call_tool(gateway, token, "delete_orders", {"customer": "alice"})
        assert response.status_code == 400
        assert message["error"]["code"] == -32602


def test_token_does_not_work_on_other_server(issuer, gateway_url):
    token = get_token(issuer, f"{gateway_url}/orders/mcp",
                      [{"server": "orders", "tool": "count_orders"}])
    # bound to the orders endpoint: a token error elsewhere, so the client
    # gets a new token
    with httpx.Client(base_url=gateway_url) as gateway:
        for method, params_dict in [("tools/list", {}),
                                    ("tools/call", {"name": "count_orders",
                                                    "arguments": {"region": "eu"}})]:
            response = gateway_test_support.mcp_post(gateway, method, params_dict, token,
                                                     server="billing")
            assert response.status_code == 401
            assert "token is for another server" in response.headers["www-authenticate"]


def test_consent_shows_tools_read_from_embedded_server(issuer, embedded_url):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge,
                                                    resource=f"{embedded_url}/mcp"))
    detail_dict = issuer.get(f"/consent/api/requests/{request_id}").json()
    assert detail_dict["server"] == "shop"
    assert sorted(tool["name"] for tool in detail_dict["tools"]) == [
        "count_orders", "delete_orders", "query_orders"]


def test_issued_token_is_enforced_by_embedded_server(issuer, embedded_url, gateway_url):
    token = get_token(issuer, f"{embedded_url}/mcp", [
        {"server": "shop", "tool": "query_orders", "constraints": [
            {"type": "equals", "path": ["customer"], "value": "alice"}]},
    ])
    with httpx.Client(base_url=embedded_url) as embedded:
        assert list_tools(embedded, token, server=None) == ["query_orders"]

        _, message = call_tool(embedded, token, "query_orders", {"customer": "alice"},
                               server=None)
        assert message["result"]["isError"] is False
        assert "orders of alice" in message["result"]["content"][0]["text"]

        _, message = call_tool(embedded, token, "query_orders", {"customer": "bob"},
                               server=None)
        assert message["result"]["isError"] is True
        assert "call denied by token" in message["result"]["content"][0]["text"]

    # bound to the embedded server's endpoint: a token error at the gateway
    with httpx.Client(base_url=gateway_url) as gateway:
        response = gateway_test_support.mcp_post(
            gateway, "tools/call", {"name": "query_orders", "arguments": {"customer": "alice"}},
            token, server="orders")
        assert response.status_code == 401
