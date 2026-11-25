"""
Intention:
    Tests of the embedded-mode recipe (`server.py`): the to-do server serves
    each token's user their own list, lists only granted tools, refuses
    calls the token denies and requests without a token.

Implementation details:
    - a throwaway `KeyPair()` stands for the issuer; tokens are built as the
      issuer builds them (`cv.compile_grant_block`, with `user`) and hands
      them out, in compressed form.
    - the app runs in a Starlette `TestClient` (context manager, so the
      SDK's session manager runs), DNS rebinding protection off (the test
      client's host is `testserver`).

Usage tips:
    uv run pytest
"""

import json

import anyio
import pytest
from agentdiet import compression
from agentdiet.biscuit import KeyPair
from agentdiet.caveats import caveats as cv
from mcp.server.transport_security import TransportSecuritySettings
from server import make_authorization, make_server
from starlette.testclient import TestClient

PROTOCOL_VERSION = "2026-07-28"


@pytest.fixture
def key_pair(monkeypatch):
    key_pair = KeyPair()
    monkeypatch.setenv("TODOS_ISSUER_PUBLIC_KEY", repr(key_pair.public_key))
    return key_pair


@pytest.fixture
def server(key_pair):
    return make_server(make_authorization())


@pytest.fixture
def client(server):
    app = server.streamable_http_app(
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def make_token(key_pair, server):
    schema_by_tool_dict = {("todos", tool.name): tool.input_schema
                           for tool in anyio.run(server.list_tools)}

    def make(tool_name_list, user):
        builder = cv.compile_grant_block([cv.ToolPolicy(server="todos", tool=name, constraints=[])
                                          for name in tool_name_list],
                                         schema_by_tool_dict, user=user)
        builder.set_root_key_id(1)
        return compression.compress_token(builder.build(key_pair.private_key))
    return make


def post(client, token, method, params_dict):
    """Send one MCP request; return (HTTP status, JSON-RPC message or None)."""
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
    if "name" in params_dict:
        headers["Mcp-Name"] = params_dict["name"]
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {
        **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {}}}}
    response = client.post("/mcp", content=json.dumps(body), headers=headers)
    if response.status_code == 401:
        return response.status_code, None
    if not response.headers.get("content-type", "").startswith("text/event-stream"):
        return response.status_code, response.json()
    data_list = [line[len("data:"):] for line in response.text.splitlines()
                 if line.startswith("data:")]
    return response.status_code, json.loads(data_list[-1])


def call(client, token, name, arguments_dict):
    return post(client, token, "tools/call", {"name": name, "arguments": arguments_dict})[1]


def test_each_user_has_their_own_list(client, make_token):
    alice = make_token(["todos_list", "todos_add"], "alice")
    bob = make_token(["todos_list", "todos_add"], "bob")
    call(client, alice, "todos_add", {"text": "buy milk"})
    call(client, bob, "todos_add", {"text": "fix bike"})

    assert call(client, alice, "todos_list", {})["result"]["structuredContent"] == {
        "result": ["buy milk"]}
    assert call(client, bob, "todos_list", {})["result"]["structuredContent"] == {
        "result": ["fix bike"]}


def test_only_granted_tools_are_listed_and_callable(client, make_token):
    reader = make_token(["todos_list"], "alice")

    _, message = post(client, reader, "tools/list", {})
    assert [tool["name"] for tool in message["result"]["tools"]] == ["todos_list"]
    assert call(client, reader, "todos_add", {"text": "x"})["error"]["code"] == -32602


def test_request_without_token_is_401(client):
    status, _ = post(client, None, "tools/list", {})

    assert status == 401
