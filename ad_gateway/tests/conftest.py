"""
Intention:
    Shared pytest fixtures for the gateway tests: a live MCP (Model Context
    Protocol) server behind the gateway, Biscuit issuer keys, the gateway
    itself, and helpers to build tokens and send MCP requests.

Implementation details:
    - the upstream server is an SDK `MCPServer` (protocol 2026-07-28) with
      tools `query_orders(customer, amount)` and `delete_orders(customer)`
      and a resource `orders://all`, served by uvicorn in a background thread
      on a free local port, once per session.
    - an ASGI wrapper requires `Authorization: Bearer upstream-secret` (the
      gateway's credentials) and records the headers of every request, so
      tests can check that the agent's token is never forwarded.
    - gateway configuration: issuer `studio` (root key id 1) trusted for
      servers `orders` and `billing`; issuer `other` (root key id 2) trusted
      for `billing` only. Both servers point to the same upstream;
      `billing` has passthrough on.
    - the gateway runs in a Starlette `TestClient` used as a context
      manager, so its lifespan connects to the upstream.
    - `mcp_post` builds a well-formed 2026-07-28 request (envelope `_meta`,
      routing headers); keyword arguments override headers or the body to
      test malformed requests. `read_message` decodes a JSON or SSE body.

Usage tips:
    def test_x(gateway, make_token):
        response = mcp_post(gateway, "tools/list", {}, make_token([...]))
"""

import json
import socket
import threading
import time

import pytest
import uvicorn
from agentdiet.caveats import caveats as cv
from biscuit_auth import KeyPair
from mcp.server.mcpserver import MCPServer
from starlette.testclient import TestClient

from agentdiet_gateway.app import create_app
from agentdiet_gateway.config import load_config

PROTOCOL_VERSION = "2026-07-28"
UPSTREAM_SECRET = "upstream-secret"
ORDERS_SCHEMA = {
    "type": "object",
    "properties": {"customer": {"type": "string"}, "amount": {"type": "number"}},
    "required": ["customer"],
}
SCHEMA_BY_TOOL_DICT = {
    ("orders", "query_orders"): ORDERS_SCHEMA,
    ("orders", "delete_orders"): ORDERS_SCHEMA,
    ("billing", "query_orders"): ORDERS_SCHEMA,
}


class _RequireBearer:
    """ASGI wrapper: record request headers, require the gateway's token."""

    def __init__(self, app, header_log_list):
        self.app = app
        self.header_log_list = header_log_list

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            header_dict = {key.decode().lower(): value.decode()
                           for key, value in scope["headers"]}
            self.header_log_list.append(header_dict)
            if header_dict.get("authorization") != f"Bearer {UPSTREAM_SECRET}":
                await send({"type": "http.response.start", "status": 401, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return
        await self.app(scope, receive, send)


def _make_upstream_server():
    server = MCPServer("orders")

    @server.tool()
    def query_orders(customer: str, amount: float = 0) -> str:
        """Query the orders of a customer."""
        return f"orders of {customer} up to {amount}"

    @server.tool()
    def delete_orders(customer: str) -> str:
        """Delete the orders of a customer."""
        return f"deleted orders of {customer}"

    @server.resource("orders://all")
    def all_orders() -> str:
        """All orders of all customers."""
        return "all orders"

    return server


@pytest.fixture(scope="session")
def upstream():
    """Run the upstream MCP server; yield its URL and its header log."""
    header_log_list = []
    app = _RequireBearer(_make_upstream_server().streamable_http_app(), header_log_list)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield {"url": f"http://127.0.0.1:{sock.getsockname()[1]}/mcp",
           "header_log_list": header_log_list}
    server.should_exit = True
    thread.join()


@pytest.fixture(scope="session")
def studio_key_pair():
    return KeyPair()


@pytest.fixture(scope="session")
def other_key_pair():
    return KeyPair()


@pytest.fixture
def config_dict(upstream, studio_key_pair, other_key_pair, monkeypatch):
    monkeypatch.setenv("AD_GATEWAY_TEST_UPSTREAM_TOKEN", UPSTREAM_SECRET)
    return {
        "issuers": {
            "studio": {"root_key_id": 1, "public_key": repr(studio_key_pair.public_key),
                       "servers": ["orders", "billing"]},
            "other": {"root_key_id": 2, "public_key": repr(other_key_pair.public_key),
                      "servers": ["billing"]},
        },
        "servers": {
            "orders": {"url": upstream["url"],
                       "bearer_token_env": "AD_GATEWAY_TEST_UPSTREAM_TOKEN"},
            "billing": {"url": upstream["url"],
                        "bearer_token_env": "AD_GATEWAY_TEST_UPSTREAM_TOKEN",
                        "passthrough": True},
        },
    }


@pytest.fixture
def write_config(tmp_path):
    """Return a writer of a config file, returning its path."""
    def write(data_dict):
        path = tmp_path / "gateway.json"
        path.write_text(json.dumps(data_dict))
        return path
    return write


@pytest.fixture
def gateway(config_dict, write_config, upstream):
    with TestClient(create_app(load_config(write_config(config_dict)))) as client:
        upstream["header_log_list"].clear()
        yield client


@pytest.fixture
def make_token(studio_key_pair):
    """Return a builder of base64 tokens granting tool policies."""
    def make(tool_policy_list, key_pair=None, root_key_id=1, expires_at=None,
             caveat_policy_list=None):
        builder = cv.compile_grant_block(tool_policy_list, SCHEMA_BY_TOOL_DICT,
                                         expires_at=expires_at)
        builder.set_root_key_id(root_key_id)
        token = builder.build((key_pair or studio_key_pair).private_key)
        if caveat_policy_list is not None:
            token = token.append(cv.compile_caveat_block(caveat_policy_list,
                                                         SCHEMA_BY_TOOL_DICT))
        return token.to_base64()
    return make


def mcp_post(client, method, params_dict, token, server="orders", header_dict=None,
             body=None):
    """Send one MCP request to the gateway and return the HTTP response."""
    request_dict = {
        "jsonrpc": "2.0", "id": 1, "method": method,
        "params": {**params_dict, "_meta": {
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
        "Mcp-Method": method,
    }
    name = params_dict.get("name", params_dict.get("uri"))
    if name is not None:
        headers["Mcp-Name"] = name
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(header_dict or {})
    if body is None:
        body = json.dumps(request_dict)
    return client.post(f"/{server}/mcp", content=body, headers=headers)


def read_message(response):
    """Return the JSON-RPC response carried by a JSON or SSE HTTP body."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data_list = [line[len("data:"):].strip() for line in response.text.splitlines()
                     if line.startswith("data:")]
        message_list = [json.loads(data) for data in data_list]
        return next(message for message in message_list if "id" in message)
    return response.json()
