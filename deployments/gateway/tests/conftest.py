"""
Intention:
    Shared pytest fixtures for the gateway tests: a live MCP (Model Context
    Protocol) server behind the gateway, Biscuit issuer keys, the gateway
    itself, and helpers to build tokens and send MCP requests.

Implementation details:
    - the upstream server is an SDK `MCPServer` (protocol 2026-07-28) with
      tools `query_orders(customer, amount)`, `delete_orders(customer)`,
      `count_orders(region)` (`region` carries `x-mcp-header: Region`), two
      tools whose `inputSchema` the gateway must drop (`broken_schema`: not a
      valid JSON Schema; `broken_header`: `x-mcp-header` on an object
      property), a resource `orders://all`, and optional `instructions`
      (`make_upstream_server`, also used by the handshake revision tests,
      and, without the broken tools, as the embedded server of the
      conformance tests).
      It runs under uvicorn on its
      own event loop in a background thread (`ServerThread`), on a free local
      port (or a given one, to restart a server at the same URL), once per
      session.
    - the upstream server uses a shared `InMemorySubscriptionBus`;
      `upstream["publish_tools_changed"]()` publishes `ToolsListChanged` on
      the server's loop, to test the gateway's tool list refresh.
    - an ASGI wrapper (`upstream["auth"]`) requires `Authorization: Bearer
      <auth.secret>` (the gateway's credentials, `upstream-secret`) and
      records the headers of every request, so tests can check what the
      gateway forwards. Changing `auth.secret` after the gateway started
      makes the upstream reject the gateway's credentials.
    - token schemas (`schema_by_tool_dict`) are the upstream server's own
      `inputSchema`s, the ones the gateway checks calls against, for both
      `orders` and `billing`.
    - gateway configuration: public base URL `PUBLIC_BASE_URL`,
      authorization server `AUTHORIZATION_SERVER`; issuer
      `issuer` (root key id 1, `catalog: true`) trusted for servers `orders`
      and `billing`; issuer `other` (root key id 2, no catalog trust) trusted
      for `billing` only. Both servers point to the same upstream; `billing`
      has passthrough on.
    - `make_token` builds tokens like the issuer will: grant block with
      optional expiry and `user`, an optional audience check `check if
      mcp:resource(<uri>)` in the authority block, and an optional caveat
      block.
    - the gateway runs in a Starlette `TestClient` used as a context
      manager, so its lifespan connects to the upstream.
    - `mcp_post` builds a well-formed 2026-07-28 request (envelope `_meta`,
      routing headers); keyword arguments override headers or the body to
      test malformed requests. `read_message` decodes a JSON or SSE body.

Usage tips:
    def test_x(gateway, make_token):
        response = mcp_post(gateway, "tools/list", {}, make_token([...]))
"""

import asyncio
import json
import socket
import threading
import time
from typing import Annotated

import anyio
import pytest
import uvicorn
from leastward.biscuit import Check, KeyPair
from leastward.caveats import caveats as cv
from leastward_gateway.app import create_app
from leastward_gateway.config_loader import load_config
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.tools.base import Tool
from mcp.server.subscriptions import InMemorySubscriptionBus, ToolsListChanged
from pydantic import Field
from starlette.testclient import TestClient

PROTOCOL_VERSION = "2026-07-28"
UPSTREAM_SECRET = "upstream-secret"
PUBLIC_BASE_URL = "https://gateway.example"
AUTHORIZATION_SERVER = "https://issuer.example"
_STARTUP_TIMEOUT_S = 10


class RequireBearer:
    """ASGI wrapper: record request headers, require the gateway's token."""

    def __init__(self, app, header_log_list):
        self.app = app
        self.header_log_list = header_log_list
        self.secret = UPSTREAM_SECRET

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            header_dict = {key.decode().lower(): value.decode()
                           for key, value in scope["headers"]}
            self.header_log_list.append(header_dict)
            if header_dict.get("authorization") != f"Bearer {self.secret}":
                await send({"type": "http.response.start", "status": 401, "headers": []})
                await send({"type": "http.response.body", "body": b""})
                return
        await self.app(scope, receive, send)


class ServerThread:
    """An ASGI app served by uvicorn on its own loop in a daemon thread."""

    def __init__(self, app, port=0):
        sock = socket.socket()
        # rebinding the port of a stopped server: no wait for TIME_WAIT
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        self.port = sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        # short graceful shutdown: the gateway keeps a listen stream open
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning",
                                                    timeout_graceful_shutdown=1))
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_until_complete,
                                        args=(self.server.serve(sockets=[sock]),),
                                        daemon=True)

    def start(self):
        self._thread.start()
        deadline = time.monotonic() + _STARTUP_TIMEOUT_S
        while not self.server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(f"upstream server at {self.url} did not start")
            time.sleep(0.05)

    def stop(self):
        self.server.should_exit = True
        self._thread.join(timeout=_STARTUP_TIMEOUT_S)
        if not self._thread.is_alive():
            self.loop.close()


def _make_broken_tool(name, schema_dict):
    """Return a tool advertising schema_dict as its inputSchema."""
    def noop() -> str:
        return "unreachable"
    return Tool.from_function(noop, name=name, description="Broken schema.").model_copy(
        update={"parameters": schema_dict})


def make_upstream_server(bus=None, instructions=None, with_broken_tools=True,
                         server_kwargs=None):
    """Return the MCP server the gateway protects in the tests.

    Without broken tools and with `server_kwargs` (token verifier, auth
    settings), the same server stands as an embedded server.
    """
    tool_list = [
        _make_broken_tool("broken_schema", {"type": "object",
                                            "properties": {"n": {"type": "nope"}}}),
        _make_broken_tool("broken_header", {"type": "object",
                                            "properties": {"n": {"type": "object",
                                                                 "x-mcp-header": "N"}}}),
    ] if with_broken_tools else []
    server = MCPServer("orders", subscriptions=bus, instructions=instructions, tools=tool_list,
                       **(server_kwargs or {}))

    @server.tool()
    def query_orders(customer: str, amount: float = 0) -> str:
        """Query the orders of a customer."""
        return f"orders of {customer} up to {amount}"

    @server.tool()
    def delete_orders(customer: str) -> str:
        """Delete the orders of a customer."""
        return f"deleted orders of {customer}"

    @server.tool()
    def count_orders(region: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})]
                     ) -> str:
        """Count the orders of a region."""
        return f"orders in {region}: 3"

    @server.resource("orders://all")
    def all_orders() -> str:
        """All orders of all customers."""
        return "all orders"

    return server


@pytest.fixture(scope="session")
def upstream():
    """Run the upstream MCP server; yield its URL, server, auth and helpers."""
    header_log_list = []
    bus = InMemorySubscriptionBus()
    server = make_upstream_server(bus)
    auth = RequireBearer(server.streamable_http_app(), header_log_list)
    server_thread = ServerThread(auth)
    server_thread.start()

    def publish_tools_changed():
        asyncio.run_coroutine_threadsafe(bus.publish(ToolsListChanged()),
                                         server_thread.loop).result(_STARTUP_TIMEOUT_S)

    yield {"url": server_thread.url, "server": server, "auth": auth,
           "header_log_list": header_log_list, "publish_tools_changed": publish_tools_changed}
    server_thread.stop()


@pytest.fixture(scope="session")
def schema_by_tool_dict(upstream):
    """Return the upstream inputSchemas by (server, tool), for both servers."""
    tool_list = anyio.run(upstream["server"].list_tools)
    return {(server, tool.name): tool.input_schema
            for server in ("orders", "billing") for tool in tool_list}


@pytest.fixture(scope="session")
def issuer_key_pair():
    return KeyPair()


@pytest.fixture(scope="session")
def other_key_pair():
    return KeyPair()


@pytest.fixture
def config_dict(upstream, issuer_key_pair, other_key_pair, monkeypatch):
    monkeypatch.setenv("LW_GATEWAY_TEST_UPSTREAM_TOKEN", UPSTREAM_SECRET)
    return {
        "public_base_url": PUBLIC_BASE_URL,
        "authorization_server": AUTHORIZATION_SERVER,
        "issuers": {
            "issuer": {"root_key_id": 1, "public_key": repr(issuer_key_pair.public_key),
                       "servers": ["orders", "billing"], "catalog": True},
            "other": {"root_key_id": 2, "public_key": repr(other_key_pair.public_key),
                      "servers": ["billing"]},
        },
        "servers": {
            "orders": {"url": upstream["url"],
                       "bearer_token_env": "LW_GATEWAY_TEST_UPSTREAM_TOKEN"},
            "billing": {"url": upstream["url"],
                        "bearer_token_env": "LW_GATEWAY_TEST_UPSTREAM_TOKEN",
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
def make_token(issuer_key_pair, schema_by_tool_dict):
    """Return a builder of base64 tokens granting tool policies."""
    def make(tool_policy_list, key_pair=None, root_key_id=1, expires_at=None, user=None,
             resource=None, caveat_policy_list=None, caveat_expires_at=None):
        builder = cv.compile_grant_block(tool_policy_list, schema_by_tool_dict,
                                         expires_at=expires_at, user=user)
        if resource is not None:
            builder.add_check(Check("check if mcp:resource({resource})",
                                    {"resource": resource}))
        builder.set_root_key_id(root_key_id)
        token = builder.build((key_pair or issuer_key_pair).private_key)
        if caveat_policy_list is not None:
            token = token.append(cv.compile_caveat_block(caveat_policy_list,
                                                         schema_by_tool_dict,
                                                         expires_at=caveat_expires_at))
        return token.to_base64()
    return make


def mcp_post(client, method, params_dict, token, server="orders", header_dict=None,
             body=None):
    """Send one MCP request to /<server>/mcp (None: /mcp) and return the HTTP response."""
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
    if isinstance(name, str):
        headers["Mcp-Name"] = name
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(header_dict or {})
    if body is None:
        body = json.dumps(request_dict)
    path = "/mcp" if server is None else f"/{server}/mcp"
    return client.post(path, content=body, headers=headers)


def read_message(response):
    """Return the JSON-RPC response carried by a JSON or SSE HTTP body."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data_list = [line[len("data:"):].strip() for line in response.text.splitlines()
                     if line.startswith("data:")]
        message_list = [json.loads(data) for data in data_list]
        return next(message for message in message_list if "id" in message)
    return response.json()
