"""
Intention:
    Tests of the gateway's back compatibility with MCP (Model Context
    Protocol) servers on revisions before 2026-07-28, reached through the
    `initialize` handshake when their `protocol_versions` list handshake
    revisions (`upstream_back_compat`): startup checks (an older server with
    the default `protocol_versions`, a handshake list against a
    2026-07-28-only server, a server answering an unlisted revision), the
    discover result built from `initialize`, the tool list (2026-07-28
    shape, refreshed on `notifications/tools/list_changed`, tools requiring
    tasks and duplicated names left out, paging limits), the connection log
    and the ping that finds a dead control connection.

Implementation details:
    - the older server is the SDK 2.3 upstream of `tests/conftest.py`
      (`make_upstream_server`) behind `OlderServer`: the SDK 2.3 server
      routes on `MCP-Protocol-Version` alone, so the wrapper answers 400 to
      2026-07-28 requests, as an older server does, and can drop sessions.
      A server middleware records the server sessions that list tools (the
      control connections), to send them `notifications/tools/list_changed`
      (the SDK's subscription bus does not reach handshake sessions), and
      applies hooks rewriting `tools/list` results, for odd tool lists.
    - `older_gateway` has both `orders` and `billing` on the shared older
      upstream with `protocol_versions: ["2025-11-25"]`; tests needing a
      hook, a failed startup or dropped sessions start their own gateway
      (and, for dropped sessions, their own upstream).
    - paging limits are checked on an older server, but `refresh_tools`
      applies them to every server.

Usage tips:
    uv run pytest tests/test_upstream_back_compat.py -v
"""

import asyncio
import json
import logging
import time

import pytest
from agentdiet.caveats import caveats as cv
from agentdiet_gateway import upstream as upstream_module
from agentdiet_gateway import upstream_back_compat
from agentdiet_gateway.app import create_app
from agentdiet_gateway.config_loader import load_config
from agentdiet_gateway.upstream import UpstreamError
from conftest import (
    PROTOCOL_VERSION,
    RequireBearer,
    ServerThread,
    make_upstream_server,
    mcp_post,
    read_message,
)
from mcp_types import SERVER_INFO_META_KEY
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from starlette.testclient import TestClient
from test_gateway import _get_tool_name_list, _make_raw_token

QUERY_POLICY = cv.ToolPolicy("orders", "query_orders", [])
_TIMEOUT_S = 5


class OlderServer:
    """ASGI wrapper making an SDK 2.3 server answer like an older one.

    Requests carrying a 2026-07-28 `MCP-Protocol-Version` get 400. With
    `modern_only`, the opposite: requests without one get 400, as from a
    server that only speaks 2026-07-28. `drop_sessions()` makes every
    session id seen so far unknown: requests carrying one get
    `dropped_status` (404, or 400 like TS servers built on the SDK examples
    up to 1.31).
    """

    def __init__(self, app, modern_only=False):
        self.app = app
        self.modern_only = modern_only
        self.dropped_status = 404
        self._session_id_set = set()
        self._dropped_session_id_set = set()

    def drop_sessions(self):
        self._dropped_session_id_set |= self._session_id_set

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        header_dict = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        is_modern = header_dict.get("mcp-protocol-version") in MODERN_PROTOCOL_VERSIONS
        if is_modern != self.modern_only:
            await _send_json_error(send, 400, "Bad Request: Unsupported protocol version")
            return
        if header_dict.get("mcp-session-id") in self._dropped_session_id_set:
            await _send_json_error(send, self.dropped_status, "Session not found")
            return

        async def record_session_id(message):
            if message["type"] == "http.response.start":
                for key, value in message.get("headers", []):
                    if key.decode().lower() == "mcp-session-id":
                        self._session_id_set.add(value.decode())
            await send(message)

        await self.app(scope, receive, record_session_id)


async def _send_json_error(send, status, message):
    """Send a JSON-RPC error with a null id as an HTTP response."""
    body = json.dumps({"jsonrpc": "2.0", "id": None,
                       "error": {"code": -32600, "message": message}}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


def make_older_upstream(modern_only=False):
    """Start the upstream server as an older one; return its handles.

    Returns:
        dict: `thread` (the `ServerThread`, to stop), `url`, `server`,
        `older` (the `OlderServer` wrapper), `session_list` (server
        sessions that listed tools), `list_tools_hook_list` (functions
        `(params_dict, result_dict) -> result_dict` applied in turn to each
        `tools/list` result) and `publish_tools_changed` (sends
        `notifications/tools/list_changed` on the sessions of
        `session_list`).
    """
    session_list = []
    list_tools_hook_list = []
    server = make_upstream_server(instructions="Orders of the customers.")

    async def watch_list_tools(ctx, call_next):
        result = await call_next(ctx)
        if ctx.method != "tools/list":
            return result
        session_list.append(ctx.session)
        for hook in list_tools_hook_list:
            if not isinstance(result, dict):
                result = result.model_dump(by_alias=True, exclude_none=True, mode="json")
            result = hook(ctx.params or {}, result)
        return result

    server.middleware.append(watch_list_tools)
    older = OlderServer(RequireBearer(server.streamable_http_app(), []), modern_only)
    server_thread = ServerThread(older)
    server_thread.start()

    def publish_tools_changed():
        for session in session_list:
            asyncio.run_coroutine_threadsafe(session.send_tool_list_changed(),
                                             server_thread.loop).result(_TIMEOUT_S)

    return {"thread": server_thread, "url": server_thread.url, "server": server,
            "older": older, "session_list": session_list,
            "list_tools_hook_list": list_tools_hook_list,
            "publish_tools_changed": publish_tools_changed}


@pytest.fixture(scope="module")
def older_upstream():
    """Run the upstream MCP server as an older one, shared by the tests."""
    older_upstream = make_older_upstream()
    yield older_upstream
    older_upstream["thread"].stop()


@pytest.fixture
def own_older_upstream():
    """Run an older upstream for one test (its sessions may be dropped)."""
    older_upstream = make_older_upstream()
    yield older_upstream
    older_upstream["thread"].stop()


@pytest.fixture
def older_config_dict(config_dict, older_upstream):
    """Return `config_dict` with both servers on the older upstream."""
    for server_dict in config_dict["servers"].values():
        server_dict["url"] = older_upstream["url"]
        server_dict["protocol_versions"] = ["2025-11-25"]
    return config_dict


@pytest.fixture
def older_gateway(older_config_dict, write_config, older_upstream):
    """Run the gateway with both servers on the older upstream."""
    older_upstream["session_list"].clear()
    with _start_gateway(older_config_dict, write_config) as client:
        yield client


def _start_gateway(config_dict, write_config):
    return TestClient(create_app(load_config(write_config(config_dict))))


def _only_orders(config_dict, url, protocol_versions=None):
    """Keep server `orders` alone, at url; return config_dict."""
    del config_dict["servers"]["billing"]
    del config_dict["issuers"]["other"]
    config_dict["issuers"]["issuer"]["servers"] = ["orders"]
    config_dict["servers"]["orders"]["url"] = url
    if protocol_versions is not None:
        config_dict["servers"]["orders"]["protocol_versions"] = protocol_versions
    return config_dict


def _assert_startup_fails(config_dict, write_config, message):
    app = create_app(load_config(write_config(config_dict)))
    # raised from the lifespan's task group
    with (pytest.RaisesGroup(pytest.RaisesExc(UpstreamError, match=message)),
          TestClient(app)):
        pass


def _wait_for(condition, message):
    deadline = time.monotonic() + _TIMEOUT_S
    while not condition():
        assert time.monotonic() < deadline, message
        time.sleep(0.05)


# startup checks

def test_older_server_with_default_versions_fails_startup(config_dict, write_config,
                                                          older_upstream):
    _assert_startup_fails(_only_orders(config_dict, older_upstream["url"]), write_config,
                          "does not speak protocol revision 2026-07-28")


def test_handshake_versions_against_modern_only_server_fails_startup(config_dict,
                                                                     write_config):
    modern_only = make_older_upstream(modern_only=True)
    try:
        _assert_startup_fails(_only_orders(config_dict, modern_only["url"], ["2025-11-25"]),
                              write_config, "cannot connect")
    finally:
        modern_only["thread"].stop()


def test_unlisted_negotiated_revision_fails_startup(config_dict, write_config, older_upstream):
    # the SDK server answers 2025-11-25 to the gateway's offer
    _assert_startup_fails(_only_orders(config_dict, older_upstream["url"], ["2025-06-18"]),
                          write_config, r"answered protocol revision 2025-11-25, not in "
                                        r"protocol_versions \['2025-06-18'\]")


def test_connection_is_logged_with_revision_and_session(older_config_dict, write_config,
                                                        caplog):
    with (caplog.at_level(logging.INFO, logger="agentdiet_gateway.upstream"),
          _start_gateway(older_config_dict, write_config)):
        pass
    assert ("server 'orders': connected, protocol revision 2025-11-25, stateful"
            in caplog.messages)


# discover

def test_discover_is_built_from_initialize(older_gateway, make_token):
    response = mcp_post(older_gateway, "server/discover", {}, make_token([QUERY_POLICY]))
    result = read_message(response)["result"]
    assert result["supportedVersions"] == [PROTOCOL_VERSION]
    assert result["capabilities"] == {"tools": {}}
    assert result["instructions"] == "Orders of the customers."
    assert result["_meta"][SERVER_INFO_META_KEY]["name"] == "orders"


def test_discover_with_passthrough_has_no_change_capabilities(older_gateway, make_token):
    response = mcp_post(older_gateway, "server/discover", {}, make_token([QUERY_POLICY]),
                        server="billing")
    capability_dict = read_message(response)["result"]["capabilities"]
    assert {"resources", "tools"} <= capability_dict.keys()
    assert not {"logging", "tasks"} & capability_dict.keys()
    for value in capability_dict.values():
        assert not {"listChanged", "subscribe"} & value.keys()


# tool list

def test_tools_list_of_older_server(older_gateway, make_token):
    response = mcp_post(older_gateway, "tools/list", {}, make_token([QUERY_POLICY]))
    result = read_message(response)["result"]
    assert [tool["name"] for tool in result["tools"]] == ["query_orders"]
    assert result["ttlMs"] == 0
    assert result["_meta"][SERVER_INFO_META_KEY]["name"] == "orders"


def test_tools_list_is_refreshed_on_change_notification(older_gateway, older_upstream,
                                                        issuer_key_pair):
    def added_tool() -> str:
        return "added"

    token = _make_raw_token(issuer_key_pair, 'right("orders", "added_tool");')
    assert _get_tool_name_list(mcp_post(older_gateway, "tools/list", {}, token)) == []
    older_upstream["server"].add_tool(added_tool)
    try:
        older_upstream["publish_tools_changed"]()
        _wait_for(lambda: _get_tool_name_list(mcp_post(older_gateway, "tools/list", {}, token)),
                  "tool list not refreshed")
        assert _get_tool_name_list(mcp_post(older_gateway, "tools/list", {}, token)) == [
            "added_tool"]
    finally:
        older_upstream["server"].remove_tool("added_tool")


def test_tools_requiring_tasks_and_duplicated_names_are_left_out(
        older_config_dict, write_config, older_upstream, issuer_key_pair, caplog):
    def rewrite(_params_dict, result_dict):
        tool_by_name_dict = {tool["name"]: tool for tool in result_dict["tools"]}
        tool_by_name_dict["query_orders"]["execution"] = {"taskSupport": "optional"}
        tool_by_name_dict["count_orders"]["execution"] = {"taskSupport": "required"}
        result_dict["tools"].append(dict(tool_by_name_dict["delete_orders"]))
        return result_dict

    token = _make_raw_token(issuer_key_pair, 'right("orders", "query_orders"); '
                            'right("orders", "count_orders"); right("orders", "delete_orders");')
    older_upstream["list_tools_hook_list"].append(rewrite)
    try:
        with _start_gateway(older_config_dict, write_config) as client:
            response = mcp_post(client, "tools/list", {}, token)
    finally:
        older_upstream["list_tools_hook_list"].remove(rewrite)
    tool_list = read_message(response)["result"]["tools"]
    assert [tool["name"] for tool in tool_list] == ["query_orders"]
    # 2025-11-25 only: not in the 2026-07-28 wire shape
    assert "execution" not in tool_list[0]
    assert ("server 'orders': tool 'count_orders' left out: requires task execution"
            in caplog.messages)
    assert ("server 'orders': tool 'delete_orders' left out: name listed more than once"
            in caplog.messages)


@pytest.mark.parametrize(("next_cursor", "message"), [
    (lambda cursor: f"{cursor}+", "more than 64 pages"),
    (lambda _cursor: "again", "cursor 'again' returned twice"),
])
def test_paging_limits_fail_the_refresh(older_config_dict, write_config, older_upstream,
                                        next_cursor, message):
    def page(params_dict, result_dict):
        result_dict["nextCursor"] = next_cursor(params_dict.get("cursor") or "page")
        return result_dict

    older_upstream["list_tools_hook_list"].append(page)
    try:
        _assert_startup_fails(older_config_dict, write_config, message)
    finally:
        older_upstream["list_tools_hook_list"].remove(page)


# liveness

@pytest.mark.parametrize("dropped_status", [404, 400])
def test_dead_control_connection_is_found_by_ping(config_dict, write_config, own_older_upstream,
                                                  make_token, monkeypatch, caplog,
                                                  dropped_status):
    monkeypatch.setattr(upstream_back_compat, "_PING_INTERVAL_S", 0.2)
    monkeypatch.setattr(upstream_module, "_RECONNECT_DELAY_S", 0.1)
    own_older_upstream["older"].dropped_status = dropped_status
    session_list = own_older_upstream["session_list"]
    with _start_gateway(_only_orders(config_dict, own_older_upstream["url"], ["2025-11-25"]),
                        write_config) as client:
        connected_count = len(session_list)
        own_older_upstream["older"].drop_sessions()
        # reconnected: a new control connection listed the tools
        _wait_for(lambda: len(session_list) > connected_count, "control connection not renewed")
        response = mcp_post(client, "tools/list", {}, make_token([QUERY_POLICY]))
    assert _get_tool_name_list(response) == ["query_orders"]
    assert any("ping failed" in record.getMessage() or "connection lost" in record.getMessage()
               for record in caplog.records)
