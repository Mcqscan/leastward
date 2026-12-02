"""
Intention:
    Tests of the gateway in front of MCP (Model Context Protocol)
    servers on revisions before 2026-07-28, reached through the
    `initialize` handshake when their `protocol_versions` list handshake
    revisions (`upstream_handshake`): startup checks (an older server with
    the default `protocol_versions`, a handshake list against a
    2026-07-28-only server, a server answering an unlisted revision), the
    discover result built from `initialize`, the tool list (2026-07-28
    shape, refreshed on `notifications/tools/list_changed`, tools requiring
    tasks and duplicated names left out, paging limits), the connection log
    and the ping that finds a dead control connection. Agent sessions: one
    per token (attenuated tokens included) or one shared, closed when idle,
    when their token expires (or its expiry cannot be read), on eviction
    (`max_sessions_per_user`) and at shutdown, refused at `max_sessions`,
    opened again once when lost (404 or 400), refused when answering an
    unlisted revision, absent on a
    stateless server. Translation: ids, `_meta` envelope and
    `progressToken` removed, headers, `resultType`, JSON and SSE responses,
    foreign ids dropped, server requests answered and not relayed, log
    messages dropped, concurrent calls with one client id, cancellation on
    client disconnect (before and after the response headers), refused
    methods and multi round-trip retries, passthrough.

Implementation details:
    - the older server is the SDK 2.3 upstream of `tests/conftest.py`
      (`make_upstream_server`) behind `OlderServer`: the SDK 2.3 server
      routes on `MCP-Protocol-Version` alone, so the wrapper answers 400 to
      2026-07-28 requests, as an older server does, and can drop sessions
      (all, or those of one JSON-RPC method). It records every request and
      can inject SSE events in `tools/call` responses.
      A server middleware records the server sessions that list tools (the
      control connections), to send them `notifications/tools/list_changed`
      (the SDK's subscription bus does not reach handshake sessions), and
      applies hooks rewriting `tools/list` results, for odd tool lists.
    - extra tools observe agent sessions (`_add_session_tools`):
      `count_calls` numbers server sessions by `Mcp-Session-Id` (the SDK
      builds a session object per request); server requests and log
      messages are sent related to the request, so on its stream (otherwise
      the SDK 2.3 server uses the GET stream, which agent sessions do not
      open).
    - `older_gateway` has both `orders` and `billing` on the shared older
      upstream with `protocol_versions: ["2025-11-25"]`; tests needing a
      hook, a failed startup, other session settings or dropped sessions
      start their own gateway (and, for dropped sessions, JSON responses or
      a stateless server, their own upstream). Disconnect and concurrency
      tests run the gateway under uvicorn (`_serve_gateway`): Starlette's
      `TestClient` does not disconnect.
    - paging limits are checked on an older server, but `refresh_tools`
      applies them to every server.

Usage tips:
    uv run pytest tests/test_upstream_handshake.py -v
"""

import asyncio
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import anyio
import httpx
import pytest
from conftest import (
    PROTOCOL_VERSION,
    UPSTREAM_SECRET,
    RequireBearer,
    ServerThread,
    make_upstream_server,
    mcp_post,
    read_message,
)
from leastward import _core
from leastward.caveats import caveats as cv
from leastward_gateway import upstream as upstream_module
from leastward_gateway import upstream_handshake
from leastward_gateway.app import create_app
from leastward_gateway.config_loader import load_config
from leastward_gateway.upstream import UpstreamError
from mcp.server.mcpserver import Context
from mcp.shared.message import ServerMessageMetadata
from mcp_types import SERVER_INFO_META_KEY, EmptyResult, PingRequest
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from starlette.testclient import TestClient
from test_gateway import _append_raw_block, _get_tool_name_list, _make_raw_token

QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders", constraints=[])
_TIMEOUT_S = 5


class OlderServer:
    """ASGI wrapper making an SDK 2.3 server answer like an older one.

    Requests carrying a 2026-07-28 `MCP-Protocol-Version` get 400. With
    `modern_only`, the opposite: requests without one get 400, as from a
    server that only speaks 2026-07-28. `drop_sessions()` makes every
    session id seen so far unknown: requests carrying one get
    `dropped_status` (404, or 400 like TS servers built on the SDK examples
    up to 1.31); so does every request in a session whose JSON-RPC method
    is `drop_method`. Every request is recorded in `request_log_list`
    (`{"method", "headers", "body"}`, the body parsed when it is JSON).
    `injected_event` (bytes) is sent first in SSE responses to `tools/call`.
    """

    def __init__(self, app, modern_only=False):
        self.app = app
        self.modern_only = modern_only
        self.dropped_status = 404
        self.drop_method = None
        self.injected_event = None
        self.request_log_list = []
        self._session_id_set = set()
        self._dropped_session_id_set = set()

    def drop_sessions(self):
        self._dropped_session_id_set |= self._session_id_set

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        header_dict = {key.decode().lower(): value.decode() for key, value in scope["headers"]}
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if message["type"] != "http.request" or not message.get("more_body"):
                break
        try:
            body_value = json.loads(body) if body else None
        except ValueError:
            body_value = None
        self.request_log_list.append({"method": scope["method"], "headers": header_dict,
                                      "body": body_value})

        is_modern = header_dict.get("mcp-protocol-version") in MODERN_PROTOCOL_VERSIONS
        if is_modern != self.modern_only:
            await _send_json_error(send, 400, "Bad Request: Unsupported protocol version")
            return
        session_id = header_dict.get("mcp-session-id")
        rpc_method = body_value.get("method") if isinstance(body_value, dict) else None
        if session_id in self._dropped_session_id_set or (
                session_id is not None and rpc_method is not None
                and rpc_method == self.drop_method):
            await _send_json_error(send, self.dropped_status, "Session not found")
            return

        is_body_sent = False

        async def replay_body():
            nonlocal is_body_sent
            if is_body_sent:
                return await receive()
            is_body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def record_session_id(message):
            await send(message)
            if message["type"] != "http.response.start":
                return
            response_header_dict = {key.decode().lower(): value.decode()
                                    for key, value in message.get("headers", [])}
            if "mcp-session-id" in response_header_dict:
                self._session_id_set.add(response_header_dict["mcp-session-id"])
            if (self.injected_event is not None and rpc_method == "tools/call"
                    and response_header_dict.get("content-type", "").startswith(
                        "text/event-stream")):
                await send({"type": "http.response.body", "body": self.injected_event,
                            "more_body": True})

        await self.app(scope, replay_body, record_session_id)


async def _send_json_error(send, status, message):
    """Send a JSON-RPC error with a null id as an HTTP response."""
    body = json.dumps({"jsonrpc": "2.0", "id": None,
                       "error": {"code": -32600, "message": message}}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


def make_older_upstream(modern_only=False, json_response=False, stateless=False):
    """Start the upstream server as an older one; return its handles.

    Besides the tools of `make_upstream_server`, the server has tools for
    agent sessions: `count_calls` (`"session <n> call <m>"`, numbered per
    server session), `wait_for_cancel` (sleeps, records its cancellation),
    `ping_client` (pings the gateway on the request stream), `ask_input`
    (elicits) and `log_and_answer` (sends a log message, then answers).

    Args:
        modern_only (bool): Refuse requests without a 2026-07-28 revision.
        json_response (bool): Answer requests with JSON instead of SSE.
        stateless (bool): Keep no session (no `Mcp-Session-Id`).

    Returns:
        dict: `thread` (the `ServerThread`, to stop), `url`, `server`,
        `older` (the `OlderServer` wrapper), `session_list` (server
        sessions that listed tools), `list_tools_hook_list` (functions
        `(params_dict, result_dict) -> result_dict` applied in turn to each
        `tools/list` result), `publish_tools_changed` (sends
        `notifications/tools/list_changed` on the sessions of
        `session_list`) and `cancelled_event_list` (a `threading.Event` set
        when `wait_for_cancel` is cancelled, one per call).
    """
    session_list = []
    list_tools_hook_list = []
    cancelled_event_list = []
    server = make_upstream_server(instructions="Orders of the customers.")
    _add_session_tools(server, cancelled_event_list)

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
    older = OlderServer(RequireBearer(server.streamable_http_app(
        json_response=json_response, stateless_http=stateless), []), modern_only)
    server_thread = ServerThread(older)
    server_thread.start()

    def publish_tools_changed():
        for session in session_list:
            asyncio.run_coroutine_threadsafe(session.send_tool_list_changed(),
                                             server_thread.loop).result(_TIMEOUT_S)

    return {"thread": server_thread, "url": server_thread.url, "server": server,
            "older": older, "session_list": session_list,
            "list_tools_hook_list": list_tools_hook_list,
            "publish_tools_changed": publish_tools_changed,
            "cancelled_event_list": cancelled_event_list}


def _add_session_tools(server, cancelled_event_list):
    """Add the tools of `make_older_upstream` that observe agent sessions."""
    number_by_session_dict = {}
    count_by_session_dict = {}

    @server.tool()
    def count_calls(ctx: Context) -> str:
        """Count the calls made in this server session."""
        # the SDK builds a session object per request: key on the id
        session = (ctx.headers or {}).get("mcp-session-id")
        number_by_session_dict.setdefault(session, len(number_by_session_dict) + 1)
        count_by_session_dict[session] = count_by_session_dict.get(session, 0) + 1
        return f"session {number_by_session_dict[session]} call {count_by_session_dict[session]}"

    @server.tool()
    async def wait_for_cancel() -> str:
        """Wait until cancelled."""
        cancelled_event = threading.Event()
        cancelled_event_list.append(cancelled_event)
        try:
            await anyio.sleep(_TIMEOUT_S * 4)
        except anyio.get_cancelled_exc_class():
            cancelled_event.set()
            raise
        return "not cancelled"

    @server.tool()
    async def ping_client(ctx: Context) -> str:
        """Ping the client on the request stream."""
        # related to the request: on its stream, not on the GET stream
        await ctx.session.send_request(
            PingRequest(), EmptyResult, request_read_timeout_seconds=_TIMEOUT_S,
            metadata=ServerMessageMetadata(related_request_id=ctx.request_id))
        return "pong"

    @server.tool()
    async def ask_input(ctx: Context) -> str:
        """Ask the user for input."""
        try:
            with anyio.fail_after(_TIMEOUT_S):
                await ctx.session.elicit_form(
                    "Your name?", {"type": "object", "properties": {"name": {"type": "string"}}},
                    related_request_id=ctx.request_id)
        # broad on purpose: whatever the failure, report it
        except Exception as error:  # noqa: BLE001
            return f"elicitation failed: {error}"
        return "answered"

    @server.tool()
    async def log_and_answer(ctx: Context) -> str:
        """Send a log message on the request stream, then answer."""
        await ctx.session.send_log_message("info", "working", related_request_id=ctx.request_id)
        return "done"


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
        older_upstream["older"].request_log_list.clear()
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
    with (caplog.at_level(logging.INFO, logger="leastward_gateway.upstream"),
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
    monkeypatch.setattr(upstream_handshake, "_PING_INTERVAL_S", 0.2)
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
    # one line with the reason, no traceback at WARNING
    warning_list = [record for record in caplog.records if record.levelno == logging.WARNING
                    and "connection lost (" in record.getMessage()]
    assert warning_list
    assert "ping failed" in warning_list[0].getMessage()
    assert warning_list[0].exc_info is None


# agent sessions

def test_call_is_translated_for_the_older_server(older_gateway, older_upstream,
                                                 issuer_key_pair):
    response = _call(older_gateway, _session_token(issuer_key_pair), "query_orders",
                     {"customer": "alice"}, request_id=42,
                     meta_dict={"traceparent": "00-abc-def-01", "progressToken": 7})
    message = read_message(response)
    assert message["id"] == 42
    assert message["result"]["resultType"] == "complete"
    assert "orders of alice" in message["result"]["content"][0]["text"]
    (entry,) = _logged_calls(older_upstream, "query_orders")
    body_dict = entry["body"]
    assert isinstance(body_dict["id"], str)
    assert body_dict["id"].startswith("lw-")
    # envelope and progressToken removed, other keys kept
    assert body_dict["params"]["_meta"] == {"traceparent": "00-abc-def-01"}
    assert body_dict["params"]["arguments"] == {"customer": "alice"}
    header_dict = entry["headers"]
    assert header_dict["mcp-protocol-version"] == "2025-11-25"
    assert header_dict["mcp-session-id"]
    assert header_dict["authorization"] == f"Bearer {UPSTREAM_SECRET}"
    assert not [key for key in header_dict if key in ("mcp-method", "mcp-name")
                or key.startswith("mcp-param-")]


def test_each_token_has_its_own_session(older_gateway, issuer_key_pair):
    token = _session_token(issuer_key_pair)
    first = _get_session(_call(older_gateway, token, "count_calls"))
    second = _get_session(_call(older_gateway, token, "count_calls"))
    assert second == (first[0], first[1] + 1)
    # same rights and user, but another token
    other = _get_session(_call(older_gateway, _session_token(issuer_key_pair), "count_calls"))
    attenuated_token = _append_raw_block(token, issuer_key_pair.public_key, "check if true;")
    attenuated = _get_session(_call(older_gateway, attenuated_token, "count_calls"))
    assert len({first[0], other[0], attenuated[0]}) == 3
    assert other[1] == attenuated[1] == 1


def test_shared_session_serves_every_token(older_config_dict, write_config, issuer_key_pair):
    older_config_dict["servers"]["orders"]["session"] = "shared"
    with _start_gateway(older_config_dict, write_config) as client:
        alice = _get_session(_call(client, _session_token(issuer_key_pair), "count_calls"))
        bob = _get_session(_call(client, _session_token(issuer_key_pair, "bob"), "count_calls"))
    assert bob == (alice[0], alice[1] + 1)


def test_idle_session_is_closed(older_config_dict, write_config, older_upstream, issuer_key_pair,
                                monkeypatch, caplog):
    monkeypatch.setattr(upstream_handshake, "_REAP_INTERVAL_S", 0.1)
    older_config_dict["servers"]["orders"]["session_idle_seconds"] = 1
    token = _session_token(issuer_key_pair)
    with (caplog.at_level(logging.INFO, logger="leastward_gateway.upstream_handshake"),
          _start_gateway(older_config_dict, write_config) as client):
        first = _get_session(_call(client, token, "count_calls"))
        session_id = _logged_calls(older_upstream, "count_calls")[-1]["headers"]["mcp-session-id"]
        _wait_for(lambda: _is_deleted(older_upstream, session_id), "idle session not deleted")
        second = _get_session(_call(client, token, "count_calls"))
    assert second[0] != first[0]
    assert second[1] == 1
    assert ("server 'orders': agent session opened for user 'alice', protocol revision "
            "2025-11-25, stateful" in caplog.messages)
    assert "server 'orders': agent session of user 'alice' closed: idle" in caplog.messages


def test_session_is_closed_when_its_token_expires(older_config_dict, write_config, older_upstream,
                                                  issuer_key_pair, monkeypatch, caplog):
    monkeypatch.setattr(upstream_handshake, "_REAP_INTERVAL_S", 0.1)
    token = _session_token(issuer_key_pair,
                           expires_at=datetime.now(tz=UTC) + timedelta(seconds=2))
    with (caplog.at_level(logging.INFO, logger="leastward_gateway.upstream_handshake"),
          _start_gateway(older_config_dict, write_config) as client):
        _call(client, token, "count_calls")
        session_id = _logged_calls(older_upstream, "count_calls")[-1]["headers"]["mcp-session-id"]
        _wait_for(lambda: _is_deleted(older_upstream, session_id), "session not deleted")
    assert "server 'orders': agent session of user 'alice' closed: token expired" in caplog.messages


def test_session_is_closed_when_its_token_expiry_cannot_be_read(
        older_config_dict, write_config, older_upstream, issuer_key_pair, monkeypatch, caplog):
    monkeypatch.setattr(upstream_handshake, "_REAP_INTERVAL_S", 0.1)
    monkeypatch.setattr(upstream_handshake, "is_expired",
                        lambda token: _core._panic_for_tests("expiry"))
    with (caplog.at_level(logging.INFO, logger="leastward_gateway"),
          _start_gateway(older_config_dict, write_config) as client):
        _call(client, _session_token(issuer_key_pair), "count_calls")
        session_id = _logged_calls(older_upstream, "count_calls")[-1]["headers"]["mcp-session-id"]
        _wait_for(lambda: _is_deleted(older_upstream, session_id), "session not deleted")
    assert "server 'orders': agent session of user 'alice' closed: token expired" in caplog.messages
    assert "server 'orders': cannot read the expiry of a session's token" in caplog.messages
    assert not any("connection lost (" in message for message in caplog.messages)


def test_user_at_max_sessions_per_user_loses_their_oldest(older_config_dict, write_config,
                                                          older_upstream, issuer_key_pair,
                                                          caplog):
    older_config_dict["servers"]["orders"]["max_sessions_per_user"] = 1
    with (caplog.at_level(logging.INFO, logger="leastward_gateway.upstream_handshake"),
          _start_gateway(older_config_dict, write_config) as client):
        session_id_list = []
        for user in ("alice", "bob", "alice"):
            _call(client, _session_token(issuer_key_pair, user), "count_calls")
            session_id_list.append(
                _logged_calls(older_upstream, "count_calls")[-1]["headers"]["mcp-session-id"])
        is_deleted_list = [_is_deleted(older_upstream, session_id)
                           for session_id in session_id_list]
    assert is_deleted_list == [True, False, False]
    assert ("server 'orders': agent session of user 'alice' closed: evicted, "
            "max_sessions_per_user reached" in caplog.messages)


def test_server_at_max_sessions_refuses_new_ones(older_config_dict, write_config,
                                                 issuer_key_pair, caplog):
    older_config_dict["servers"]["orders"]["max_sessions"] = 1
    older_config_dict["servers"]["orders"]["max_sessions_per_user"] = 1
    alice_token = _session_token(issuer_key_pair)
    with _start_gateway(older_config_dict, write_config) as client:
        assert _call(client, alice_token, "count_calls").status_code == 200
        response = _call(client, _session_token(issuer_key_pair, "bob"), "count_calls")
        # the open session still serves its token
        assert _get_session(_call(client, alice_token, "count_calls"))[1] == 2
    assert response.status_code == 503
    assert response.json()["error"]["code"] == -32000
    assert ("server 'orders': agent session refused for user 'bob': max_sessions reached"
            in caplog.messages)


@pytest.mark.parametrize("dropped_status", [404, 400])
def test_lost_session_is_opened_again_and_request_resent(config_dict, write_config,
                                                         own_older_upstream, issuer_key_pair,
                                                         caplog, dropped_status):
    own_older_upstream["older"].dropped_status = dropped_status
    token = _session_token(issuer_key_pair)
    with _start_gateway(_only_orders(config_dict, own_older_upstream["url"], ["2025-11-25"]),
                        write_config) as client:
        first = _get_session(_call(client, token, "count_calls"))
        own_older_upstream["older"].drop_sessions()
        second = _get_session(_call(client, token, "count_calls"))
    assert second[0] != first[0]
    assert second[1] == 1
    assert (f"server 'orders': agent session of user 'alice' lost (HTTP {dropped_status}), "
            "opening a new one" in caplog.messages)


def test_session_lost_twice_is_502(config_dict, write_config, own_older_upstream,
                                   issuer_key_pair):
    own_older_upstream["older"].drop_method = "tools/call"
    with _start_gateway(_only_orders(config_dict, own_older_upstream["url"], ["2025-11-25"]),
                        write_config) as client:
        response = _call(client, _session_token(issuer_key_pair), "count_calls")
    assert response.status_code == 502
    assert response.json()["error"]["message"] == "server lost the session"
    assert len(_logged_calls(own_older_upstream, "count_calls")) == 2


def test_agent_session_with_unlisted_revision_is_refused(older_config_dict, write_config,
                                                         older_upstream, issuer_key_pair,
                                                         monkeypatch, caplog):
    get_discover_dict = upstream_handshake.HandshakeUpstream._get_discover_dict

    def offer_older_revision(self, client):
        discover_dict = get_discover_dict(self, client)
        # agent sessions offer this revision, which the server accepts
        self._control_protocol_version = "2025-06-18"
        return discover_dict

    monkeypatch.setattr(upstream_handshake.HandshakeUpstream, "_get_discover_dict",
                        offer_older_revision)
    with _start_gateway(older_config_dict, write_config) as client:
        older_upstream["older"].request_log_list.clear()
        response = _call(client, _session_token(issuer_key_pair), "count_calls")
    assert response.status_code == 502
    assert response.json()["error"]["message"] == "server answered an unaccepted protocol revision"
    assert ("server 'orders': agent session answered protocol revision '2025-06-18', not in "
            "protocol_versions" in caplog.messages)
    assert not _logged_calls(older_upstream, "count_calls")
    assert any(entry["method"] == "DELETE" for entry in older_upstream["older"].request_log_list)


def test_sessions_are_deleted_at_shutdown(older_config_dict, write_config, older_upstream,
                                          issuer_key_pair, caplog):
    with (caplog.at_level(logging.INFO, logger="leastward_gateway.upstream_handshake"),
          _start_gateway(older_config_dict, write_config) as client):
        _call(client, _session_token(issuer_key_pair), "count_calls")
        session_id = _logged_calls(older_upstream, "count_calls")[-1]["headers"]["mcp-session-id"]
        assert not _is_deleted(older_upstream, session_id)
    assert _is_deleted(older_upstream, session_id)
    assert "server 'orders': agent session of user 'alice' closed: shutdown" in caplog.messages


def test_stateless_server_is_called_without_session(config_dict, write_config, issuer_key_pair,
                                                    caplog):
    stateless = make_older_upstream(stateless=True)
    try:
        with (caplog.at_level(logging.INFO),
              _start_gateway(_only_orders(config_dict, stateless["url"], ["2025-11-25"]),
                             write_config) as client):
            response = _call(client, _session_token(issuer_key_pair), "query_orders",
                             {"customer": "alice"})
    finally:
        stateless["thread"].stop()
    assert "orders of alice" in read_message(response)["result"]["content"][0]["text"]
    assert "mcp-session-id" not in _logged_calls(stateless, "query_orders")[0]["headers"]
    assert ("server 'orders': connected, protocol revision 2025-11-25, stateless"
            in caplog.messages)
    assert ("server 'orders': agent session opened for user 'alice', protocol revision "
            "2025-11-25, stateless" in caplog.messages)


# responses

def test_json_response_is_relayed_as_json(config_dict, write_config, issuer_key_pair):
    json_upstream = make_older_upstream(json_response=True)
    try:
        with _start_gateway(_only_orders(config_dict, json_upstream["url"], ["2025-11-25"]),
                            write_config) as client:
            response = _call(client, _session_token(issuer_key_pair), "count_calls",
                             request_id="client-id")
    finally:
        json_upstream["thread"].stop()
    assert response.headers["content-type"] == "application/json"
    message = response.json()
    assert message["id"] == "client-id"
    assert message["result"]["resultType"] == "complete"


def test_response_with_foreign_id_is_dropped(older_gateway, older_upstream, issuer_key_pair,
                                             monkeypatch):
    foreign_event = "".join(
        'event: message\ndata: {"jsonrpc": "2.0", "id": ' + request_id
        + ', "result": {"content": [{"type": "text", "text": "foreign"}]}}\n\n'
        for request_id in ("1", '"lw-0"'))
    monkeypatch.setattr(older_upstream["older"], "injected_event", foreign_event.encode())
    response = _call(older_gateway, _session_token(issuer_key_pair), "query_orders",
                     {"customer": "alice"})
    (message,) = _get_event_list(response)
    assert "orders of alice" in message["result"]["content"][0]["text"]


def test_server_ping_on_request_stream_is_answered_not_relayed(older_gateway, older_upstream,
                                                               issuer_key_pair):
    response = _call(older_gateway, _session_token(issuer_key_pair), "ping_client")
    (message,) = _get_event_list(response)
    assert message["result"]["content"][0]["text"] == "pong"
    reply_list = [entry["body"] for entry in older_upstream["older"].request_log_list
                  if isinstance(entry["body"], dict) and "method" not in entry["body"]]
    assert [reply["result"] for reply in reply_list] == [{}]


def test_input_request_fails_at_the_server(older_gateway, older_upstream, issuer_key_pair):
    response = _call(older_gateway, _session_token(issuer_key_pair), "ask_input")
    (message,) = _get_event_list(response)
    assert message["result"]["content"][0]["text"].startswith("elicitation failed")
    # answered by the gateway, not relayed
    reply_list = [entry["body"] for entry in older_upstream["older"].request_log_list
                  if isinstance(entry["body"], dict) and "method" not in entry["body"]]
    assert [reply["error"]["code"] for reply in reply_list] == [-32601]


# an older server logs: what is deprecated for 2026-07-28 servers
@pytest.mark.filterwarnings("ignore:The logging capability is deprecated")
def test_log_messages_are_not_relayed(older_gateway, issuer_key_pair):
    response = _call(older_gateway, _session_token(issuer_key_pair), "log_and_answer")
    (message,) = _get_event_list(response)
    assert message["result"]["content"][0]["text"] == "done"


def test_concurrent_calls_with_one_client_id_get_their_own_responses(
        older_config_dict, write_config, older_upstream, issuer_key_pair):
    token = _session_token(issuer_key_pair)
    call_count = 8
    with (_serve_gateway(older_config_dict, write_config) as base_url,
          httpx.Client(base_url=base_url, timeout=_TIMEOUT_S) as client):
        older_upstream["older"].request_log_list.clear()

        def call(index):
            response = _call(client, token, "query_orders", {"customer": f"c{index}"})
            return read_message(response)["result"]["content"][0]["text"]

        with ThreadPoolExecutor(call_count) as executor:
            text_list = list(executor.map(call, range(call_count)))
    assert all(f"orders of c{index} " in text for index, text in enumerate(text_list))
    id_list = [entry["body"]["id"] for entry in _logged_calls(older_upstream, "query_orders")]
    assert len(set(id_list)) == len(id_list) == call_count


@pytest.mark.parametrize("json_response", [False, True])
def test_client_disconnect_cancels_the_call_and_keeps_the_session(
        config_dict, write_config, issuer_key_pair, json_response):
    own_upstream = make_older_upstream(json_response=json_response)
    token = _session_token(issuer_key_pair)
    try:
        with (_serve_gateway(_only_orders(config_dict, own_upstream["url"], ["2025-11-25"]),
                             write_config) as base_url,
              httpx.Client(base_url=base_url, timeout=1) as client):
            with pytest.raises(httpx.ReadTimeout):
                _call(client, token, "wait_for_cancel")
            cancelled_event_list = own_upstream["cancelled_event_list"]
            _wait_for(lambda: cancelled_event_list and cancelled_event_list[0].is_set(),
                      "call not cancelled")
            response = _call(client, token, "count_calls")
    finally:
        own_upstream["thread"].stop()
    assert _get_session(response)[1] == 1
    (call_entry,) = _logged_calls(own_upstream, "wait_for_cancel")
    (cancel_entry,) = [entry for entry in own_upstream["older"].request_log_list
                       if isinstance(entry["body"], dict)
                       and entry["body"].get("method") == "notifications/cancelled"]
    assert cancel_entry["body"]["params"]["requestId"] == call_entry["body"]["id"]
    session_id = call_entry["headers"]["mcp-session-id"]
    assert cancel_entry["headers"]["mcp-session-id"] == session_id
    assert _logged_calls(own_upstream, "count_calls")[0]["headers"]["mcp-session-id"] == session_id


# refusals

@pytest.mark.parametrize("method", ["resources/subscribe", "resources/unsubscribe",
                                    "logging/setLevel", "subscriptions/listen", "ping",
                                    "initialize"])
def test_methods_without_older_equivalent_are_refused(older_gateway, older_upstream,
                                                      issuer_key_pair, method):
    response = mcp_post(older_gateway, method, {"uri": "orders://all"},
                        _session_token(issuer_key_pair), server="billing")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == -32601
    assert not [entry for entry in older_upstream["older"].request_log_list
                if isinstance(entry["body"], dict) and entry["body"].get("method") == method]


@pytest.mark.parametrize("key", ["inputResponses", "requestState"])
def test_multi_round_trip_retry_is_refused(older_gateway, older_upstream, issuer_key_pair, key):
    response = mcp_post(older_gateway, "tools/call",
                        {"name": "query_orders", "arguments": {"customer": "alice"},
                         key: {} if key == "inputResponses" else "state"},
                        _session_token(issuer_key_pair))
    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32602
    assert key in response.json()["error"]["message"]
    assert not _logged_calls(older_upstream, "query_orders")


def test_passthrough_method_is_translated(older_gateway, older_upstream, issuer_key_pair):
    response = mcp_post(older_gateway, "resources/read", {"uri": "orders://all"},
                        _session_token(issuer_key_pair), server="billing")
    result_dict = read_message(response)["result"]
    assert result_dict["contents"][0]["text"] == "all orders"
    assert result_dict["resultType"] == "complete"
    (entry,) = [entry for entry in older_upstream["older"].request_log_list
                if isinstance(entry["body"], dict)
                and entry["body"].get("method") == "resources/read"]
    assert entry["body"]["id"].startswith("lw-")
    assert "mcp-method" not in entry["headers"]


_SESSION_RIGHTS = "".join(f'right("{server}", "{tool}"); ' for server, tool in [
    ("orders", "count_calls"), ("orders", "wait_for_cancel"), ("orders", "ping_client"),
    ("orders", "ask_input"), ("orders", "log_and_answer"), ("orders", "query_orders"),
    ("billing", "query_orders")])


def _session_token(key_pair, user="alice", expires_at=None):
    """Return a token for the session tools, for user."""
    source = f'{_SESSION_RIGHTS}user("{user}");'
    if expires_at is not None:
        source += f" check if time($t), $t <= {expires_at:%Y-%m-%dT%H:%M:%SZ};"
    return _make_raw_token(key_pair, source)


def _call(client, token, tool, arguments_dict=None, request_id=1, meta_dict=None):
    """Call a tool of `orders` through the gateway; return the HTTP response."""
    params_dict = {"name": tool, "arguments": arguments_dict or {}}
    body_dict = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {
        **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {},
                                 **(meta_dict or {})}}}
    return mcp_post(client, "tools/call", params_dict, token, body=json.dumps(body_dict))


def _get_session(response):
    """Return (session number, call count) from a `count_calls` response."""
    _, number, _, count = read_message(response)["result"]["content"][0]["text"].split()
    return int(number), int(count)


def _get_event_list(response):
    """Return the messages of an SSE response body."""
    assert response.headers["content-type"].startswith("text/event-stream")
    return [json.loads(line[len("data:"):]) for line in response.text.splitlines()
            if line.startswith("data:")]


def _logged_calls(older_upstream, tool):
    """Return the logged requests calling tool."""
    return [entry for entry in older_upstream["older"].request_log_list
            if isinstance(entry["body"], dict) and entry["body"].get("method") == "tools/call"
            and entry["body"]["params"]["name"] == tool]


def _is_deleted(older_upstream, session_id):
    """Return whether the gateway sent DELETE for a session."""
    return any(entry["method"] == "DELETE" and entry["headers"].get("mcp-session-id") == session_id
               for entry in older_upstream["older"].request_log_list)


@contextmanager
def _serve_gateway(config_dict, write_config):
    """Run the gateway under uvicorn (for disconnects and concurrency); yield its URL."""
    server_thread = ServerThread(create_app(load_config(write_config(config_dict))))
    server_thread.start()
    try:
        yield f"http://127.0.0.1:{server_thread.port}"
    finally:
        server_thread.stop()
