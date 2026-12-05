"""
Intention:
    Support for MCP (Model Context Protocol) servers on revisions before
    2026-07-28 (2025-03-26 to 2025-11-25, Streamable HTTP), when the
    operator lists those revisions for the server (`protocol_versions`):
    the gateway reaches them through the `initialize` handshake and keeps
    clients on 2026-07-28. Agent requests run in server sessions the gateway
    opens itself, one per token by default, so tokens never share
    server-side session state. Kept apart from `upstream`, so the support
    can be removed by deleting this module and its use in `app`.

Implementation details:
    - `HandshakeUpstream` extends `upstream.Upstream` through its extension
      points; everything else (supervision, reconnection, paging limits,
      schema checks) is the base class's.
    - control connection (discovery, tool list, change notifications):
      `mode="legacy"` (no `server/discover` probe) over its own HTTP
      client, created per connection. The discover result is built from
      the `initialize` result (`_get_discover_dict`); change notifications
      trigger refetches (`_watch`); a periodic ping detects a dead session
      (`_ping_forever`).
    - agent sessions, on the forwarding HTTP client (gateway credentials),
      opened at the first forwarded request of a key (`_open_session`,
      `_initialize`), with the session limits, and re-opened once when the
      server lost them (`_send_in_session`):
      - key: `leastward.sessions.get_session_key(token)` with `"session":
        "per_token"`, one key for every token with `"shared"`. Concurrent
        first requests of a key open one session (a lock per key).
      - closed (DELETE) once every token seen with the key has expired (or its
        expiry cannot be read), or after `session_idle_seconds` without a
        request in flight, checked every `_REAP_INTERVAL_S` while the control
        connection is up; or on eviction; or at shutdown. Calls in flight
        finish first: a closed session takes no new request, and is deleted
        when its last one ends. A session without an id (stateless server) is
        only forgotten: no DELETE. Each opening and closing is logged (INFO)
        with the token's `user` and the reason. `"shared"` has no limits and
        no closing but at shutdown or loss.
    - requests and responses are translated between 2026-07-28 and the
      session's revision in `forward` (`_translate_request`,
      `_read_response`, `_translate_response`).

Usage tips:
    upstream = HandshakeUpstream(config.server_by_name_dict["orders"])
    await task_group.start(upstream.run)   # as for `Upstream`
    response = await upstream.forward(request, body_dict, token)
"""

import json
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from importlib.metadata import version

import anyio
import httpx2
from leastward.resource_server import get_user, is_expired
from leastward.sessions import get_session_key
from mcp.client.streamable_http import MCP_SESSION_ID
from mcp.shared.inbound import MCP_PROTOCOL_VERSION_HEADER
from mcp_types import SERVER_INFO_META_KEY, ToolListChangedNotification
from mcp_types.jsonrpc import INVALID_PARAMS, METHOD_NOT_FOUND
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from starlette.responses import StreamingResponse

from leastward_gateway.upstream import (
    UPSTREAM_ERROR_CODE,
    ForwardError,
    Upstream,
    UpstreamError,
    describe_error,
)

logger = logging.getLogger(__name__)

_PING_INTERVAL_S = 60
_PING_TIMEOUT_S = 10
_REAP_INTERVAL_S = 10
# DELETE, notifications/cancelled, answers to server requests
_NOTIFY_TIMEOUT_S = 5
# 2026-07-28 capabilities kept from an older server's
_MODERN_CAPABILITY_SET = {"completions", "experimental", "extensions", "prompts", "resources",
                          "tools"}
_CHANGE_CAPABILITY_SET = {"listChanged", "subscribe"}
_REFUSED_METHOD_SET = {"initialize", "ping", "logging/setLevel", "resources/subscribe",
                       "resources/unsubscribe", "subscriptions/listen"}
_INPUT_PARAM_SET = {"inputResponses", "requestState"}
_ENVELOPE_META_PREFIX = "io.modelcontextprotocol/"
_SHARED_SESSION_KEY = None
_CLIENT_INFO = {"name": "leastward-gateway", "version": version("leastward-gateway")}
# nginx's "client closed request": the agent never reads it
_CLIENT_CLOSED_STATUS = 499


@dataclass(eq=False)
class _AgentSession:
    """A server session the gateway opened for one key."""

    key: object
    user: str | None
    session_id: str | None
    protocol_version: str
    # tokens seen with the key, by revocation ids
    token_by_id_dict: dict = field(default_factory=dict)
    last_used: float = 0
    in_flight: int = 0
    # takes no new request; deleted once in_flight is 0 (not when lost)
    is_closed: bool = False
    is_lost: bool = False

    @property
    def header_list(self):
        """Headers of a request in this session.

        `MCP-Protocol-Version` with the session's revision (an SDK 2.3
        server routes on it alone) and `Mcp-Session-Id`; no `Mcp-Method`,
        `Mcp-Name` or `Mcp-Param-*` (the server reads the body only, the
        part the gateway authorized).
        """
        header_list = [(MCP_PROTOCOL_VERSION_HEADER, self.protocol_version)]
        if self.session_id is not None:
            header_list.append((MCP_SESSION_ID, self.session_id))
        return header_list


class HandshakeUpstream(Upstream):
    """One MCP server behind the gateway, on a revision before 2026-07-28."""

    def __init__(self, server_config):
        super().__init__(server_config)
        # set by change notifications; created per connection
        self._tools_changed = None
        self._is_control_stateful = False
        self._control_protocol_version = None
        self._session_by_key_dict = {}
        self._lock_by_key_dict = {}
        self._opening_count = 0
        self._request_count = 0

    # control connection

    @asynccontextmanager
    async def _connect(self):
        self._tools_changed = anyio.Event()
        self._is_control_stateful = False
        async with self._make_http_client() as control_http_client:
            control_http_client.event_hooks = {"response": [self._record_session_id]}
            self._control_http_client = control_http_client
            async with super()._connect():
                yield

    def _get_client_options(self):
        return {"mode": "legacy", "message_handler": self._handle_message}

    def _get_discover_dict(self, client):
        """Check the negotiated revision; build a discover result from `initialize`.

        The revision the server answers to `initialize` must be in
        `protocol_versions`, otherwise connecting fails, and so does a
        server that only speaks 2026-07-28. In the discover result,
        `supportedVersions` are the gateway's (2026-07-28), `instructions`
        are kept and `serverInfo` goes to `_meta`. Capabilities keep the
        2026-07-28 ones without `listChanged`, `subscribe` (no
        `subscriptions/listen` before 2026-07-28) and `logging` (log
        messages of older servers are not relayed); `tasks` (2025-11-25
        only) is dropped.

        Raises:
            UpstreamError: The server answered a revision not listed in
                `protocol_versions`.
        """
        protocol_versions = self.config.handshake.protocol_versions
        initialize_result = client.session.initialize_result
        if initialize_result is None or client.protocol_version not in protocol_versions:
            raise UpstreamError(f"server {self.config.name!r} answered protocol revision "
                                f"{client.protocol_version}, not in protocol_versions "
                                f"{list(protocol_versions)!r}")
        self._control_protocol_version = client.protocol_version

        initialize_dict = initialize_result.model_dump(by_alias=True, exclude_none=True,
                                                       mode="json")
        capability_dict = {}
        for name, value in initialize_dict["capabilities"].items():
            if name not in _MODERN_CAPABILITY_SET:
                continue
            if name in ("prompts", "resources", "tools"):
                value = {key: item for key, item in value.items()
                         if key not in _CHANGE_CAPABILITY_SET}
            capability_dict[name] = value

        discover_dict = {"supportedVersions": list(MODERN_PROTOCOL_VERSIONS),
                         "capabilities": capability_dict}
        if "instructions" in initialize_dict:
            discover_dict["instructions"] = initialize_dict["instructions"]
        discover_dict["_meta"] = {SERVER_INFO_META_KEY: initialize_dict["serverInfo"]}
        return discover_dict

    def _describe_connection(self):
        """Return the revision and whether the server keeps a session.

        A session is seen as an `Mcp-Session-Id` in a response of the
        control HTTP client (`_record_session_id`).
        """
        return (f"{super()._describe_connection()}, "
                f"{'stateful' if self._is_control_stateful else 'stateless'}")

    def _prepare_tool(self, tool):
        """Check one listed tool and return its wire dict, without `execution`.

        `execution` is 2025-11-25 only, not in the 2026-07-28 `Tool`; tools
        with `execution.taskSupport: "required"` are left out (the gateway
        runs no tasks).
        """
        if tool.execution is not None and tool.execution.task_support == "required":
            return None, "requires task execution"
        tool_dict, reason = super()._prepare_tool(tool)
        if tool_dict is not None:
            tool_dict.pop("execution", None)
        return tool_dict, reason

    async def _watch(self):
        """Ping, close stale agent sessions, refetch tools on changes, until cancelled.

        Change notifications reach the `Client`'s `message_handler` (on the
        GET stream the SDK opens); each `notifications/tools/list_changed`
        triggers a refetch, whatever `capabilities.tools.listChanged` says
        (SDKs send it while declaring `false`). A failed refresh keeps the
        previous list. A stateless server opens no GET stream: its tool
        changes are seen on reconnect only.

        Raises:
            UpstreamError: A ping failed: the connection must be renewed.
        """
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(self._ping_forever)
            task_group.start_soon(self._reap_forever)
            while True:
                await self._tools_changed.wait()
                # replaced before refreshing: a change during the refresh refetches again
                self._tools_changed = anyio.Event()
                try:
                    await self.refresh_tools()
                except UpstreamError:
                    logger.warning("server %r: tool list refresh failed, keeping the previous "
                                   "list", self.config.name, exc_info=True)

    async def _ping_forever(self):
        """Ping the server every `_PING_INTERVAL_S`.

        Detects a dead session, which the SDK's GET stream does not report:
        a ping not answered within `_PING_TIMEOUT_S`, or failed, makes `run`
        reconnect.

        Raises:
            UpstreamError: The server did not answer in time, or failed.
        """
        while True:
            await anyio.sleep(_PING_INTERVAL_S)
            try:
                with anyio.fail_after(_PING_TIMEOUT_S):
                    await self._client.session.send_ping()
            # broad on purpose: timeout, transport, protocol and HTTP errors
            except Exception as error:
                # only logged by the reconnection loop, which names the server
                raise UpstreamError(f"ping failed: {describe_error(error)}") from error

    async def _record_session_id(self, response):
        """Response hook of the control HTTP client: note a server session."""
        if MCP_SESSION_ID in response.headers:
            self._is_control_stateful = True

    async def _handle_message(self, message):
        """Message handler of the control connection."""
        if isinstance(message, ToolListChangedNotification):
            self._tools_changed.set()

    # forwarding

    async def forward(self, request, body_dict, token):
        """Forward an authorized request in the token's agent session.

        Refused: methods 2026-07-28 removed or the gateway owns
        (`initialize`, `ping`, `logging/setLevel`, `resources/subscribe`,
        `resources/unsubscribe`) and `subscriptions/listen` (-32601);
        `params.inputResponses` and `params.requestState` (-32602): an older
        server never asks for input this way.

        Only the POST response stream of the request is read. JSON in, JSON
        out; SSE in, SSE out with the response as the only event. A stream
        ending without the response gives a JSON-RPC error (-32000) in the
        body, the status being sent.

        An agent closing its request (before the server answered, or while
        its stream is open) sends `notifications/cancelled` with the gateway
        id in the session, then the gateway closes the server's stream
        itself (a TS server never answers a cancelled request). The session
        stays open. Before the server's response headers, the agent's
        disconnect is watched on the request's ASGI channel; afterwards
        Starlette's `StreamingResponse` cancels the relay.

        Args:
            request (starlette.requests.Request): The agent's request, watched
                for a disconnect.
            body_dict (dict): Its parsed JSON-RPC body (2026-07-28).
            token (Biscuit): Its verified token, which selects the session.

        Returns:
            starlette.responses.Response: The server's response, translated.

        Raises:
            ForwardError: The request is refused for older servers, no
                session can be opened, or the server failed it.
        """
        method = body_dict["method"]
        if method in _REFUSED_METHOD_SET:
            raise ForwardError(f"Method not found: {method}", code=METHOD_NOT_FOUND,
                               status_code=None)
        params_dict = body_dict.get("params")
        input_key_list = sorted(_INPUT_PARAM_SET & params_dict.keys()) if params_dict else []
        if input_key_list:
            raise ForwardError(f"{', '.join(input_key_list)} not accepted: the server never "
                               "asks for input this way", code=INVALID_PARAMS, status_code=None)

        upstream_body_dict = _translate_request(body_dict, self._make_request_id())
        exchange = await _run_until_disconnect(request, self._send_in_session,
                                               upstream_body_dict, token)
        if exchange is None:
            raise ForwardError("request cancelled by the client",
                               status_code=_CLIENT_CLOSED_STATUS)
        session, response = exchange
        is_sse = response.headers.get("content-type", "").startswith("text/event-stream")
        state_dict = {"is_done": False}

        async def relay():
            message = await self._read_response(response, upstream_body_dict["id"],
                                                session.header_list)
            state_dict["is_done"] = True
            if message is None:
                logger.warning("server %r: stream ended without a response to %s",
                               self.config.name, method)
            yield _encode(_translate_response(message, body_dict["id"]), is_sse)

        async def close():
            with anyio.CancelScope(shield=True):
                if not state_dict["is_done"]:
                    await self._cancel_request(session, upstream_body_dict["id"])
                await response.aclose()
                await self._release(session)

        if is_sse:
            header_dict = {"Content-Type": "text/event-stream", "X-Accel-Buffering": "no"}
        else:
            header_dict = {"Content-Type": "application/json"}
        return _RelayResponse(relay(), close, headers=header_dict)

    def _make_request_id(self):
        """Return a new gateway id.

        `"lw-<n>"`, unique per server, disjoint from the SDK client's
        integer ids: clients may reuse ids, older revisions forbid it within
        a session.
        """
        self._request_count += 1
        return f"lw-{self._request_count}"

    async def _send_in_session(self, body_dict, token):
        """Post a translated request in the token's session, re-opening a lost one once.

        A 404 or 400 answer to a request carrying a session id means the
        server dropped the session (both SDKs answer 400 at the transport
        level only, before dispatching): the session is forgotten
        (WARNING), a new one is opened and the request is sent once more. A
        second loss, and other statuses than 200, give 502 (401/403: the
        server rejected the gateway's credentials). Concurrent failures for
        one key forget the session once, so one new session is opened.

        Returns:
            tuple[_AgentSession, httpx2.Response]: The session (released by
            the caller) and its open 200 response.

        Raises:
            ForwardError: No session can be opened, or the server failed.
        """
        key = (_SHARED_SESSION_KEY if self.config.handshake.session == "shared"
               else get_session_key(token))
        for _ in range(2):
            session = await self._acquire_session(key, token)
            try:
                response = await self._post(body_dict, session.header_list)
            except anyio.get_cancelled_exc_class():
                with anyio.CancelScope(shield=True):
                    await self._cancel_request(session, body_dict["id"])
                    await self._release(session)
                raise
            except ForwardError:
                await self._release(session)
                raise

            if response.status_code in (400, 404) and session.session_id is not None:
                await response.aclose()
                self._forget_lost(session, response.status_code)
                await self._release(session)
                continue
            if response.status_code != 200:
                await response.aclose()
                await self._release(session)
                _raise_for_status(response)
            return session, response

        logger.warning("server %r: agent session of user %r lost again, giving up",
                       self.config.name, session.user)
        raise ForwardError("server lost the session")

    async def _read_response(self, response, request_id, header_list):
        """Read a POST response stream until the response to request_id.

        Server requests on the stream are answered (in the session of
        header_list), never relayed; notifications (progress, log messages)
        and responses with other ids are dropped.

        Returns:
            dict | None: The JSON-RPC response, or None if the stream ended
            without it.
        """
        async for data in _iterate_data(response):
            try:
                parsed = json.loads(data)
            except ValueError:
                continue
            for message in parsed if isinstance(parsed, list) else [parsed]:
                if not isinstance(message, dict):
                    continue
                if "method" in message:
                    if "id" in message:
                        await self._answer_server_request(message, header_list)
                    continue
                if message.get("id") == request_id and ("result" in message
                                                        or "error" in message):
                    return message
        return None

    async def _answer_server_request(self, message, header_list):
        """Answer a server request: `ping` with an empty result, others with -32601."""
        if message["method"] == "ping":
            reply_dict = {"jsonrpc": "2.0", "id": message["id"], "result": {}}
        else:
            reply_dict = {"jsonrpc": "2.0", "id": message["id"],
                          "error": {"code": METHOD_NOT_FOUND,
                                    "message": f"Method not found: {message['method']}"}}
        await self._notify(reply_dict, header_list)

    async def _cancel_request(self, session, request_id):
        """Send notifications/cancelled for a request of the session."""
        if session.is_lost:
            return
        await self._notify({"jsonrpc": "2.0", "method": "notifications/cancelled",
                            "params": {"requestId": request_id,
                                       "reason": "the client closed the request"}},
                           session.header_list)

    async def _notify(self, body_dict, header_list):
        """Post a message whose answer does not matter, within `_NOTIFY_TIMEOUT_S`."""
        with anyio.move_on_after(_NOTIFY_TIMEOUT_S, shield=True):
            try:
                response = await self._post(body_dict, header_list)
            except ForwardError:
                return
            await response.aclose()

    # agent sessions

    async def _acquire_session(self, key, token):
        """Return the open session of key, opened if needed, with one more request in flight.

        Raises:
            ForwardError: The session cannot be opened.
        """
        session = self._session_by_key_dict.get(key)
        if session is None:
            lock = self._lock_by_key_dict.setdefault(key, anyio.Lock())
            try:
                async with lock:
                    session = self._session_by_key_dict.get(key)
                    if session is None:
                        session = await self._open_session(key, token)
                        self._session_by_key_dict[key] = session
            finally:
                if not lock.locked() and not lock.statistics().tasks_waiting:
                    self._lock_by_key_dict.pop(key, None)

        # read before counting the request: an error leaves the session as it was
        token_id = None if key is _SHARED_SESSION_KEY else tuple(token.revocation_ids)
        session.in_flight += 1
        session.last_used = anyio.current_time()
        if token_id is not None:
            session.token_by_id_dict.setdefault(token_id, token)
        return session

    async def _release(self, session):
        """End a request of the session; delete a closed session left without any."""
        session.in_flight -= 1
        session.last_used = anyio.current_time()
        if session.is_closed and not session.in_flight and not session.is_lost:
            await self._delete_session(session)

    async def _open_session(self, key, token):
        """Open an agent session within the limits.

        Limits, for sessions with an id under `"per_token"`: a user (the
        token's `user` fact; tokens without one count as one user) at
        `max_sessions_per_user` gets their least recently used session
        evicted; then, at `max_sessions` (openings in progress included), a
        new session is refused (503, -32000, WARNING) rather than evicting
        another user's.

        Raises:
            ForwardError: The server cap is reached (503), or the server
                failed or answered an unlisted revision (502).
        """
        user = get_user(token) if key is not _SHARED_SESSION_KEY else None
        handshake = self.config.handshake
        if key is not _SHARED_SESSION_KEY:
            user_session_list = sorted(
                (session for session in self._session_by_key_dict.values()
                 if session.user == user and session.session_id is not None),
                key=lambda session: session.last_used)
            while len(user_session_list) >= handshake.max_sessions_per_user:
                await self._close_session(user_session_list.pop(0), "evicted, "
                                          "max_sessions_per_user reached")
            stateful_count = sum(session.session_id is not None
                                 for session in self._session_by_key_dict.values())
            if stateful_count + self._opening_count >= handshake.max_sessions:
                logger.warning("server %r: agent session refused for user %r: max_sessions "
                               "reached", self.config.name, user)
                raise ForwardError("too many sessions at the server, retry later",
                                   status_code=503)

        self._opening_count += 1
        try:
            session = await self._initialize(key, user)
        finally:
            self._opening_count -= 1
        logger.info("server %r: agent session opened for user %r, protocol revision %s, %s",
                    self.config.name, user, session.protocol_version,
                    "stateful" if session.session_id is not None else "stateless")
        return session

    async def _initialize(self, key, user):
        """Run the handshake of a new session.

        `initialize` offering the control connection's revision (no client
        capabilities: no sampling, elicitation or roots), then
        `notifications/initialized`. The answered revision is the
        session's; one not in `protocol_versions` refuses the request (502,
        WARNING). The `Mcp-Session-Id` of the answer is the session (none
        for a stateless server). No GET stream.

        Raises:
            ForwardError: The server failed, or answered an unlisted revision.
        """
        request_id = self._make_request_id()
        response = await self._post(
            {"jsonrpc": "2.0", "id": request_id, "method": "initialize",
             "params": {"protocolVersion": self._control_protocol_version,
                        "capabilities": {}, "clientInfo": _CLIENT_INFO}}, [])
        session = _AgentSession(key, user, response.headers.get(MCP_SESSION_ID),
                                self._control_protocol_version)
        try:
            if response.status_code != 200:
                _raise_for_status(response)
            message = await self._read_response(response, request_id, session.header_list)
            await response.aclose()
            result_dict = message.get("result") if message is not None else None
            if not isinstance(result_dict, dict):
                logger.warning("server %r: agent session refused: %r", self.config.name,
                               message)
                raise ForwardError("server refused the session")
            protocol_version = result_dict.get("protocolVersion")
            if protocol_version not in self.config.handshake.protocol_versions:
                logger.warning("server %r: agent session answered protocol revision %r, not in "
                               "protocol_versions", self.config.name, protocol_version)
                raise ForwardError("server answered an unaccepted protocol revision")
            session.protocol_version = protocol_version

            response = await self._post({"jsonrpc": "2.0", "method": "notifications/initialized"},
                                        session.header_list)
            await response.aclose()
            if not 200 <= response.status_code < 300:
                _raise_for_status(response)
        except BaseException:
            with anyio.CancelScope(shield=True):
                await response.aclose()
                await self._delete_session(session)
            raise
        return session

    def _forget_lost(self, session, status_code):
        """Forget a session the server dropped, once for concurrent failures."""
        if self._session_by_key_dict.get(session.key) is session:
            del self._session_by_key_dict[session.key]
        if session.is_lost:
            return
        session.is_lost = True
        session.is_closed = True
        logger.warning("server %r: agent session of user %r lost (HTTP %s), opening a new one",
                       self.config.name, session.user, status_code)

    async def _close_session(self, session, reason):
        """Close a session: no new request; deleted once none is in flight."""
        if self._session_by_key_dict.get(session.key) is session:
            del self._session_by_key_dict[session.key]
        if session.is_closed:
            return
        session.is_closed = True
        logger.info("server %r: agent session of user %r closed: %s", self.config.name,
                    session.user, reason)
        if not session.in_flight:
            await self._delete_session(session)

    async def _delete_session(self, session):
        """Send DELETE for a session with an id, within `_NOTIFY_TIMEOUT_S`."""
        if session.session_id is None:
            return
        with anyio.move_on_after(_NOTIFY_TIMEOUT_S, shield=True):
            try:
                response = await self._http_client.request("DELETE", self.config.url,
                                                           headers=session.header_list)
            except httpx2.HTTPError as error:
                logger.debug("server %r: DELETE failed: %s", self.config.name,
                             describe_error(error))
                return
            # 405 from a server that does not delete sessions: nothing to do
            logger.debug("server %r: DELETE answered %s", self.config.name, response.status_code)

    async def _reap_forever(self):
        """Close idle sessions and those of expired tokens, every `_REAP_INTERVAL_S`."""
        idle_s = self.config.handshake.session_idle_seconds
        while True:
            await anyio.sleep(_REAP_INTERVAL_S)
            now = anyio.current_time()
            for session in list(self._session_by_key_dict.values()):
                if session.key is _SHARED_SESSION_KEY:
                    continue
                if not session.in_flight and now - session.last_used >= idle_s:
                    await self._close_session(session, "idle")
                elif all(self._is_expired(token) for token in session.token_by_id_dict.values()):
                    await self._close_session(session, "token expired")

    def _is_expired(self, token):
        """Whether a token kept by a session has expired; an error of the core counts as expired.

        The reaper runs in the control connection's task group: an exception
        would drop the connection at every pass while the session lasts.
        """
        try:
            return is_expired(token)
        except Exception:
            logger.exception("server %r: cannot read the expiry of a session's token",
                             self.config.name)
            return True

    async def _close(self):
        """Close every agent session, at shutdown."""
        session_list = list(self._session_by_key_dict.values())
        self._session_by_key_dict.clear()
        with anyio.move_on_after(_NOTIFY_TIMEOUT_S, shield=True):
            async with anyio.create_task_group() as task_group:
                for session in session_list:
                    session.is_closed = True
                    logger.info("server %r: agent session of user %r closed: shutdown",
                                self.config.name, session.user)
                    task_group.start_soon(self._delete_session, session)


class _RelayResponse(StreamingResponse):
    """A streaming response running a cleanup however it ends.

    The cleanup also runs when the agent disconnects before the body
    iterator started, which a `finally` in the iterator would miss.
    """

    def __init__(self, content, close, **kwargs):
        super().__init__(content, **kwargs)
        self._close = close

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._close()


async def _run_until_disconnect(request, async_fn, *args):
    """Run async_fn, unless the agent disconnects first.

    Returns:
        The result of async_fn, or None if the agent disconnected first
        (async_fn was cancelled).

    Raises:
        ForwardError: Raised by async_fn.
    """
    outcome_list = []

    async with anyio.create_task_group() as task_group:
        async def run():
            try:
                outcome_list.append(await async_fn(*args))
            except ForwardError as error:
                outcome_list.append(error)
            task_group.cancel_scope.cancel()

        async def watch_disconnect():
            while (await request.receive())["type"] != "http.disconnect":
                pass
            task_group.cancel_scope.cancel()

        task_group.start_soon(run)
        task_group.start_soon(watch_disconnect)

    if not outcome_list:
        return None
    if isinstance(outcome_list[0], ForwardError):
        raise outcome_list[0]
    return outcome_list[0]


def _raise_for_status(response):
    """Raise the ForwardError of a server answer other than success.

    Raises:
        ForwardError: Always.
    """
    if response.status_code in (401, 403):
        raise ForwardError("server rejected the gateway's credentials")
    raise ForwardError(f"server answered HTTP {response.status_code}")


def _translate_request(body_dict, request_id):
    """Return a 2026-07-28 request as sent to an older server, with request_id.

    `params._meta` loses the `io.modelcontextprotocol/*` envelope (it
    describes the agent's client, not the session) and `progressToken`
    (progress is not relayed); other keys stay. Name and arguments are
    unchanged: what was authorized.
    """
    upstream_body_dict = {"jsonrpc": "2.0", "id": request_id, "method": body_dict["method"]}
    if "params" in body_dict:
        params_dict = dict(body_dict["params"])
        meta_dict = params_dict.get("_meta")
        if isinstance(meta_dict, dict):
            meta_dict = {key: value for key, value in meta_dict.items()
                         if not key.startswith(_ENVELOPE_META_PREFIX) and key != "progressToken"}
            if meta_dict:
                params_dict["_meta"] = meta_dict
            else:
                del params_dict["_meta"]
        upstream_body_dict["params"] = params_dict
    return upstream_body_dict


def _translate_response(message, client_id):
    """Return the server's response for the client, or an error if there is none.

    The response gets the client's id, and `resultType: "complete"` is
    added to a result without one; no response gives -32000.
    """
    if message is None:
        return {"jsonrpc": "2.0", "id": client_id,
                "error": {"code": UPSTREAM_ERROR_CODE, "message": "server sent no response"}}
    if "error" in message:
        return {"jsonrpc": "2.0", "id": client_id, "error": message["error"]}
    result = message["result"]
    if isinstance(result, dict) and "resultType" not in result:
        result = {"resultType": "complete", **result}
    return {"jsonrpc": "2.0", "id": client_id, "result": result}


def _encode(message, is_sse):
    """Encode a JSON-RPC message as a JSON body or one SSE event."""
    data = json.dumps(message, separators=(",", ":"))
    if is_sse:
        return f"event: message\ndata: {data}\n\n".encode()
    return data.encode()


async def _iterate_data(response):
    """Yield the JSON texts of a response: its body, or the data of its SSE events."""
    if not response.headers.get("content-type", "").startswith("text/event-stream"):
        yield (await response.aread()).decode("utf-8", errors="replace")
        return

    data_list = []
    async for line in response.aiter_lines():
        if not line:
            if data_list:
                yield "\n".join(data_list)
                data_list = []
            continue
        name, _, value = line.partition(":")
        if name == "data":
            data_list.append(value.removeprefix(" "))

    if data_list:
        yield "\n".join(data_list)
