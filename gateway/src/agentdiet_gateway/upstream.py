"""
Intention:
    Represent one MCP (Model Context Protocol) server behind the gateway: keep
    its discover result and tool list (with the input schemas used for
    authorization) up to date, and forward authorized requests to it with the
    gateway's own credentials. This module handles servers on protocol
    revision 2026-07-28; `upstream_handshake` extends it for older ones.

Implementation details:
    - `run` is one long-lived task per server (started with
      `TaskGroup.start`). It owns an `httpx2` client that carries the
      gateway's bearer token for that server (if configured) and forwards
      agent requests, and an SDK `Client` over it (the control connection),
      for discovery, the tool list and change notifications.
    - supervision: the SDK runs each request (the `subscriptions/listen`
      stream included) in its transport task group without catching
      transport errors, so a server that drops a connection crashes that
      group and cancels the task holding the `Client`. Holding it in a task
      per server keeps the crash away from the gateway's lifespan and the
      other servers. After a crash, or a failed reconnection, `run` logs a
      one-line warning with the reason (the traceback at DEBUG), waits
      `_RECONNECT_DELAY_S` and connects again (discovery and
      tool list refetched); the previous discover result and tool list
      stay in use meanwhile, and `forward` keeps its HTTP client.
    - the first connection must succeed: before `task_status.started()`,
      failures raise `UpstreamError` from `TaskGroup.start`, so the gateway
      fails to start. Each connection is logged (INFO).
    - the server must speak protocol revision 2026-07-28: connecting fails
      when the SDK's version negotiation falls back to the `initialize`
      handshake, so an older server is never used silently.
    - tools are fetched page by page (SDK response cache off), at most
      `_MAX_TOOL_PAGES` pages; more pages, or a cursor returned twice, fail
      the refresh. A tool name listed twice leaves that tool out, so the
      schema calls are checked against is the one the server runs. Tools
      whose `inputSchema` is not a valid JSON Schema, or whose
      `x-mcp-header` annotations are invalid (the spec says clients MUST
      drop them), are left out, so they can be neither listed nor called.
      Each kept tool has a compiled validator; `$ref` resolves only within
      the schema (empty registry, no network fetch).
    - when the server declares `tools.listChanged`, `run` keeps a
      `subscriptions/listen` stream open and refetches the list on each
      change notification; after a failure it waits `_RELISTEN_DELAY_S` and
      listens again. A failed refresh keeps the previous list.
    - `forward` posts an authorized request (the parsed body re-serialized,
      so the server receives exactly what was authorized) with the MCP
      routing headers and `Mcp-Param-*` headers of the agent's request, and
      the gateway's credentials, and returns a Starlette response streaming
      the server's answer (JSON or SSE) back. When the agent closes its
      stream, the server's stream is closed too (cancellation). It raises
      `ForwardError` (JSON-RPC error code, message for the agent, HTTP
      status) when the request cannot be forwarded: an unreachable server,
      or one answering 401/403 (it rejected the gateway's credentials),
      gives 502. `forward` is revision-specific, so the HTTP layer
      (`app`) is not.
    - extension points for `upstream_handshake.HandshakeUpstream`, each
      with the 2026-07-28 behavior here: `_get_client_options` (SDK
      `Client` options), `_get_discover_dict` (from the connected client),
      `_describe_connection` (connection log), `_prepare_tool` (checks and
      wire shape of one tool), `_watch` (what runs while connected),
      `_close` (run once when `run` ends, the HTTP client still open),
      `forward`, and `_control_http_client` (the HTTP client of the control
      connection, the forwarding one here). Removing handshake support
      leaves them as plain methods.

Usage tips:
    async with anyio.create_task_group() as task_group:
        upstream = Upstream(config.server_by_name_dict["orders"])
        await task_group.start(upstream.run)
        upstream.tool_by_name_dict["query_orders"].tool_dict["inputSchema"]
        task_group.cancel_scope.cancel()   # disconnect
"""

import json
import logging
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass

import anyio
import httpx2
from jsonschema import SchemaError
from jsonschema.validators import validator_for
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.client.subscriptions import ListenNotSupportedError
from mcp.shared.inbound import (
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PARAM_HEADER_PREFIX,
    MCP_PROTOCOL_VERSION_HEADER,
    find_invalid_x_mcp_header,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from referencing import Registry
from starlette.responses import StreamingResponse

logger = logging.getLogger(__name__)

_RELISTEN_DELAY_S = 5
_RECONNECT_DELAY_S = 5
_MAX_TOOL_PAGES = 64
# implementation-defined JSON-RPC error code for server failures
UPSTREAM_ERROR_CODE = -32000
_FORWARDED_HEADER_SET = {MCP_PROTOCOL_VERSION_HEADER.lower(), MCP_METHOD_HEADER.lower(),
                         MCP_NAME_HEADER.lower()}
_PARAM_HEADER_PREFIX = MCP_PARAM_HEADER_PREFIX.lower()


class UpstreamError(Exception):
    """A server behind the gateway cannot be reached or is not usable."""


class ForwardError(Exception):
    """A request is not forwarded, or the server failed it.

    Attributes:
        code (int): JSON-RPC error code for the agent.
        message (str): Error message for the agent.
        status_code (int | None): HTTP status; None for the SDK's code to
            status table.
    """

    def __init__(self, message, code=UPSTREAM_ERROR_CODE, status_code=502):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass(frozen=True)
class ToolEntry:
    """A tool in `tools/list` wire shape, with its input validator."""

    tool_dict: dict
    validator: object


class Upstream:
    """One MCP server behind the gateway."""

    def __init__(self, server_config):
        self.config = server_config
        self.discover_dict = None
        self.tool_by_name_dict = {}
        self.tool_list_ttl_ms = 0
        self._http_client = None
        self._control_http_client = None
        self._client = None

    @property
    def notifies_tool_changes(self):
        """Whether the server declares `tools.listChanged`."""
        tools_dict = self.discover_dict.get("capabilities", {}).get("tools") or {}
        return bool(tools_dict.get("listChanged"))

    async def run(self, *, task_status=anyio.TASK_STATUS_IGNORED):
        """Connect, then keep the server's state up to date until cancelled.

        Reports started once the first connection has the discover result
        and the tool list; reconnects after later failures.

        Raises:
            UpstreamError: The first connection fails: the server cannot be
                reached, does not speak an accepted revision, or its tools
                cannot be listed.
        """
        async with self._make_http_client() as http_client:
            self._http_client = http_client
            self._control_http_client = http_client
            try:
                await self._connect_forever(task_status)
            finally:
                await self._close()

    async def _connect_forever(self, task_status):
        """Hold the control connection, reconnecting after failures."""
        is_started = False
        while True:
            try:
                async with self._connect():
                    logger.info("server %r: connected, %s", self.config.name,
                                self._describe_connection())
                    if not is_started:
                        task_status.started()
                        is_started = True
                    await self._watch()
            # broad on purpose: the SDK raises transport, protocol and HTTP
            # errors, in exception groups when its task group crashed
            except Exception as error:
                if not is_started:
                    if isinstance(error, UpstreamError):
                        raise
                    raise UpstreamError(f"server {self.config.name!r} at "
                                        f"{self.config.url}: cannot connect: "
                                        f"{describe_error(error)}") from error
                # an expected event (server restarted, session expired): the
                # reason on one line, the traceback for debugging only
                logger.warning("server %r: connection lost (%s), reconnecting in %s s",
                               self.config.name, describe_error(error), _RECONNECT_DELAY_S)
                logger.debug("server %r: connection lost", self.config.name, exc_info=True)
            finally:
                self._client = None
            await anyio.sleep(_RECONNECT_DELAY_S)

    async def _close(self):
        """Release what forwarding holds, once `run` ends (nothing here)."""

    def _make_http_client(self):
        """Return an HTTP client carrying the gateway's credentials for the server."""
        header_dict = {}
        if self.config.bearer_token is not None:
            header_dict["Authorization"] = f"Bearer {self.config.bearer_token}"
        return create_mcp_http_client(headers=header_dict)

    @asynccontextmanager
    async def _connect(self):
        """Hold an SDK client with a fresh discover result and tool list.

        Raises:
            UpstreamError: The server does not speak an accepted revision,
                or its tools cannot be listed.
        """
        async with Client(streamable_http_client(self.config.url,
                                                 http_client=self._control_http_client),
                          cache=None, **self._get_client_options()) as client:
            discover_dict = self._get_discover_dict(client)
            self._client = client
            self.discover_dict = discover_dict
            await self.refresh_tools()
            yield

    def _get_client_options(self):
        """Return the SDK `Client` options of the control connection."""
        return {}

    def _get_discover_dict(self, client):
        """Return the server's discover result, checking its revision.

        Raises:
            UpstreamError: The server does not speak 2026-07-28.
        """
        discover_result = client.session.discover_result
        if discover_result is None or client.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            raise UpstreamError(f"server {self.config.name!r} does not speak protocol "
                                f"revision {', '.join(MODERN_PROTOCOL_VERSIONS)}")
        return discover_result.model_dump(by_alias=True, exclude_none=True, mode="json")

    def _describe_connection(self):
        """Return how the control connection is established, for the log."""
        return f"protocol revision {self._client.protocol_version}"

    async def refresh_tools(self):
        """Fetch the full tool list and replace the cached one.

        Raises:
            UpstreamError: The tools cannot be listed: the server failed, or
                returned more than `_MAX_TOOL_PAGES` pages or a cursor twice.
        """
        tool_list = []
        ttl_ms = None
        cursor = None
        seen_cursor_set = set()
        for _ in range(_MAX_TOOL_PAGES):
            try:
                result = await self._client.list_tools(cursor=cursor)
            # broad on purpose: the SDK raises transport, protocol and HTTP errors
            except Exception as error:
                raise UpstreamError(f"server {self.config.name!r}: cannot list tools: "
                                    f"{error}") from error
            tool_list.extend(result.tools)
            if ttl_ms is None:
                ttl_ms = result.ttl_ms
            cursor = result.next_cursor
            if cursor is None:
                break
            if cursor in seen_cursor_set:
                raise UpstreamError(f"server {self.config.name!r}: cannot list tools: "
                                    f"cursor {cursor!r} returned twice")
            seen_cursor_set.add(cursor)
        else:
            raise UpstreamError(f"server {self.config.name!r}: cannot list tools: more than "
                                f"{_MAX_TOOL_PAGES} pages")

        name_count = Counter(tool.name for tool in tool_list)
        tool_by_name_dict = {}
        for tool in tool_list:
            if name_count[tool.name] > 1:
                tool_dict, reason = None, "name listed more than once"
            else:
                tool_dict, reason = self._prepare_tool(tool)
            if reason is not None:
                logger.warning("server %r: tool %r left out: %s", self.config.name, tool.name,
                               reason)
                continue
            schema_dict = tool_dict["inputSchema"]
            validator = validator_for(schema_dict)(schema_dict, registry=Registry())
            tool_by_name_dict[tool.name] = ToolEntry(tool_dict, validator)
        self.tool_by_name_dict = tool_by_name_dict
        self.tool_list_ttl_ms = ttl_ms or 0

    def _prepare_tool(self, tool):
        """Check one listed tool and return its wire dict.

        Returns:
            tuple[dict | None, str | None]: The tool in `tools/list` wire
            shape and None, or None and why the tool is left out.
        """
        tool_dict = tool.model_dump(by_alias=True, exclude_none=True, mode="json")
        schema_dict = tool_dict["inputSchema"]
        reason = find_invalid_x_mcp_header(schema_dict)
        if reason is not None:
            return None, reason
        try:
            validator_for(schema_dict).check_schema(schema_dict)
        except SchemaError as error:
            return None, f"invalid inputSchema: {error.message}"
        return tool_dict, None

    async def _watch(self):
        """Refetch the tool list on each change notification, until cancelled.

        Without change notifications, just wait.
        """
        if not self.notifies_tool_changes:
            await anyio.sleep_forever()
        while True:
            try:
                async with self._client.listen(tools_list_changed=True) as subscription:
                    # catch changes made before the stream was acknowledged
                    await self.refresh_tools()
                    async for _ in subscription:
                        await self.refresh_tools()
            except ListenNotSupportedError:
                logger.warning("server %r: change notifications not supported", self.config.name)
                await anyio.sleep_forever()
            # broad on purpose: keep watching whatever failed (stream, refresh)
            except Exception:
                logger.warning("server %r: tool list watch failed, retrying in %s s",
                               self.config.name, _RELISTEN_DELAY_S, exc_info=True)
            await anyio.sleep(_RELISTEN_DELAY_S)

    async def forward(self, request, body_dict, token):
        """Forward an authorized request and stream the server's answer back.

        Args:
            request (starlette.requests.Request): The agent's request, for
                its headers.
            body_dict (dict): Its parsed JSON-RPC body; re-serialized, so the
                server receives exactly what was authorized.
            token (Biscuit): Its verified token (unused here).

        Returns:
            starlette.responses.Response: The response for the agent.

        Raises:
            ForwardError: The server cannot be reached, or rejected the
                gateway's credentials.
        """
        header_list = [(key, value) for key, value in request.headers.items()
                       if key.lower() in _FORWARDED_HEADER_SET
                       or key.lower().startswith(_PARAM_HEADER_PREFIX)]
        response = await self._post(body_dict, header_list)
        if response.status_code in (401, 403):
            await response.aclose()
            raise ForwardError("server rejected the gateway's credentials")

        header_dict = {}
        content_type = response.headers.get("content-type")
        if content_type is not None:
            header_dict["Content-Type"] = content_type
            if content_type.startswith("text/event-stream"):
                header_dict["X-Accel-Buffering"] = "no"

        async def iterate_body():
            try:
                async for chunk in response.aiter_bytes():
                    yield chunk
            finally:
                await response.aclose()

        return StreamingResponse(iterate_body(), status_code=response.status_code,
                                 headers=header_dict)

    async def _post(self, body_dict, header_list):
        """Post a JSON-RPC message to the server and return the streamed response.

        Args:
            body_dict (dict): The JSON-RPC message.
            header_list (list[tuple[str, str]]): Headers to send besides the
                content negotiation ones; the gateway's credentials are added
                by the HTTP client.

        Returns:
            httpx2.Response: The open response; close it with `aclose()`.

        Raises:
            ForwardError: The server cannot be reached.
        """
        request = self._http_client.build_request(
            "POST", self.config.url,
            content=json.dumps(body_dict, separators=(",", ":")).encode("utf-8"),
            headers=[("Content-Type", "application/json"),
                     ("Accept", "application/json, text/event-stream"), *header_list],
        )
        try:
            return await self._http_client.send(request, stream=True)
        except httpx2.HTTPError as error:
            raise ForwardError("server unavailable") from error


def describe_error(error):
    """Return a message naming the leaf exceptions of an exception group."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(describe_error(sub_error) for sub_error in error.exceptions)
    return f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
