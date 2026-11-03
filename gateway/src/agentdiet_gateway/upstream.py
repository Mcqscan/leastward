"""
Intention:
    Represent one MCP (Model Context Protocol) server behind the gateway: keep
    its discover result and tool list (with the input schemas used for
    authorization) up to date, and forward authorized requests to it with the
    gateway's own credentials.

Implementation details:
    - `run` is one long-lived task per server (started with
      `TaskGroup.start`). It owns an `httpx2` client that carries the
      gateway's bearer token for that server (if configured) and forwards
      agent requests, and an SDK `Client` over it, for discovery, the tool
      list and change notifications.
    - supervision: the SDK runs each request (the `subscriptions/listen`
      stream included) in its transport task group without catching
      transport errors, so a server that drops a connection crashes that
      group and cancels the task holding the `Client`. Holding it in a task
      per server keeps the crash away from the gateway's lifespan and the
      other servers. After a crash, or a failed reconnection, `run` logs a
      warning, waits `_RECONNECT_DELAY_S` and connects again (discovery and
      tool list refetched); the previous discover result and tool list
      stay in use meanwhile, and `forward` keeps its HTTP client.
    - the first connection must succeed: before `task_status.started()`,
      failures raise `UpstreamError` from `TaskGroup.start`, so the gateway
      fails to start.
    - the server must speak protocol revision 2026-07-28: connecting fails
      when the SDK's version negotiation falls back to the `initialize`
      handshake.
    - tools are fetched page by page at startup (SDK response cache off).
      Tools whose `inputSchema` is not a valid JSON Schema, or whose
      `x-mcp-header` annotations are invalid (the spec says clients MUST
      drop them), are left out, so they can be neither listed nor called.
      Each kept tool has a compiled validator; `$ref` resolves only within
      the schema (empty registry, no network fetch).
    - when the server declares `tools.listChanged`, `run` keeps a
      `subscriptions/listen` stream open and refetches the list on each
      change notification; after a failure it waits `_RELISTEN_DELAY_S` and
      listens again. A failed refresh keeps the previous list.
    - `forward` posts an already-parsed JSON-RPC request and returns the
      streamed `httpx2.Response`; the caller must close it. Connection
      errors raise `UpstreamError`.

Usage tips:
    async with anyio.create_task_group() as task_group:
        upstream = Upstream(config.server_by_name_dict["orders"])
        await task_group.start(upstream.run)
        upstream.tool_by_name_dict["query_orders"].tool_dict["inputSchema"]
        task_group.cancel_scope.cancel()   # disconnect
"""

import json
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass

import anyio
import httpx2
from jsonschema import SchemaError
from jsonschema.validators import validator_for
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.client.subscriptions import ListenNotSupportedError
from mcp.shared.inbound import find_invalid_x_mcp_header
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from referencing import Registry

logger = logging.getLogger(__name__)

_RELISTEN_DELAY_S = 5
_RECONNECT_DELAY_S = 5


class UpstreamError(Exception):
    """A server behind the gateway cannot be reached or is not usable."""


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
                reached, does not speak 2026-07-28, or its tools cannot be
                listed.
        """
        header_dict = {}
        if self.config.bearer_token is not None:
            header_dict["Authorization"] = f"Bearer {self.config.bearer_token}"
        async with create_mcp_http_client(headers=header_dict) as http_client:
            self._http_client = http_client
            is_started = False
            while True:
                try:
                    async with self._connect():
                        if not is_started:
                            task_status.started()
                            is_started = True
                        await self._watch_tools()
                # broad on purpose: the SDK raises transport, protocol and HTTP
                # errors, in exception groups when its task group crashed
                except Exception as error:
                    if not is_started:
                        if isinstance(error, UpstreamError):
                            raise
                        raise UpstreamError(f"server {self.config.name!r} at "
                                            f"{self.config.url}: cannot connect: "
                                            f"{_describe_error(error)}") from error
                    logger.warning("server %r: connection lost, reconnecting in %s s",
                                   self.config.name, _RECONNECT_DELAY_S, exc_info=True)
                finally:
                    self._client = None
                await anyio.sleep(_RECONNECT_DELAY_S)

    @asynccontextmanager
    async def _connect(self):
        """Hold an SDK client with a fresh discover result and tool list.

        Raises:
            UpstreamError: The server does not speak 2026-07-28, or its
                tools cannot be listed.
        """
        async with Client(streamable_http_client(self.config.url,
                                                 http_client=self._http_client),
                          cache=None) as client:
            discover_result = client.session.discover_result
            if discover_result is None or client.protocol_version not in MODERN_PROTOCOL_VERSIONS:
                raise UpstreamError(f"server {self.config.name!r} does not speak protocol "
                                    f"revision {', '.join(MODERN_PROTOCOL_VERSIONS)}")
            self._client = client
            self.discover_dict = discover_result.model_dump(by_alias=True, exclude_none=True,
                                                            mode="json")
            await self.refresh_tools()
            yield

    async def refresh_tools(self):
        """Fetch the full tool list and replace the cached one.

        Raises:
            UpstreamError: The tools cannot be listed.
        """
        tool_list = []
        ttl_ms = None
        cursor = None
        try:
            while True:
                result = await self._client.list_tools(cursor=cursor)
                tool_list.extend(result.tools)
                if ttl_ms is None:
                    ttl_ms = result.ttl_ms
                cursor = result.next_cursor
                if cursor is None:
                    break
        # broad on purpose: the SDK raises transport, protocol and HTTP errors
        except Exception as error:
            raise UpstreamError(f"server {self.config.name!r}: cannot list tools: "
                                f"{error}") from error

        tool_by_name_dict = {}
        for tool in tool_list:
            tool_dict = tool.model_dump(by_alias=True, exclude_none=True, mode="json")
            schema_dict = tool_dict["inputSchema"]
            reason = find_invalid_x_mcp_header(schema_dict)
            if reason is None:
                try:
                    validator_class = validator_for(schema_dict)
                    validator_class.check_schema(schema_dict)
                    validator = validator_class(schema_dict, registry=Registry())
                except SchemaError as error:
                    reason = f"invalid inputSchema: {error.message}"
            if reason is not None:
                logger.warning("server %r: tool %r left out: %s", self.config.name, tool.name,
                               reason)
                continue
            tool_by_name_dict[tool.name] = ToolEntry(tool_dict, validator)
        self.tool_by_name_dict = tool_by_name_dict
        self.tool_list_ttl_ms = ttl_ms or 0

    async def _watch_tools(self):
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

    async def forward(self, body_dict, header_list):
        """Post a JSON-RPC request to the server and return the streamed response.

        Args:
            body_dict (dict): The parsed JSON-RPC request; re-serialized, so
                the server receives exactly what was authorized.
            header_list (list[tuple[str, str]]): MCP request headers to send;
                the gateway's credentials are added by the HTTP client.

        Returns:
            httpx2.Response: The open response; close it with `aclose()`.

        Raises:
            UpstreamError: The server cannot be reached.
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
            raise UpstreamError(f"server {self.config.name!r}: {error}") from error


def _describe_error(error):
    """Return a message naming the leaf exceptions of an exception group."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_describe_error(sub_error) for sub_error in error.exceptions)
    return f"{type(error).__name__}: {error}" if str(error) else type(error).__name__
