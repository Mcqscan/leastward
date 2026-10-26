"""
Intention:
    Represent one MCP (Model Context Protocol) server behind the gateway: keep
    its discover result and tool list (with the input schemas used for
    authorization) up to date, and forward authorized requests to it with the
    gateway's own credentials.

Implementation details:
    - one long-lived SDK `Client` per server, over an `httpx2` client that
      carries the gateway's bearer token for that server (if configured).
      The same HTTP client forwards agent requests.
    - the server must speak protocol revision 2026-07-28: `start` fails when
      the SDK's version negotiation falls back to the `initialize` handshake.
    - tools are fetched page by page at startup (SDK response cache off).
      Tools whose `inputSchema` is not a valid JSON Schema, or whose
      `x-mcp-header` annotations are invalid (the spec says clients MUST
      drop them), are left out, so they can be neither listed nor called.
      Each kept tool has a compiled validator; `$ref` resolves only within
      the schema (empty registry, no network fetch).
    - when the server declares `tools.listChanged`, `watch_tools` keeps a
      `subscriptions/listen` stream open and refetches the list on each
      change notification; after a failure it waits `_RELISTEN_DELAY_S` and
      listens again. A failed refresh keeps the previous list.
    - `forward` posts an already-parsed JSON-RPC request and returns the
      streamed `httpx2.Response`; the caller must close it. Connection
      errors raise `UpstreamError`.

Usage tips:
    async with AsyncExitStack() as exit_stack:
        upstream = Upstream(config.server_by_name_dict["orders"])
        await upstream.start(exit_stack)
        upstream.tool_by_name_dict["query_orders"].tool_dict["inputSchema"]
"""

import json
import logging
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

    async def start(self, exit_stack):
        """Connect, check the protocol revision and fetch the tool list.

        Args:
            exit_stack (AsyncExitStack): Owns the connections; closing it
                disconnects.

        Raises:
            UpstreamError: The server cannot be reached, does not speak
                2026-07-28, or its tools cannot be listed.
        """
        header_dict = {}
        if self.config.bearer_token is not None:
            header_dict["Authorization"] = f"Bearer {self.config.bearer_token}"
        self._http_client = await exit_stack.enter_async_context(
            create_mcp_http_client(headers=header_dict))
        try:
            self._client = await exit_stack.enter_async_context(Client(
                streamable_http_client(self.config.url, http_client=self._http_client),
                cache=None,
            ))
        # broad on purpose: the SDK raises transport, protocol and HTTP errors
        except Exception as error:
            raise UpstreamError(f"server {self.config.name!r} at {self.config.url}: "
                                f"cannot connect: {error}") from error
        discover_result = self._client.session.discover_result
        if discover_result is None or self._client.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            raise UpstreamError(f"server {self.config.name!r} does not speak protocol revision "
                                f"{', '.join(MODERN_PROTOCOL_VERSIONS)}")
        self.discover_dict = discover_result.model_dump(by_alias=True, exclude_none=True,
                                                        mode="json")
        await self.refresh_tools()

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

    async def watch_tools(self):
        """Refetch the tool list on each change notification, until cancelled."""
        while True:
            try:
                async with self._client.listen(tools_list_changed=True) as subscription:
                    # catch changes made before the stream was acknowledged
                    await self.refresh_tools()
                    async for _ in subscription:
                        await self.refresh_tools()
            except ListenNotSupportedError:
                logger.warning("server %r: change notifications not supported", self.config.name)
                return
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
