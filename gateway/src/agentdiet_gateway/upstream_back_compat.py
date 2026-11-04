"""
Intention:
    Back compatibility with MCP (Model Context Protocol) servers on revisions
    before 2026-07-28 (2025-03-26 to 2025-11-25, Streamable HTTP), when the
    operator lists those revisions for the server (`protocol_versions`):
    the gateway reaches them through the `initialize` handshake and keeps
    clients on 2026-07-28. Kept apart from `upstream`, so the support can be
    removed by deleting this module and its use in `app`.

Implementation details:
    - `HandshakeUpstream` extends `upstream.Upstream` through its extension
      points; everything else (supervision, reconnection, paging limits,
      schema checks, forwarding) is the base class's.
    - the control connection uses `mode="legacy"` (no `server/discover`
      probe) over its own HTTP client, created per connection; the revision
      the server answers to `initialize` must be in `protocol_versions`,
      otherwise connecting fails, and so does a server that only speaks
      2026-07-28.
    - the discover result is built from the `initialize` result:
      `supportedVersions` are the gateway's (2026-07-28), `instructions` are
      kept and `serverInfo` goes to `_meta`. Capabilities keep the
      2026-07-28 ones without `listChanged`, `subscribe` (no
      `subscriptions/listen` before 2026-07-28) and `logging` (log messages
      of older servers are not relayed); `tasks` (2025-11-25 only) is
      dropped.
    - change notifications reach the `Client`'s `message_handler` (on the
      GET stream the SDK opens); each `notifications/tools/list_changed`
      triggers a refetch, whatever `capabilities.tools.listChanged` says
      (SDKs send it while declaring `false`). A failed refresh keeps the
      previous list. A stateless server opens no GET stream: its tool
      changes are seen on reconnect only.
    - a ping every `_PING_INTERVAL_S` (answered within `_PING_TIMEOUT_S`)
      detects a dead session, which the SDK's GET stream does not report;
      a failed ping makes `run` reconnect.
    - the connection log says whether the server keeps a session: an
      `Mcp-Session-Id` in a response, seen by a response hook on the
      control HTTP client.
    - tools: `execution` (2025-11-25 only, not in the 2026-07-28 `Tool`) is
      dropped, and tools with `execution.taskSupport: "required"` are left
      out (the gateway runs no tasks).

Usage tips:
    upstream = HandshakeUpstream(config.server_by_name_dict["orders"])
    await task_group.start(upstream.run)   # as for `Upstream`
"""

import logging
from contextlib import asynccontextmanager

import anyio
from mcp.client.streamable_http import MCP_SESSION_ID
from mcp_types import SERVER_INFO_META_KEY, ToolListChangedNotification
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from agentdiet_gateway.upstream import Upstream, UpstreamError, describe_error

logger = logging.getLogger(__name__)

_PING_INTERVAL_S = 60
_PING_TIMEOUT_S = 10
# 2026-07-28 capabilities kept from an older server's
_MODERN_CAPABILITY_SET = {"completions", "experimental", "extensions", "prompts", "resources",
                          "tools"}
_CHANGE_CAPABILITY_SET = {"listChanged", "subscribe"}


class HandshakeUpstream(Upstream):
    """One MCP server behind the gateway, on a revision before 2026-07-28."""

    def __init__(self, server_config):
        super().__init__(server_config)
        # set by change notifications; created per connection
        self._tools_changed = None
        self._is_control_stateful = False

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
        return (f"{super()._describe_connection()}, "
                f"{'stateful' if self._is_control_stateful else 'stateless'}")

    def _prepare_tool(self, tool):
        if tool.execution is not None and tool.execution.task_support == "required":
            return None, "requires task execution"
        tool_dict, reason = super()._prepare_tool(tool)
        if tool_dict is not None:
            tool_dict.pop("execution", None)
        return tool_dict, reason

    async def _watch(self):
        """Ping the server and refetch its tools on changes, until cancelled.

        Raises:
            UpstreamError: A ping failed: the connection must be renewed.
        """
        async with anyio.create_task_group() as task_group:
            task_group.start_soon(self._ping_forever)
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
                raise UpstreamError(f"server {self.config.name!r}: ping failed: "
                                    f"{describe_error(error)}") from error

    async def _record_session_id(self, response):
        """Response hook of the control HTTP client: note a server session."""
        if MCP_SESSION_ID in response.headers:
            self._is_control_stateful = True

    async def _handle_message(self, message):
        """Message handler of the control connection."""
        if isinstance(message, ToolListChangedNotification):
            self._tools_changed.set()
