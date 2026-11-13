"""
Intention:
    A minimal Google ADK (Agent Development Kit) agent whose only tools come
    from one server behind an AgentDiet MCP (Model Context Protocol)
    gateway (`../../../../../deployments/gateway`). The gateway endpoint is given by
    the environment; the Biscuit token comes from the MCP authorization
    flow (sign-in and consent in the browser) and is sent as
    `Authorization: Bearer <token>` with every MCP request, so the agent
    sees and may call only the tools the token grants.

Implementation details:
    - `McpToolset` over Streamable HTTP (`StreamableHTTPConnectionParams`)
      whose `header_provider` is `GatewayLogin.header_provider`
      (`../gateway_login.py`): it runs the authorization flow when there is
      no valid token (first use, or the token expired) and returns the
      `Authorization` header. The token stays in the harness, never in the
      model's context.
    - the gateway speaks MCP revision 2026-07-28 only (stateless, no
      `initialize`). ADK uses it only with MCP SDK 2.x and its experimental
      `MCP_MODERN_PROTOCOL` feature, enabled here through
      `ADK_ENABLE_MCP_MODERN_PROTOCOL` before any connection is made; without
      it the gateway rejects ADK's legacy handshake.
    - `tools/list` from the gateway holds only the granted tools; a refused
      call comes back as an `isError` tool result with the reason, which
      the model sees and can act on.
    - model: Gemini (`MODEL`), with the usual ADK credentials
      (`GOOGLE_API_KEY`, or Vertex AI variables).
    - configuration: `.env` next to this file (gitignored), loaded by the
      `adk` CLI before importing this module: `GOOGLE_API_KEY`,
      `AD_GATEWAY_URL` (`http://<gateway>/<server>/mcp`),
      `AD_OAUTH_CLIENT_ID` (a client pre-registered at the issuer) and
      optionally `AD_OAUTH_REDIRECT_URI`. Shell variables take precedence
      over it.

Usage tips:
    # create .env (see the configuration note above), then
    uv run adk run src/agentdiet_adk/gateway_agent    # terminal chat
    uv run adk web src/agentdiet_adk                  # web UI, pick the agent
"""

import os

from google.adk.agents import LlmAgent
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams

from agentdiet_adk.gateway_login import login_from_env

MODEL = "gemini-3.5-flash"

# read by ADK at connection time, so setting it here is early enough
os.environ.setdefault("ADK_ENABLE_MCP_MODERN_PROTOCOL", "1")

login = login_from_env()
gateway_toolset = McpToolset(
    connection_params=StreamableHTTPConnectionParams(url=login.gateway_url),
    header_provider=login.header_provider,
)

root_agent = LlmAgent(
    name="gateway_agent",
    model=MODEL,
    instruction=(
        "You help the user with the tools you are given. They come from an "
        "authorization gateway: if a call is refused, explain the reason "
        "returned by the tool instead of retrying the same call."
    ),
    tools=[gateway_toolset],
)
