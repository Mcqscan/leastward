"""
Intention:
    ADK (Agent Development Kit) helpers for agents that delegate to
    sub-agents holding Biscuit tokens narrowed (attenuated) from a root
    token, for one MCP (Model Context Protocol) server, behind a Leastward
    gateway or in embedded mode: toolsets, the `header_provider` sending the
    login's token, the policy help shown to the model, and running a
    one-shot sub-agent with a given token. The holder work itself (login,
    verification, tool schemas, server name, policy parsing, attenuation)
    is framework-free, in `leastward.holder`.

Implementation details:
    - `make_toolset`: `McpToolset` over Streamable HTTP with the token in
      `Authorization: Bearer`, optionally filtered to some tools (the
      gateway already lists only the tools the token's blocks allow; the
      filter keeps the sub-agent's view to its set even so).
    - `make_header_provider`: an async ADK `header_provider` returning
      `Authorization: Bearer <token>` from a `leastward.holder.GatewayLogin`,
      which runs the authorization flow first when there is no valid token.
      ADK's `McpToolset` does not run the MCP authorization flow itself.
    - `POLICIES_HELP`: the text the agents' tool docstrings give the model
      about `policies` (typed `list[ToolConstraints]`: ADK puts their JSON
      schema in the function declaration, so the model sees each constraint
      type and its fields).
    - `run_sub_agent` runs a fresh `LlmAgent` through ADK's `AgentTool`
      (new runner and session, toolsets closed afterwards), holding the
      token in compressed form, and returns its final answer.
    - MCP revision 2026-07-28 needs ADK's experimental
      `ADK_ENABLE_MCP_MODERN_PROTOCOL`, set on import, before any
      connection.

Usage tips:
    from leastward.holder import TokenAttenuator, login_from_env
    attenuator = TokenAttenuator(login_from_env())
    token = await attenuator.attenuate(await attenuator.get_root_token(),
                                       await attenuator.parse_policy_models(policies),
                                       agent="reader")
    answer = await run_sub_agent("reader", MODEL, instruction, attenuator.gateway_url,
                                 token, ["notes_get"], task, tool_context)
"""

import os

from google.adk.agents import LlmAgent
from google.adk.tools import AgentTool, ToolContext
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from leastward import compression

# read by ADK at connection time, so setting it on import is early enough
os.environ.setdefault("ADK_ENABLE_MCP_MODERN_PROTOCOL", "1")

POLICIES_HELP = (
    "Only the listed tools are allowed; the constraints of a tool are "
    "combined with AND, and `path` names the argument, e.g. [\"note_id\"]. "
    "A constraint denies calls missing its argument, unless `required` is "
    "false. For an argument holding a recipient, a URL, a file path or a "
    "branch, use the typed constraints (`email_in_domain`, "
    "`email_list_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`) "
    "when the task limits a domain, a host, a directory or a prefix rather "
    "than exact values; `list_server_tools` gives each argument's "
    "`suggested_types`."
)


def make_toolset(gateway_url, token_b64, tool_name_list=None):
    """Return a gateway toolset authenticated with `token_b64`."""
    return McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=gateway_url,
            headers={"Authorization": f"Bearer {token_b64}"},
        ),
        tool_filter=tool_name_list,
    )


def make_header_provider(login):
    """Return an ADK `header_provider` sending the token of `login`."""

    async def header_provider(_readonly_context):
        return {"Authorization": f"Bearer {await login.get_access_token()}"}

    return header_provider


async def run_sub_agent(name, model, instruction, gateway_url, token, tool_name_list, task,
                        tool_context: ToolContext):
    """Run a one-shot sub-agent holding `token` and return its answer."""
    sub_agent = LlmAgent(
        name=name,
        model=model,
        instruction=instruction,
        tools=[make_toolset(gateway_url, compression.compress_token(token), tool_name_list)],
    )
    return await AgentTool(agent=sub_agent).run_async(args={"request": task},
                                                      tool_context=tool_context)
