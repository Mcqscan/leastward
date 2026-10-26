"""
Intention:
    A Google ADK (Agent Development Kit) root agent that delegates work to
    sub-agents, each holding a Biscuit token narrowed (attenuated) from the
    root's token, for one server behind an AgentDiet MCP (Model Context
    Protocol) gateway (`../../../../../ad_gateway`).
    - static narrowing: the sub-agents and their tool policies are defined
      in `subagents.json` (reader / writer for the `notes` server); each gets
      the root token with one caveat block appended.
    - dynamic narrowing: when delegating, the root agent may pass extra
      policies; one more caveat block is appended on top of the sub-agent's
      token, for that task only.

Implementation details:
    - the root agent has no MCP tools: its only tool is
      `delegate(agent_name, task, policies_json)`, which runs the sub-agent
      once (fresh `LlmAgent` wrapped in `AgentTool`, so a new runner and
      session per task) and returns its final answer.
    - attenuation is offline: `compile_caveat_block` from the `agentdiet`
      framework, then `Biscuit.append`. It needs the tools' `inputSchema`s,
      fetched once through the gateway with the root token, and the issuer's
      public key (`AD_ISSUER_PUBLIC_KEY`): biscuit-python cannot serialize a
      token parsed without verification. Schemas and sub-agent tokens are
      computed on the first delegation and cached; nothing is fetched at
      import.
    - a caveat block denies every tool it does not list and can only
      restrict, so policies chosen by the model can never widen a
      sub-agent's rights. Task policies naming a tool outside the
      sub-agent's set are refused before compiling, as a hint to the model.
    - the server name for policies is taken from `AD_GATEWAY_URL`
      (`.../<server>/mcp`); `subagents.json` policies must use it.
    - each sub-agent's `McpToolset` has a `tool_filter` with its tools: the
      gateway still lists tools removed by caveat blocks (ad_gateway
      TODO.md). This only hides them; the token is what forbids them.
    - tokens travel only in the `Authorization` header, never in the
      models' context. Sub-agent toolsets are closed by `AgentTool`'s
      runner after each task.
    - MCP revision 2026-07-28 needs ADK's experimental
      `ADK_ENABLE_MCP_MODERN_PROTOCOL`, set here before any connection.
    - errors the model can fix (unknown agent, malformed or ill-fitting
      policies) are returned as `{"error": ...}`; connection errors raise.

Usage tips:
    # .env in this folder or a parent (gitignored), loaded by the adk CLI:
    #   GOOGLE_API_KEY, AD_GATEWAY_URL (http://<gateway>/<server>/mcp),
    #   AD_BISCUIT_TOKEN, AD_ISSUER_PUBLIC_KEY (ed25519/<hex>)
    uv run adk run src/agentdiet_adk/delegating_agent
"""

import json
import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form
from biscuit_auth import Biscuit, PublicKey
from google.adk.agents import LlmAgent
from google.adk.tools import AgentTool, FunctionTool, ToolContext
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams

MODEL = "gemini-3.5-flash"
SUBAGENTS_PATH = Path(__file__).with_name("subagents.json")

# read by ADK at connection time, so setting it here is early enough
os.environ.setdefault("ADK_ENABLE_MCP_MODERN_PROTOCOL", "1")


def get_server_name(gateway_url):
    """Return the gateway server name, the `<server>` of `.../<server>/mcp`."""
    segment_list = urllib.parse.urlparse(gateway_url).path.strip("/").split("/")
    if len(segment_list) < 2 or segment_list[-1] != "mcp":
        raise ValueError(f"gateway URL must end with /<server>/mcp: {gateway_url}")
    return segment_list[-2]


@dataclass(frozen=True)
class SubAgentSpec:
    """A sub-agent and the tool policies its token is narrowed to."""

    name: str
    description: str
    instruction: str
    policy_list: list

    @property
    def tool_name_list(self):
        return [policy.tool_name for policy in self.policy_list]


def load_subagent_specs(path, server_name):
    """Return the sub-agents of `path` by name; policies must target `server_name`."""
    spec_by_name = {}
    for entry in json.loads(path.read_text()):
        policy_list = json_form.tool_policy_list_from_json(entry["policies"])
        for policy in policy_list:
            if policy.server_name != server_name:
                raise ValueError(f"{path}: sub-agent {entry['name']!r} has a policy for "
                                 f"server {policy.server_name!r}, not {server_name!r}")
        spec_by_name[entry["name"]] = SubAgentSpec(entry["name"], entry["description"],
                                                   entry["instruction"], policy_list)
    return spec_by_name


def make_toolset(gateway_url, token_b64, tool_name_list=None):
    """Return a gateway toolset authenticated with `token_b64`."""
    return McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=gateway_url,
            headers={"Authorization": f"Bearer {token_b64}"},
        ),
        tool_filter=tool_name_list,
    )


class Delegator:
    """Derives the sub-agents' tokens from the root token and runs them."""

    def __init__(self, gateway_url, token_b64, issuer_public_key, spec_by_name):
        self.gateway_url = gateway_url
        self.server_name = get_server_name(gateway_url)
        self.token_b64 = token_b64
        # verifies the signature: a wrong key or token fails at startup
        self.token = Biscuit.from_base64(token_b64, issuer_public_key)
        self.spec_by_name = spec_by_name
        self._schema_by_tool_dict = None
        self._token_by_agent_dict = {}

    async def get_schema_by_tool_dict(self):
        """Return the inputSchemas the root token can list, by (server, tool)."""
        if self._schema_by_tool_dict is None:
            toolset = make_toolset(self.gateway_url, self.token_b64)
            try:
                tool_list = await toolset.get_tools()
            finally:
                await toolset.close()
            self._schema_by_tool_dict = {
                (self.server_name, tool.name): tool.raw_mcp_tool.input_schema
                for tool in tool_list}
        return self._schema_by_tool_dict

    async def get_agent_token(self, spec):
        """Return the root token narrowed to the sub-agent's policies."""
        token = self._token_by_agent_dict.get(spec.name)
        if token is None:
            block = cv.compile_caveat_block(spec.policy_list, await self.get_schema_by_tool_dict())
            token = self.token.append(block)
            self._token_by_agent_dict[spec.name] = token
        return token

    def parse_task_policies(self, policies_json):
        """Return ToolPolicy objects from the model's JSON, on this server."""
        json_list = json.loads(policies_json)
        if not isinstance(json_list, list) or not all(isinstance(entry, dict)
                                                      for entry in json_list):
            raise json_form.PolicyFormatError("policies_json must be a JSON list of objects")
        return json_form.tool_policy_list_from_json([{**entry, "server": self.server_name}
                                                     for entry in json_list])

    async def delegate(self, agent_name: str, task: str, policies_json: str,
                       tool_context: ToolContext) -> dict:
        """Delegate a task to a sub-agent and return its answer.

        Args:
            agent_name: Name of the sub-agent to run.
            task: Self-contained request for the sub-agent: it does not see
                this conversation, so include ids and content it needs.
            policies_json: Extra restrictions for this task only, or "" for
                none. A JSON list of tool policies, each
                {"tool": "<tool>", "constraints": [<constraint>, ...]}; only
                the listed tools stay allowed, with all their constraints
                combined with AND. A constraint is {"type": ..., "path":
                ["<argument>"], ...}: equals {value}, one_of {values},
                at_most {max}, at_least {min}, between {min, max},
                date_range {after, before} (RFC 3339), all_items_in
                {values}, forbid {value}. Example, one note only:
                [{"tool": "notes_get", "constraints": [{"type": "equals",
                "path": ["note_id"], "value": 42}]}]

        Returns:
            {"result": <answer>} or {"error": <reason>} if nothing was run.
        """
        spec = self.spec_by_name.get(agent_name)
        if spec is None:
            return {"error": f"unknown agent {agent_name!r}, "
                             f"use one of {sorted(self.spec_by_name)}"}
        try:
            token = await self.get_agent_token(spec)
            tool_name_list = spec.tool_name_list
            if policies_json.strip():
                task_policy_list = self.parse_task_policies(policies_json)
                outside_list = [policy.tool_name for policy in task_policy_list
                                if policy.tool_name not in spec.tool_name_list]
                if outside_list:
                    return {"error": f"{agent_name} cannot use {outside_list}, only "
                                     f"{spec.tool_name_list}"}
                token = token.append(cv.compile_caveat_block(
                    task_policy_list, await self.get_schema_by_tool_dict()))
                tool_name_list = [policy.tool_name for policy in task_policy_list]
        except ValueError as error:
            return {"error": str(error)}
        sub_agent = LlmAgent(
            name=spec.name,
            model=MODEL,
            description=spec.description,
            instruction=spec.instruction,
            tools=[make_toolset(self.gateway_url, token.to_base64(), tool_name_list)],
        )
        answer = await AgentTool(agent=sub_agent).run_async(args={"request": task},
                                                            tool_context=tool_context)
        return {"result": answer}


def get_root_instruction(spec_by_name, server_name):
    """Return the root agent's instruction, listing the sub-agents."""
    agent_line_list = [f"- {spec.name}: {spec.description} Tools: "
                       f"{', '.join(spec.tool_name_list)}."
                       for spec in spec_by_name.values()]
    return (
        f"You help the user with the MCP server `{server_name}` through "
        "sub-agents; you have no direct access to it. Delegate with the "
        "`delegate` tool, one sub-agent per call, and combine their answers.\n"
        "Sub-agents:\n" + "\n".join(agent_line_list) + "\n"
        "Give each delegation only what its task needs: when the task targets "
        "known items or values (e.g. a note id from an earlier answer), pass "
        "`policies_json` restricting the tools and arguments to them. If a "
        "sub-agent reports a refused call, explain the reason instead of "
        "retrying the same delegation."
    )


gateway_url = os.environ["AD_GATEWAY_URL"]
spec_by_name = load_subagent_specs(SUBAGENTS_PATH, get_server_name(gateway_url))
delegator = Delegator(gateway_url, os.environ["AD_BISCUIT_TOKEN"],
                      PublicKey(os.environ["AD_ISSUER_PUBLIC_KEY"]), spec_by_name)

root_agent = LlmAgent(
    name="delegating_agent",
    model=MODEL,
    instruction=get_root_instruction(spec_by_name, delegator.server_name),
    tools=[FunctionTool(delegator.delegate)],
)
