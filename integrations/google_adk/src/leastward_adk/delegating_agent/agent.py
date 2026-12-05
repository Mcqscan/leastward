"""
Intention:
    A Google ADK (Agent Development Kit) root agent that delegates work to
    pre-configured sub-agents, each holding a Biscuit token narrowed
    (attenuated) from the root's token, for one server behind an Leastward
    MCP (Model Context Protocol) gateway (`../../../../../deployments/gateway`).
    - static narrowing: the sub-agents and their tool policies are defined
      in `subagents.json` (reader / writer for the `notes` server); each gets
      the root token with one caveat block appended.
    - dynamic narrowing: when delegating, the root agent may pass extra
      policies; one more caveat block is appended on top of the sub-agent's
      token, for that task only.

Implementation details:
    - the root agent has no MCP tools: its only tool is
      `delegate(agent_name, task, policies)`, which runs the sub-agent once
      (`gateway_tokens.run_sub_agent`) and returns its final answer.
      `policies` is optional and typed `list[ToolConstraints]`
      (`leastward.caveats.caveats`), validated again before compiling.
    - the root token comes from the MCP authorization flow
      (`leastward.holder.GatewayLogin`), run on the first delegation; token
      handling (verification with the issuer's JWKS keys, schemas fetched
      through the gateway, offline attenuation) is in
      `leastward.holder.TokenAttenuator`, filtered toolsets in
      `../gateway_tokens.py`. Nothing is fetched at import.
    - a caveat block denies every tool it does not list and can only
      restrict (sections 6.4 and 7.3 of the profile), so policies chosen by
      the model can never widen a sub-agent's rights. Task policies naming
      a tool outside the sub-agent's set are refused before compiling, as a
      hint to the model.
    - `subagents.json` policies all name one server, which the root
      instruction names; it is checked against the server of the root token
      (`Delegator.get_agent_token`).
    - tokens travel only in the `Authorization` header, never in the
      models' context. Each appended block emits a `block_appended` audit
      event naming its sub-agent (see `leastward.holder.attenuator`); each task
      block (from `policies`) is also logged (`logging`, INFO) as Datalog,
      to see what the model chose; the token itself is not logged.
    - errors the model can fix (unknown agent, malformed or ill-fitting
      policies) are returned as `{"error": ...}`; connection errors raise.

Usage tips:
    # .env in this folder or a parent (gitignored), loaded by the adk CLI:
    #   GOOGLE_API_KEY, LW_GATEWAY_URL (the server's MCP URL:
    #   http://<gateway>/<server>/mcp, or an embedded server's),
    #   LW_OAUTH_CLIENT_ID, optionally LW_OAUTH_REDIRECT_URI
    uv run adk run src/leastward_adk/delegating_agent
    tail -F /tmp/agents_log/agent.latest.log | grep -A20 "task block"
"""

import json
import logging
from dataclasses import dataclass
from pathlib import Path

from google.adk.agents import LlmAgent
from google.adk.tools import FunctionTool, ToolContext
from leastward.caveats import ToolConstraints, json_form
from leastward.holder import TokenAttenuator, login_from_env

from leastward_adk.gateway_tokens import POLICIES_HELP, run_sub_agent

MODEL = "gemini-3.5-flash"
SUBAGENTS_PATH = Path(__file__).with_name("subagents.json")

logger = logging.getLogger(__name__)


class SubAgentConfigError(Exception):
    """`subagents.json` does not fit the server of the root token."""


@dataclass(frozen=True)
class SubAgentSpec:
    """A sub-agent and the tool policies its token is narrowed to."""

    name: str
    description: str
    instruction: str
    policy_list: list

    @property
    def tool_name_list(self):
        return [policy.tool for policy in self.policy_list]


def load_subagent_specs(path):
    """Return the sub-agents of `path` by name, and the one server their policies name.

    Raises:
        SubAgentConfigError: The policies name no server or several.
    """
    spec_by_name = {}
    for entry in json.loads(path.read_text()):
        policy_list = json_form.tool_policy_list_from_json(entry["policies"])
        spec_by_name[entry["name"]] = SubAgentSpec(entry["name"], entry["description"],
                                                   entry["instruction"], policy_list)
    server_set = {policy.server for spec in spec_by_name.values()
                  for policy in spec.policy_list}
    if len(server_set) != 1:
        raise SubAgentConfigError(f"{path}: policies must name one server, found "
                                  f"{sorted(server_set)}")
    return spec_by_name, next(iter(server_set))


class Delegator:
    """Runs pre-configured sub-agents with tokens derived from the root token."""

    def __init__(self, attenuator, spec_by_name, server_name):
        self.attenuator = attenuator
        self.spec_by_name = spec_by_name
        self.server_name = server_name
        self._root_token = None
        self._token_by_agent_dict = {}

    async def get_agent_token(self, spec):
        """Return the root token narrowed to the sub-agent's policies.

        Sub-agent tokens are computed on the first delegation and cached
        until the root token is renewed. A new root token is first checked
        against the server `subagents.json` names (its `right(server,
        tool)` facts, see `leastward.holder.attenuator`): a mismatch is a
        configuration error, not an error for the model.

        Raises:
            SubAgentConfigError: The root token is for another server than
                `subagents.json` names.
        """
        root_token = await self.attenuator.get_root_token()
        if root_token is not self._root_token:
            token_server_name = await self.attenuator.get_server_name()
            if token_server_name != self.server_name:
                raise SubAgentConfigError(
                    f"{SUBAGENTS_PATH.name} names server {self.server_name!r}, but the token "
                    f"for {self.attenuator.gateway_url} is for {token_server_name!r}")
            self._root_token = root_token
            self._token_by_agent_dict = {}
        token = self._token_by_agent_dict.get(spec.name)
        if token is None:
            token = await self.attenuator.attenuate(root_token, spec.policy_list,
                                                    agent=spec.name)
            self._token_by_agent_dict[spec.name] = token
        return token

    async def delegate(self, agent_name: str, task: str, tool_context: ToolContext,
                       policies: list[ToolConstraints] | None = None) -> dict:
        """Delegate a task to a sub-agent and return its answer.

        Args:
            agent_name: Name of the sub-agent to run.
            task: Self-contained request for the sub-agent: it does not see
                this conversation, so include ids and content it needs.
            policies: Extra restrictions for this task only, within the
                sub-agent's tools; omit for none. {policies_help}
                Example, one note only: [{{"tool": "notes_get",
                "constraints": [{{"type": "equals", "path": ["note_id"],
                "value": 42}}]}}]

        Returns:
            {{"result": <answer>}} or {{"error": <reason>}} if nothing was run.
        """
        spec = self.spec_by_name.get(agent_name)
        if spec is None:
            return {"error": f"unknown agent {agent_name!r}, "
                             f"use one of {sorted(self.spec_by_name)}"}
        try:
            token = await self.get_agent_token(spec)
            tool_name_list = spec.tool_name_list
            if policies:
                task_policy_list = await self.attenuator.parse_policy_models(policies)
                outside_list = [policy.tool for policy in task_policy_list
                                if policy.tool not in spec.tool_name_list]
                if outside_list:
                    return {"error": f"{agent_name} cannot use {outside_list}, only "
                                     f"{spec.tool_name_list}"}
                token = await self.attenuator.attenuate(token, task_policy_list,
                                                        agent=agent_name)
                tool_name_list = [policy.tool for policy in task_policy_list]
                logger.info("task block for %s, task %r:\n%s", agent_name, task,
                            token.block_source(token.block_count() - 1))
        except ValueError as error:
            return {"error": str(error)}
        answer = await run_sub_agent(spec.name, MODEL, spec.instruction,
                                     self.attenuator.gateway_url, token, tool_name_list,
                                     task, tool_context)
        return {"result": answer}

    delegate.__doc__ = delegate.__doc__.format(policies_help=POLICIES_HELP)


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
        "`policies` restricting the tools and arguments to them. If a "
        "sub-agent reports a refused call, explain the reason instead of "
        "retrying the same delegation."
    )


spec_by_name, server_name = load_subagent_specs(SUBAGENTS_PATH)
attenuator = TokenAttenuator(login_from_env())
delegator = Delegator(attenuator, spec_by_name, server_name)

root_agent = LlmAgent(
    name="delegating_agent",
    model=MODEL,
    instruction=get_root_instruction(spec_by_name, server_name),
    tools=[FunctionTool(delegator.delegate)],
)
