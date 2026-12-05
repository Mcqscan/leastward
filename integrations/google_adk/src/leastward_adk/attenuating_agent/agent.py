"""
Intention:
    A Google ADK (Agent Development Kit) root agent that decides, per task,
    what each sub-agent may do: agent-driven attenuation, with no
    pre-configured sub-agents. For one MCP (Model Context Protocol) server,
    behind an Leastward gateway (`../../../../../deployments/gateway`) or in embedded
    mode, the root agent reads the server's tools, splits the user's request into tasks
    and spawns a one-shot sub-agent per task, with the root Biscuit token
    narrowed to the tools and argument constraints the root agent chose for
    that task.

Implementation details:
    - the root agent has no MCP tools. Its tools:
      - `list_server_tools()`: the server's tools with their descriptions and
        the arguments a constraint can target (`json_form.get_argument_list`:
        path, kind, schema format, allowed and suggested constraint types),
        from the server with the root token, and the server's name, read
        from the root token;
      - `spawn_sub_agent(task, instruction, policies)`: appends one caveat
        block compiled from `policies` to the root token and runs a fresh
        sub-agent holding it, whose toolset lists only the granted tools.
        Returns its answer, the granted tools, and the arguments of those
        tools that look sensitive (a recipient, a URL, a path, a branch)
        but were left unconstrained (`unconstrained`), also logged, so the
        model can narrow its next grants. They do not stop the sub-agent.
    - `policies` is typed `list[ToolConstraints]`
      (`leastward.caveats.caveats`), so the function declaration carries
      the schema of every constraint type; it is validated again before compiling
      (`TokenAttenuator.parse_policy_models`), since ADK passes arguments it
      cannot convert through as raw dicts.
    - a refused call reaches the sub-agent as a tool error naming the
      failed constraint, its block and how to fix the call (the
      authorizer's reason), and the sub-agent's answer usually carries it
      back to the root agent.
    - a caveat block denies every tool it does not list and can only
      restrict (sections 6.4 and 7.3 of the profile), so the model cannot
      grant a sub-agent more than the root token allows; whether it grants
      the least is up to its instruction. An empty policy list is refused
      (section 6.3 of the profile).
    - the root token comes from the MCP authorization flow
      (`leastward.holder.GatewayLogin`), run on the first tool call; token
      handling (verification with the issuer's JWKS keys, schemas, offline
      attenuation) is in `leastward.holder.TokenAttenuator`, filtered
      toolsets and one-shot runs in `../gateway_tokens.py`. Nothing is
      fetched at import.
    - each appended block emits a `block_appended` audit event (agent
      `SUB_AGENT_NAME`, see `leastward.holder.attenuator`) and is logged
      (`logging`, INFO) as Datalog, to see what the model granted; the
      token itself never enters the models' context nor the log.
    - errors the model can fix (malformed policies, misspelled fields,
      unknown tools or
      arguments, constraints not fitting the schema) are returned as
      `{"error": ...}`; connection errors raise.

Usage tips:
    # .env in this folder or a parent (gitignored), loaded by the adk CLI:
    #   GOOGLE_API_KEY, LW_GATEWAY_URL (the server's MCP URL:
    #   http://<gateway>/<server>/mcp, or an embedded server's),
    #   LW_OAUTH_CLIENT_ID, optionally LW_OAUTH_REDIRECT_URI
    uv run adk run src/leastward_adk/attenuating_agent
    tail -F /tmp/agents_log/agent.latest.log | grep -A20 "granted block"
"""

import logging

from google.adk.agents import LlmAgent
from google.adk.tools import FunctionTool, ToolContext
from leastward.caveats import ToolConstraints, json_form
from leastward.holder import TokenAttenuator, login_from_env

from leastward_adk.gateway_tokens import POLICIES_HELP, run_sub_agent

MODEL = "gemini-3.5-flash"
SUB_AGENT_NAME = "sub_agent"

logger = logging.getLogger(__name__)


class Spawner:
    """Runs sub-agents with tokens narrowed as the root agent decides."""

    def __init__(self, attenuator):
        self.attenuator = attenuator

    async def list_server_tools(self) -> dict:
        """List the server's tools and the arguments constraints can target.

        Returns:
            {"server": <name>, "tools": [{"name", "description", "arguments":
            [{"path", "kind", "format", "constraint_types",
            "suggested_types", ...}]}]}.
        """
        tool_list = await self.attenuator.get_mcp_tool_list()
        return {
            "server": await self.attenuator.get_server_name(),
            "tools": [{"name": tool.name, "description": tool.description or "",
                       "arguments": json_form.get_argument_list(tool.input_schema)}
                      for tool in tool_list],
        }

    async def spawn_sub_agent(self, task: str, instruction: str,
                              policies: list[ToolConstraints],
                              tool_context: ToolContext) -> dict:
        """Run a new sub-agent allowed only what policies grants.

        Args:
            task: Self-contained request for the sub-agent: it does not see
                this conversation, so include ids and content it needs.
            instruction: The sub-agent's role and rules, e.g. "You read
                notes and report their ids and titles."
            policies: What the sub-agent may call. {policies_help}
                Example, read one note only: [{{"tool": "notes_get",
                "constraints": [{{"type": "equals", "path": ["note_id"],
                "value": 42}}]}}]

        Returns:
            {{"result": <answer>, "granted_tools": [...], "unconstrained":
            [{{"tool", "path", "suggested_types"}}]}}: unconstrained lists
            arguments that look sensitive and were left free; or
            {{"error": <reason>}} if nothing was run.
        """
        try:
            policy_list = await self.attenuator.parse_policy_models(policies)
            token = await self.attenuator.attenuate(await self.attenuator.get_root_token(),
                                                    policy_list, agent=SUB_AGENT_NAME)
        except ValueError as error:
            return {"error": str(error)}
        tool_name_list = [policy.tool for policy in policy_list]
        logger.info("granted block for task %r:\n%s", task,
                    token.block_source(token.block_count() - 1))
        unconstrained_list = [
            {"tool": notice["tool"], "path": notice["path"],
             "suggested_types": [item["type"] for item in notice["suggested_types"]]}
            for notice in await self.attenuator.get_unconstrained_argument_list(policy_list)]
        if unconstrained_list:
            logger.info("unconstrained arguments for task %r: %s", task, unconstrained_list)

        answer = await run_sub_agent(SUB_AGENT_NAME, MODEL, instruction,
                                     self.attenuator.gateway_url, token, tool_name_list,
                                     task, tool_context)
        return {"result": answer, "granted_tools": tool_name_list,
                "unconstrained": unconstrained_list}

    spawn_sub_agent.__doc__ = spawn_sub_agent.__doc__.format(policies_help=POLICIES_HELP)


ROOT_INSTRUCTION = (
    "You help the user with an MCP server through sub-agents; you have no "
    "direct access to it. First call `list_server_tools` to learn its tools "
    "and the arguments you can constrain. Then, for each task, call "
    "`spawn_sub_agent` with the least privilege that task needs:\n"
    "- grant only the tools the task uses; keep reading and changing data in "
    "separate sub-agents when the task allows it;\n"
    "- constrain arguments to the values the task targets when you know them "
    "(e.g. `equals` on an id from an earlier answer, `at_most` on a limit);\n"
    "- when the user limits a kind of value (\"only within example.com\", "
    "\"only links to our wiki\", \"only under /data\"), use the type that "
    "`list_server_tools` suggests for each argument it concerns "
    "(`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`);\n"
    "- `spawn_sub_agent` reports arguments that look sensitive and were "
    "left free (`unconstrained`): constrain them in later grants unless "
    "the task needs them free;\n"
    "- give a self-contained task and a short instruction: sub-agents do not "
    "see this conversation.\n"
    "Combine the sub-agents' answers for the user. If a call is refused, "
    "explain the reason; grant more only if the user's request needs it."
)

attenuator = TokenAttenuator(login_from_env())
spawner = Spawner(attenuator)

root_agent = LlmAgent(
    name="attenuating_agent",
    model=MODEL,
    instruction=ROOT_INSTRUCTION,
    tools=[FunctionTool(spawner.list_server_tools), FunctionTool(spawner.spawn_sub_agent)],
)
