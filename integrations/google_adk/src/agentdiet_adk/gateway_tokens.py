"""
Intention:
    Shared helpers for ADK (Agent Development Kit) agents that delegate to
    sub-agents holding Biscuit tokens narrowed (attenuated) from a root
    token, for one MCP (Model Context Protocol) server, behind an AgentDiet
    gateway or in embedded mode: toolsets, the server's tool schemas, policy
    parsing, attenuation, and running a one-shot sub-agent with a given
    token.

Implementation details:
    - `make_toolset`: `McpToolset` over Streamable HTTP with the token in
      `Authorization: Bearer`, optionally filtered to some tools (the
      gateway already lists only the tools the token's blocks allow; the
      filter keeps the sub-agent's view to its set even so).
    - `TokenAttenuator` gets the root token from a `GatewayLogin`
      (`gateway_login.py`: MCP authorization flow, token kept until it
      expires), reads either text form of it (`agentdiet.compression`:
      compressed, as the issuer hands it out, or plain) and verifies it
      with the issuer's public keys from its JWKS (biscuit-python cannot
      serialize a token parsed without verification). When the login hands out a new token (the previous
      one expired), the keys are fetched again, so key rotation is
      followed. The server's tools are fetched through the gateway with the
      root token on first use and cached: their `inputSchema`s are needed
      to compile policies. Attenuation is offline:
      `agentdiet.audit.append_caveat_block` compiles the caveat block,
      appends it and emits a `block_appended` audit event naming the agent
      that asked (`agent`), the policies and the child token's revocation
      ids, through the attenuator's emitter (`harness` kind, named
      `HARNESS_NAME` unless one is given; default sink: the
      `agentdiet.audit` logger). The root key id of the event is the one
      the root token was verified with.
    - policies written by a model are typed tool parameters,
      `list[ToolConstraintsModel]` (framework `policy_models`, a policy
      without `server`): ADK puts their JSON schema in the function
      declaration, so the model sees each constraint type and its fields.
    - the server name (the `mcp:server` value of the checks) comes from the
      root token: the `right(server, tool)` facts of its authority block,
      which the issuer writes for the one server the token is for
      (`get_server_name`). A URL does not carry it (an embedded server is at
      `.../mcp`). It is read again with each new root token; a token with
      rights on no server or on several is refused (`ValueError`).
    - `parse_policy_models` validates the models again: when ADK cannot
      convert an argument to the model (e.g. a misspelled field), it logs
      a warning and passes the raw dict through, which `json_form` would
      read with the unknown field ignored. Validation, parsing and
      compiling errors are `ValueError`s with a short message, so callers
      can return them to the model.
    - `get_unconstrained_argument_list` reports the arguments of granted
      tools that look sensitive (a recipient, a URL, a path, a branch, by
      schema `format` or name) and have no constraint
      (`json_form.get_unconstrained_argument_list`), for the harness to log
      or give back to the model.
    - `run_sub_agent` runs a fresh `LlmAgent` through ADK's `AgentTool`
      (new runner and session, toolsets closed afterwards), holding the
      token in compressed form, and returns its final answer.
    - MCP revision 2026-07-28 needs ADK's experimental
      `ADK_ENABLE_MCP_MODERN_PROTOCOL`, set on import, before any
      connection.

Usage tips:
    attenuator = TokenAttenuator(login_from_env())
    policy_list = await attenuator.parse_policy_models([{"tool": "notes_get"}])
    token = await attenuator.attenuate(await attenuator.get_root_token(), policy_list,
                                       agent="reader")
"""

import os

from agentdiet import compression
from agentdiet.audit import audit
from agentdiet.caveats import json_form
from agentdiet.caveats.policy_models import ToolConstraintsModel, policy_list_to_json
from biscuit_auth import AuthorizerBuilder, Biscuit, Rule
from google.adk.agents import LlmAgent
from google.adk.tools import AgentTool, ToolContext
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from pydantic import TypeAdapter, ValidationError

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

# name of the attenuator's default audit emitter
HARNESS_NAME = "agentdiet_adk"

_POLICY_MODEL_LIST_ADAPTER = TypeAdapter(list[ToolConstraintsModel])


def get_server_name(token):
    """Return the server a verified token grants tools on.

    Reads the `right(server, tool)` facts of the authority block (queries
    see no facts of appended blocks).

    Raises:
        ValueError: The token grants tools on no server or on several.
    """
    fact_list = AuthorizerBuilder().build(token).query(Rule("server($s) <- right($s, $t)"))
    server_set = {fact.terms[0] for fact in fact_list}
    if len(server_set) != 1:
        raise ValueError(f"expected rights on one server in the token, found {sorted(server_set)}")
    return next(iter(server_set))


def make_toolset(gateway_url, token_b64, tool_name_list=None):
    """Return a gateway toolset authenticated with `token_b64`."""
    return McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=gateway_url,
            headers={"Authorization": f"Bearer {token_b64}"},
        ),
        tool_filter=tool_name_list,
    )


class TokenAttenuator:
    """Narrows the root token to tool policies on the gateway's server."""

    def __init__(self, login, emitter=None):
        self.login = login
        self.gateway_url = login.gateway_url
        self.emitter = emitter or audit.Emitter(audit.HARNESS, HARNESS_NAME)
        self._root_token_b64 = None
        self._root_token = None
        self._root_key_id = None
        self._server_name = None
        self._mcp_tool_list = None

    async def get_root_token(self):
        """Return the root token, verified; the same object until it is renewed."""
        token_b64 = await self.login.get_access_token()
        if token_b64 != self._root_token_b64:
            key_provider = await self.login.get_issuer_key_provider()
            root_key_id_list = []

            def record_key_id(root_key_id):
                root_key_id_list.append(root_key_id)
                return key_provider(root_key_id)

            token = Biscuit.from_bytes(compression.decompress_token(token_b64), record_key_id)
            self._root_key_id = root_key_id_list[-1]
            self._server_name = get_server_name(token)
            self._root_token = token
            self._root_token_b64 = token_b64
        return self._root_token

    async def get_server_name(self):
        """Return the server of the root token, getting the token if needed."""
        await self.get_root_token()
        return self._server_name

    async def get_mcp_tool_list(self):
        """Return the server's tools the root token can list (MCP `Tool`s)."""
        if self._mcp_tool_list is None:
            toolset = make_toolset(self.gateway_url, await self.login.get_access_token())
            try:
                tool_list = await toolset.get_tools()
            finally:
                await toolset.close()
            self._mcp_tool_list = [tool.raw_mcp_tool for tool in tool_list]
        return self._mcp_tool_list

    async def get_schema_by_tool_dict(self):
        """Return the tools' inputSchemas by (server, tool)."""
        server_name = await self.get_server_name()
        return {(server_name, tool.name): tool.input_schema
                for tool in await self.get_mcp_tool_list()}

    async def parse_policy_models(self, policy_list):
        """Return ToolPolicy objects on this server from ToolConstraintsModels.

        Items may also be dicts: ADK passes those through when it fails to
        convert them, so they are validated here.
        """
        try:
            model_list = _POLICY_MODEL_LIST_ADAPTER.validate_python(policy_list)
        except ValidationError as error:
            message = "; ".join(f"{'.'.join(map(str, detail['loc']))}: {detail['msg']}"
                                for detail in error.errors())
            raise json_form.PolicyFormatError(f"invalid policies: {message}") from None
        server_name = await self.get_server_name()
        return json_form.tool_policy_list_from_json(
            [{**entry, "server": server_name} for entry in policy_list_to_json(model_list)])

    async def get_unconstrained_argument_list(self, policy_list):
        """Return the sensitive-looking arguments policy_list leaves unconstrained."""
        return json_form.get_unconstrained_argument_list(policy_list,
                                                         await self.get_schema_by_tool_dict())

    async def attenuate(self, token, policy_list, agent=None):
        """Return `token` with a caveat block allowing only `policy_list`.

        Emits `block_appended` with `agent`, the sub-agent the block is for.
        """
        return audit.append_caveat_block(token, policy_list,
                                         await self.get_schema_by_tool_dict(), self.emitter,
                                         issuer_key_id=self._root_key_id, agent=agent)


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
