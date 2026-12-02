"""
Intention:
    Holder side of Leastward, for agent harnesses that delegate to
    sub-agents holding Biscuit tokens narrowed (attenuated) from a root
    token, for one MCP (Model Context Protocol) server, behind a Leastward
    gateway or in embedded mode: get and verify the root token, read the
    server it is for, fetch the server's tool schemas, parse policies
    written by a model, and append caveat blocks. No agent framework:
    integrations (e.g. Google ADK's) build their toolsets and sub-agents on
    top of it.

Implementation details:
    - needs the extra `leastward[client]` (`mcp`, `httpx2`).
    - `TokenAttenuator` gets the root token from a `GatewayLogin`
      (`login.py`: MCP authorization flow, token kept until it expires),
      reads either text form of it (`leastward.compression`: compressed,
      as the issuer hands it out, or plain) and verifies it with the
      issuer's public keys from its JWKS. When the login hands out a new
      token (the previous one expired), the keys are fetched again, so key
      rotation is followed.
    - the server's tools are fetched with the root token on first use and
      cached (`fetch_tool_list`: the MCP SDK's `Client` over Streamable
      HTTP, every page of `tools/list`): their `inputSchema`s are needed to
      compile policies.
    - attenuation is offline: `leastward.audit.append_caveat_block`
      compiles the caveat block, appends it and emits a `block_appended`
      audit event naming the agent that asked (`agent`), the policies and
      the child token's revocation ids, through the attenuator's emitter
      (`harness` kind, named `HARNESS_NAME` unless one is given; default
      sink: the `leastward.audit` logger). The root key id of the event is
      the one the root token was verified with.
    - the server name (the `mcp:server` value of the checks) comes from the
      root token: the `right(server, tool)` facts of its authority block,
      which the issuer writes for the one server the token is for
      (`get_server_name`). A URL does not carry it (an embedded server is at
      `.../mcp`). It is read again with each new root token; a token with
      rights on no server or on several is refused (`ValueError`).
    - policies written by a model are `ToolConstraints`
      (`leastward.caveats.caveats`, a policy without `server`).
      `parse_policy_models` validates them again, so items may also be raw
      dicts (some frameworks pass arguments they could not convert through
      as dicts, which `json_form` would read with unknown fields ignored).
      Validation, parsing and compiling errors are `ValueError`s with a
      short message, so callers can return them to the model.
    - `get_unconstrained_argument_list` reports the arguments of granted
      tools that look sensitive (a recipient, a URL, a path, a branch, by
      schema `format` or name) and have no constraint
      (`json_form.get_unconstrained_argument_list`), for the harness to log
      or give back to the model.

Usage tips:
    from leastward.holder import TokenAttenuator, login_from_env
    attenuator = TokenAttenuator(login_from_env())
    policy_list = await attenuator.parse_policy_models([{"tool": "notes_get"}])
    token = await attenuator.attenuate(await attenuator.get_root_token(), policy_list,
                                       agent="reader")
"""

from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from pydantic import TypeAdapter, ValidationError

from leastward import compression
from leastward.audit import audit
from leastward.biscuit import AuthorizerBuilder, Biscuit, Rule
from leastward.caveats import caveats as cv
from leastward.caveats import json_form

# name of the attenuator's default audit emitter
HARNESS_NAME = "leastward"

_POLICY_MODEL_LIST_ADAPTER = TypeAdapter(list[cv.ToolConstraints])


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


async def fetch_tool_list(server_url, token_text):
    """Return the tools (MCP `Tool`s) the server lists for the token, every page."""
    http_client = create_mcp_http_client(headers={"Authorization": f"Bearer {token_text}"})
    async with http_client, Client(streamable_http_client(server_url,
                                                          http_client=http_client)) as client:
        tool_list = []
        cursor = None
        while True:
            result = await client.list_tools(cursor=cursor)
            tool_list.extend(result.tools)
            cursor = result.next_cursor
            if cursor is None:
                return tool_list


class TokenAttenuator:
    """Narrows the root token to tool policies on the login's server."""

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
            self._mcp_tool_list = await fetch_tool_list(self.gateway_url,
                                                        await self.login.get_access_token())
        return self._mcp_tool_list

    async def get_schema_by_tool_dict(self):
        """Return the tools' inputSchemas by (server, tool)."""
        server_name = await self.get_server_name()
        return {(server_name, tool.name): tool.input_schema
                for tool in await self.get_mcp_tool_list()}

    async def parse_policy_models(self, policy_list):
        """Return ToolPolicy objects on this server from ToolConstraints.

        Items may also be dicts, validated here.
        """
        try:
            model_list = _POLICY_MODEL_LIST_ADAPTER.validate_python(policy_list)
        except ValidationError as error:
            message = "; ".join(f"{'.'.join(map(str, detail['loc']))}: {detail['msg']}"
                                for detail in error.errors())
            raise json_form.PolicyFormatError(f"invalid policies: {message}") from None

        server_name = await self.get_server_name()
        return [cv.ToolPolicy(server=server_name, tool=model.tool, constraints=model.constraints)
                for model in model_list]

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
