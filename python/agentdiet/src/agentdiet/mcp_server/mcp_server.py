"""
Intention:
    Embedded mode: let an MCP (Model Context Protocol) server built with the
    MCP Python SDK (`MCPServer`) verify AgentDiet Biscuit tokens and authorize
    its own tool calls, without a gateway in front of it, with the same
    behaviour as the gateway. The server is the OAuth resource server: it
    publishes protected resource metadata naming the issuer, verifies the
    token of every request, lists only the tools the token allows, refuses
    calls the token denies before the tool runs, and gives tool handlers the
    verified token and its `user` (e.g. to serve that user's data).

Implementation details:
    - built on the SDK's resource server support: `ServerAuthorization`
      gives the `TokenVerifier` and `AuthSettings` to pass to `MCPServer`,
      then `protect(mcp_server)` appends its `ServerMiddleware` (the SDK's
      `(ctx, call_next)` hook, provisional in SDK 2.3). The verifier rejects
      every token until `protect` ran, so a server that forgets it refuses
      everything instead of serving unchecked calls.
    - token verification: `agentdiet.resource_server.verify_token` against
      the trusted issuers, for this server's name and endpoint (issuer
      trusted for it, signature, expiry, audience: a token bound to another
      endpoint is rejected). A rejected token is answered by the SDK: 401 with
      `WWW-Authenticate: Bearer error="invalid_token", error_description=
      "Authentication required", resource_metadata="<metadata URL>"`, the
      same for a missing, malformed, untrusted or expired token (the gateway
      gives the reason, and no error code without `Authorization` header).
      `AccessToken.subject` is the token's `user`.
    - `AuthSettings`: `issuer_url` is the authorization server (the issuer)
      published in the metadata, `resource_server_url` the canonical URI of
      the endpoint, also the `mcp:resource(uri)` value listings and calls
      are authorized with. `validate_token_resource=False`: tokens carry no
      RFC 8707 resource field; audience binding is the token's own `check
      if mcp:resource(...)` plus the issuer trust per server name. No
      scopes: rights and caveats are in the token. The metadata lives at
      `<origin>/.well-known/oauth-protected-resource<path>` (RFC 9728); the
      MCP endpoint path (`streamable_http_path`, default `/mcp`) must match
      the path of `resource_server_url`.
    - the middleware re-verifies the token the SDK verified (read from the
      HTTP request in the SDK context, `ctx.request.scope["user"]`), to get
      the Biscuit and its issuer. Per method, first failure wins:
      - requests on protocol revisions before 2026-07-28 (sessions after
        `initialize`): `UnsupportedProtocolVersion` (-32022), as the gateway
        answers them; their notifications are dropped. Session handlers run
        apart from the request that carried the token.
      - no verified token (e.g. stdio, or the app built without the
        verifier): -32600, nothing served.
      - `server/discover`: served, capabilities reduced to `tools` (without
        `listChanged`: `subscriptions/listen` is refused), versions to
        2026-07-28 ones.
      - `tools/list`: tools the token allows whatever their arguments
        (`resource_server.get_listed_tool_set`), with the token's
        constraints shown in their description and `inputSchema`
        (`agentdiet.resource_server.listing`, switched by the
        `listing_constraint_*` parameters), or all of them unchanged with a
        catalog token (`catalog(server)`, issuer with `catalog=True`);
        `cacheScope: "private"`. Calls are still validated against the
        server's own schema.
      - `call_next` returns the wire form (the SDK serializes results inside
        the chain): `tools/list` and `server/discover` are filtered as
        dicts, and any other shape is an internal error, never passed
        unfiltered.
      - `tools/call`: params of the wrong shape (`ts.read_call_params`: a
        `name` that is not a string, `arguments` present but not an object,
        `null` included, a UTF-16 surrogate in the name or the arguments):
        -32602. The SDK parses the body and the tool runs on that same
        value, so duplicate member names give no second reading. A tool
        `tools/list` would not show (unknown,
        ungranted, removed by a caveat block): -32602 (unknown tool); one
        hidden only because its schema changed since the token was
        compiled: a tool result with `isError: true` saying so and to get a
        new token (`resource_server.is_tool_listed`). Then
        the arguments are validated against the tool's `inputSchema` with
        jsonschema (the SDK validates only in the handler, after the
        middleware, and facts are projected by path) and authorized; a
        failure there is a tool result with `isError: true` and the reason
        (`resource_server.get_denial_reason`), so the model can adjust its
        call. Authorizations use `authorizer_max_time`. A token that expired
        since it was verified is such a refusal too (the middleware cannot
        answer HTTP). Each decision is logged (INFO) with the token's
        `user`, never the arguments.
      - any other request (prompts, resources, completion, subscriptions,
        ping): -32601, as the gateway answers without passthrough. A
        server that wants unchecked methods serves them outside this
        server. Notifications pass.
    - the handler of an allowed request runs with the verified token in a
      contextvar: `get_verified_token()` returns it (`VerifiedToken`: the
      Biscuit, its issuer, its `user`). The `user` comes from the authority
      block, which only the issuer writes: attenuated tokens keep it.
    - Origin and Host checks are the SDK's transport security settings;
      routing and `Mcp-Param-*` headers are checked by the SDK's 2026-07-28
      transport.
    - dependencies (extra `agentdiet[server]`): `mcp` (SDK 2.3), `jsonschema`.

Usage tips:
    from agentdiet.mcp_server.mcp_server import ServerAuthorization, get_verified_token
    from agentdiet.resource_server.resource_server import TrustedIssuer
    from mcp.server.mcpserver import MCPServer

    authorization = ServerAuthorization(
        "notes", "https://notes.example/mcp", "https://issuer.example",
        {1: TrustedIssuer("issuer", 1, public_key, frozenset({"notes"}))})
    mcp = MCPServer("notes", token_verifier=authorization.token_verifier,
                    auth=authorization.auth_settings)
    authorization.protect(mcp)

    @mcp.tool()
    def list_notes() -> list[str]:
        return notes_of(get_verified_token().user)

    uvicorn.run(mcp.streamable_http_app(), host="127.0.0.1", port=8300)
"""

import logging
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass

from jsonschema.exceptions import best_match
from jsonschema.validators import validator_for
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.shared.exceptions import MCPError
from mcp.shared.inbound import unsupported_protocol_version_rejection
from mcp_types import CallToolResult, TextContent
from mcp_types.jsonrpc import INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from referencing import Registry
from referencing.exceptions import Unresolvable

from agentdiet.resource_server import listing
from agentdiet.resource_server import resource_server as rs
from agentdiet.tool_schema import tool_schema as ts

logger = logging.getLogger(__name__)

_verified_token_var = ContextVar("agentdiet_verified_token", default=None)


@dataclass(frozen=True)
class VerifiedToken:
    """The verified token of the request being served.

    Attributes:
        token (Biscuit): The token, signature and expiry checked.
        issuer (TrustedIssuer): Its issuer.
        user (str | None): The `user` fact of its authority block.
    """

    token: object
    issuer: rs.TrustedIssuer
    user: str | None


def get_verified_token():
    """Return the VerifiedToken of the request being served, or None outside one."""
    return _verified_token_var.get()


class ServerAuthorization:
    """AgentDiet authorization of one MCP server built with the SDK's MCPServer.

    Args:
        server_name (str): The server's name, the `mcp:server` value of the
            tokens (the name the issuer grants tools under).
        resource_uri (str): Canonical URI of the MCP endpoint (RFC 8707),
            e.g. `https://notes.example/mcp`.
        authorization_server (str): Issuer identifier of the OAuth
            authorization server clients get tokens from.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id; an issuer must list `server_name` in its
            `server_set`.
        authorizer_max_time (timedelta | None): Time limit of one
            authorization (a call, or one tool of a listing); None means
            `agentdiet.tool_schema.AUTHORIZER_MAX_TIME` (20 ms).
            Authorization runs on the event loop, pausing other requests.
        listing_constraint_description (bool): Append the token's
            constraints to the description of each listed tool.
        listing_constraint_keywords (bool): Add them as JSON Schema
            keywords to each listed `inputSchema`.
        listing_constraint_description_max_length (int): Characters of the
            description suffix.
    """

    def __init__(self, server_name, resource_uri, authorization_server, issuer_by_key_id_dict,
                 authorizer_max_time=None, listing_constraint_description=True,
                 listing_constraint_keywords=True,
                 listing_constraint_description_max_length=listing.DESCRIPTION_MAX_LENGTH):
        max_length = listing_constraint_description_max_length
        if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length <= 0:
            raise ValueError("listing_constraint_description_max_length must be a positive "
                             "integer")

        self.server_name = server_name
        self.resource_uri = resource_uri
        self.issuer_by_key_id_dict = issuer_by_key_id_dict
        self.authorizer_max_time = authorizer_max_time
        self.listing_constraint_description = listing_constraint_description
        self.listing_constraint_keywords = listing_constraint_keywords
        self.listing_constraint_description_max_length = (
            listing_constraint_description_max_length)
        self.token_verifier = _TokenVerifier(self)
        self.auth_settings = AuthSettings(issuer_url=authorization_server,
                                          resource_server_url=resource_uri,
                                          validate_token_resource=False)
        self.is_protecting = False

    def protect(self, mcp_server):
        """Append the authorization middleware to an MCPServer.

        Call it once, after building the server with `token_verifier` and
        `auth_settings`; tokens are rejected until then.
        """
        if self.is_protecting:
            raise RuntimeError("protect() was already called")
        mcp_server.middleware.append(_AuthorizationMiddleware(self, mcp_server))
        self.is_protecting = True

    def verify(self, token_b64):
        """Return the VerifiedToken of a base64 token for this server.

        Raises:
            TokenError: The token is rejected (see `rs.verify_token`).
        """
        token, issuer = rs.verify_token(token_b64, self.issuer_by_key_id_dict, self.server_name,
                                        self.resource_uri)
        return VerifiedToken(token, issuer, rs.get_user(token))


class _TokenVerifier:
    """The SDK's TokenVerifier, on AgentDiet tokens."""

    def __init__(self, authorization):
        self.authorization = authorization

    async def verify_token(self, token):
        if not self.authorization.is_protecting:
            logger.error("token rejected: ServerAuthorization.protect() was not called")
            return None
        try:
            verified = self.authorization.verify(token)
        except rs.TokenError as error:
            logger.info("token rejected: %s", error)
            return None
        return AccessToken(token=token, client_id=verified.user or "", scopes=[],
                           subject=verified.user)


class _AuthorizationMiddleware:
    """The SDK's ServerMiddleware: per-method authorization of every request."""

    def __init__(self, authorization, mcp_server):
        self.authorization = authorization
        self.mcp_server = mcp_server

    async def __call__(self, ctx, call_next):
        if ctx.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            if ctx.request_id is None:
                return None
            rejection = unsupported_protocol_version_rejection(ctx.protocol_version)
            raise MCPError(rejection.code, rejection.message, rejection.data)
        if ctx.request_id is None:
            return await call_next(ctx)

        verified = self._get_verified_token(ctx)
        if ctx.method == "server/discover":
            return _reduce_discover_result(await self._call(ctx, call_next, verified))
        if ctx.method == "tools/list":
            return await self._list_tools(ctx, call_next, verified)
        if ctx.method == "tools/call":
            return await self._call_tool(ctx, call_next, verified)
        raise MCPError(METHOD_NOT_FOUND, f"Method not found: {ctx.method}")

    def _get_verified_token(self, ctx):
        """Return the VerifiedToken of the request the SDK authenticated."""
        user = None if ctx.request is None else ctx.request.scope.get("user")
        if not isinstance(user, AuthenticatedUser):
            raise MCPError(INVALID_REQUEST, "request carries no verified token")
        try:
            return self.authorization.verify(user.access_token.token)
        # expired since the SDK verified it
        except rs.TokenError as error:
            raise MCPError(INVALID_REQUEST, f"token rejected: {error}") from None

    async def _list_tools(self, ctx, call_next, verified):
        """Answer tools/list with the tools the token allows or catalogs."""
        result_dict = _get_wire_result(await self._call(ctx, call_next, verified))
        tool_list = result_dict.get("tools", [])
        authorization = self.authorization
        if not rs.has_catalog_access(verified.token, verified.issuer, authorization.server_name):
            try:
                listed_tool_set = rs.get_listed_tool_set(
                    verified.token, authorization.server_name,
                    {tool["name"]: tool.get("inputSchema") for tool in tool_list},
                    authorization.resource_uri, authorization.authorizer_max_time)
            except rs.TokenError as error:
                raise MCPError(INVALID_REQUEST, f"token rejected: {error}") from None
            tool_list = [tool for tool in tool_list if tool["name"] in listed_tool_set]
            tool_list = listing.annotate_tool_list(
                verified.token, authorization.server_name, tool_list,
                authorization.listing_constraint_description,
                authorization.listing_constraint_keywords,
                authorization.listing_constraint_description_max_length)

        return {**result_dict, "tools": tool_list, "cacheScope": "private"}

    async def _call_tool(self, ctx, call_next, verified):
        """Authorize a tools/call and run it, or refuse it."""
        try:
            tool_name, arguments_dict = ts.read_call_params(ctx.params or {})
        except ts.InvalidRequestError as error:
            raise MCPError(INVALID_PARAMS, str(error)) from None
        schema_dict = await self._get_input_schema(tool_name)
        try:
            is_listed = schema_dict is not None and rs.is_tool_listed(
                verified.token, self.authorization.server_name, tool_name, schema_dict,
                self.authorization.resource_uri, self.authorization.authorizer_max_time)
        except rs.TokenError as error:
            self._log_call(verified, tool_name, "token expired")
            return _tool_error_result(f"token rejected: {error}")
        except rs.CallDeniedError as denied:
            self._log_call(verified, tool_name, "tool schema changed")
            return _tool_error_result(f"call denied by token: {denied}")
        if not is_listed:
            self._log_call(verified, tool_name, "unknown tool")
            raise MCPError(INVALID_PARAMS, f"Unknown tool: {tool_name}")

        try:
            validator = validator_for(schema_dict)(schema_dict, registry=Registry())
            error = best_match(validator.iter_errors(arguments_dict))
        except Unresolvable as unresolvable:
            self._log_call(verified, tool_name, "unresolvable schema")
            return _tool_error_result(f"tool schema cannot be resolved: {unresolvable}")
        if error is not None:
            self._log_call(verified, tool_name, "invalid arguments")
            return _tool_error_result(f"invalid arguments: {error.message}")

        try:
            rs.authorize_call(verified.token, self.authorization.server_name, tool_name,
                              arguments_dict, schema_dict, self.authorization.resource_uri,
                              self.authorization.authorizer_max_time)
        except rs.TokenError as error:
            self._log_call(verified, tool_name, "token expired")
            return _tool_error_result(f"token rejected: {error}")
        except rs.CallDeniedError as denied:
            self._log_call(verified, tool_name, "denied by token")
            return _tool_error_result(f"call denied by token: {denied}")
        self._log_call(verified, tool_name, "allowed")
        return await self._call(ctx, call_next, verified)

    async def _get_input_schema(self, tool_name):
        """Return the inputSchema of a tool of the server, or None if unknown."""
        for tool in await self.mcp_server.list_tools():
            if tool.name == tool_name:
                return tool.input_schema
        return None

    @staticmethod
    async def _call(ctx, call_next, verified):
        """Run the rest of the chain with the verified token in the contextvar."""
        reset_token = _verified_token_var.set(verified)
        try:
            return await call_next(ctx)
        finally:
            _verified_token_var.reset(reset_token)

    def _log_call(self, verified, tool_name, outcome):
        """Log one tools/call decision with the token's user."""
        logger.info("tools/call user=%r server=%r tool=%r: %s", verified.user,
                    self.authorization.server_name, tool_name, outcome)


def _reduce_discover_result(result):
    """Return a discover result limited to tools and 2026-07-28 revisions."""
    result_dict = _get_wire_result(result)
    return {
        **result_dict,
        "capabilities": {"tools": {}},
        "supportedVersions": [version for version in result_dict.get("supportedVersions", [])
                              if version in MODERN_PROTOCOL_VERSIONS],
    }


def _get_wire_result(result):
    """Return the wire form (dict) of a result from the rest of the chain.

    The SDK serializes handler results inside the chain, so `call_next`
    gives the wire form; any other shape is refused rather than passed
    unfiltered.
    """
    if not isinstance(result, Mapping):
        raise MCPError(INTERNAL_ERROR, "unexpected result shape from the server")
    return dict(result)


def _tool_error_result(message):
    """Return a tools/call result reporting an error to the model."""
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)
