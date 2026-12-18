"""Embedded mode: Leastward authorization inside the server, without a gateway.

Lets an MCP (Model Context Protocol) server built with the MCP Python SDK
(`MCPServer`) authorize its own tool calls as the gateway does. The server is
the OAuth resource server: it publishes protected resource metadata, verifies
every request's token, lists only the tools the token allows, refuses denied
calls before the tool runs, and gives tool handlers the verified token.

Implementation details:
    - built on the SDK's resource server support: `ServerAuthorization`
      gives the `TokenVerifier` and `AuthSettings` to pass to `MCPServer`,
      then `protect(mcp_server)` appends its `ServerMiddleware` (the SDK's
      `(ctx, call_next)` hook, provisional in SDK 2.3). The verifier rejects
      every token until `protect` ran, so a server that forgets it refuses
      everything instead of serving unchecked calls.
    - token verification (`_TokenVerifier`):
      `leastward.resource_server.verify_token` against the trusted issuers,
      for this server's name and endpoint, with the block limit
      `token_max_blocks`; a rejected token is answered by
      the SDK. The middleware verifies the token again, for one that
      expired since.
    - verified tokens are kept in a `TokenCache` (`token_cache`, on by
      default, `token_cache_size` bytes): a token seen before has only its
      expiry checked, so the middleware's second verification of a request
      is a lookup. The server keeps its own copy of the trusted issuers;
      assigning `issuer_by_key_id_dict` replaces it and empties the cache.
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
    - the middleware (`_AuthorizationMiddleware`) authorizes every request
      per method, as the gateway does.
    - budgets (`total_at_most`, `max_calls`): an allowed call spends its
      budgets in `ledger` as section 7.6 of the profile says
      (`leastward.budgets.decide_and_spend_async`: a store
      other than `InMemoryLedger` is called in a worker thread, off the
      event loop). An exhausted budget is a tool result with `isError:
      true` and the totals (cause `budget`); a ledger that cannot answer,
      one asking to try again later (`ledger_unavailable`). Without a
      ledger, calls of a budgeted tool are refused; the tool is still
      listed. Workers of one server must share one ledger (section 7.6).
    - audit events (`leastward.audit`, emitter `server` named by the
      resource URI, sink `audit_sink`, default the `leastward.audit`
      logger): `token_rejected` for every token error (in the verifier,
      and when a token expires during a request), `listing_served` per
      `tools/list`, `call_decided` per `tools/call` reaching a decision
      (`budgets.decide_and_spend_async`), arguments hashed, copied with
      `audit_arguments`; emitted before the tool runs, once the call's
      budgets are spent, with the final decision. `request_rejected`
      for `tools/call` params it refuses (`ts.read_call_params`); the SDK
      parses the body and checks the headers, so it reports neither
      duplicate names nor header mismatches. With
      `audit_fail_closed`, a sink failure answers -32603.
    - Origin and Host checks are the SDK's transport security settings;
      routing and `Mcp-Param-*` headers are checked by the SDK's 2026-07-28
      transport.
    - dependencies (extra `leastward[server]`): `mcp` (SDK 2.3), `jsonschema`.

Usage tips:
    from leastward.budgets import SqliteLedger
    from leastward.mcp_server import ServerAuthorization, get_verified_token
    from leastward.resource_server import TrustedIssuer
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

    # budgets: a ledger shared by every worker of the server
    authorization = ServerAuthorization(..., ledger=SqliteLedger("budgets.sqlite3"))
"""

import asyncio
import logging
import time
from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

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

from leastward.audit import audit
from leastward.budgets import LedgerUnavailableError, decide_and_spend_async
from leastward.resource_server import listing
from leastward.resource_server import resource_server as rs
from leastward.resource_server.token_cache import DEFAULT_TOKEN_CACHE_SIZE, TokenCache
from leastward.tool_schema import tool_schema as ts

logger = logging.getLogger(__name__)

_verified_token_var = ContextVar("leastward_verified_token", default=None)

# interval between two deletions of expired ledger entries
DEFAULT_LEDGER_CLEANUP_INTERVAL = timedelta(hours=1)


@dataclass(frozen=True)
class VerifiedToken:
    """The verified token of the request being served.

    Attributes:
        token (Biscuit): The token, signature and expiry checked.
        issuer (TrustedIssuer): Its issuer.
        user (str | None): The `user` fact of its authority block, which
            only the issuer writes: attenuated tokens keep it.
    """

    token: object
    issuer: rs.TrustedIssuer
    user: str | None


def get_verified_token():
    """Return the VerifiedToken of the request being served, or None outside one.

    The handler of an allowed request runs with the verified token in a
    contextvar.
    """
    return _verified_token_var.get()


class ServerAuthorization:
    """Leastward authorization of one MCP server built with the SDK's MCPServer.

    Args:
        server_name (str): The server's name, the `mcp:server` value of the
            tokens (the name the issuer grants tools under).
        resource_uri (str): Canonical URI of the MCP endpoint (RFC 8707),
            e.g. `https://notes.example/mcp`.
        authorization_server (str): Issuer identifier of the OAuth
            authorization server clients get tokens from.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id; an issuer must list `server_name` in its
            `server_set`. The server keeps a copy: assign the attribute to
            change them, which empties the token cache.
        authorizer_max_time (timedelta | None): Time limit of one
            authorization (a call, or one tool of a listing); None means
            `leastward.tool_schema.AUTHORIZER_MAX_TIME` (200 ms).
            Authorization runs on the event loop, pausing other requests.
        listing_constraint_description (bool): Append the token's
            constraints to the description of each listed tool.
        listing_constraint_keywords (bool): Add them as JSON Schema
            keywords to each listed `inputSchema`.
        listing_constraint_description_max_length (int): Characters of the
            description suffix.
        audit_sink (Callable[[dict], None] | None): Receives each audit
            event (`leastward.audit`); None writes them to the
            `leastward.audit` logger.
        audit_arguments (bool): Copy the arguments of calls into their
            `call_decided` events, next to their hash.
        audit_fail_closed (bool): Refuse a request whose audit event the
            sink could not take (-32603), instead of logging the failure.
        ledger (budgets.Ledger | None): Keeps the totals of the tokens'
            budgets (`leastward.budgets.InMemoryLedger`, `SqliteLedger`, or
            a store of the deployment's); None refuses calls of budgeted
            tools.
        ledger_cleanup_interval (timedelta): Interval between two deletions
            of the ledger's expired entries.
        token_cache (bool): Keep verified tokens, so a token seen before
            has only its expiry checked
            (`leastward.resource_server.TokenCache`).
        token_cache_size (int): Most bytes the cached tokens hold,
            counted decompressed (`DEFAULT_TOKEN_CACHE_SIZE`, 4 MiB, about
            70 MiB of memory).
        token_max_blocks (int | None): Most blocks a token may hold, the
            authority block included; a token past it is rejected as too
            costly before its signature is verified. None means
            `leastward.resource_server.DEFAULT_MAX_TOKEN_BLOCKS` (32).
    """

    def __init__(self, server_name, resource_uri, authorization_server, issuer_by_key_id_dict,
                 authorizer_max_time=None, listing_constraint_description=True,
                 listing_constraint_keywords=True,
                 listing_constraint_description_max_length=listing.DESCRIPTION_MAX_LENGTH,
                 audit_sink=None, audit_arguments=False, audit_fail_closed=False, ledger=None,
                 ledger_cleanup_interval=DEFAULT_LEDGER_CLEANUP_INTERVAL, token_cache=True,
                 token_cache_size=DEFAULT_TOKEN_CACHE_SIZE, token_max_blocks=None):
        max_length = listing_constraint_description_max_length
        if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length <= 0:
            raise ValueError("listing_constraint_description_max_length must be a positive "
                             "integer")
        if (not isinstance(ledger_cleanup_interval, timedelta)
                or ledger_cleanup_interval <= timedelta(0)):
            raise ValueError("ledger_cleanup_interval must be a positive timedelta")
        if (isinstance(token_cache_size, bool) or not isinstance(token_cache_size, int)
                or token_cache_size <= 0):
            raise ValueError("token_cache_size must be a positive integer")
        rs.check_max_blocks(token_max_blocks)

        self.server_name = server_name
        self.resource_uri = resource_uri
        self.token_cache = TokenCache(token_cache_size) if token_cache else None
        self.token_max_blocks = token_max_blocks
        self.issuer_by_key_id_dict = issuer_by_key_id_dict
        self.authorizer_max_time = authorizer_max_time
        self.listing_constraint_description = listing_constraint_description
        self.listing_constraint_keywords = listing_constraint_keywords
        self.listing_constraint_description_max_length = (
            listing_constraint_description_max_length)
        self.audit_arguments = audit_arguments
        self.emitter = audit.Emitter(audit.SERVER, resource_uri, sink=audit_sink,
                                     fail_closed=audit_fail_closed)
        self.token_verifier = _TokenVerifier(self)
        self.auth_settings = AuthSettings(issuer_url=authorization_server,
                                          resource_server_url=resource_uri,
                                          validate_token_resource=False)
        self.is_protecting = False
        self.ledger = ledger
        self.ledger_cleanup_interval = ledger_cleanup_interval
        self._last_cleanup = time.monotonic()

    @property
    def issuer_by_key_id_dict(self):
        """Trusted issuers by root key id; assigning copies them and empties the token cache."""
        return self._issuer_by_key_id_dict

    @issuer_by_key_id_dict.setter
    def issuer_by_key_id_dict(self, issuer_by_key_id_dict):
        self._issuer_by_key_id_dict = dict(issuer_by_key_id_dict)
        if self.token_cache is not None:
            self.token_cache.clear()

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
        """Return the VerifiedToken of a token (either text form) for this server.

        Raises:
            TokenError: The token is rejected (see `rs.verify_token`).
        """
        token, issuer = rs.verify_token(token_b64, self._issuer_by_key_id_dict, self.server_name,
                                        self.resource_uri, cache=self.token_cache,
                                        max_blocks=self.token_max_blocks)
        return VerifiedToken(token, issuer, rs.get_user(token))

    def emit_rejection(self, error, verified=None):
        """Emit the token_rejected event of a TokenError; a refused request needs no more."""
        token, issuer = error.token, error.issuer
        if token is None and verified is not None:
            token, issuer = verified.token, verified.issuer
        try:
            self.emitter.token_rejected(error.rejection_class, self.server_name,
                                        self.resource_uri, token,
                                        None if issuer is None else issuer.root_key_id)
        # the request is refused anyway
        except audit.AuditError:
            pass

    def start_ledger_cleanup(self):
        """Start deleting the ledger's expired entries if the interval has passed.

        Called by each call: one coming `ledger_cleanup_interval` or more
        after the last deletion (or the construction) starts the ledger's
        `delete_expired(now)` in a worker thread, without waiting for it; a
        failure is logged at WARNING. Ledgers without `delete_expired` (a
        store with expiry of its own) are left alone. The SDK's `MCPServer`
        has no lifespan hook of its own for a timer.
        """
        delete_expired = getattr(self.ledger, "delete_expired", None)
        if delete_expired is None:
            return
        now = time.monotonic()
        if now - self._last_cleanup < self.ledger_cleanup_interval.total_seconds():
            return

        self._last_cleanup = now
        asyncio.get_running_loop().run_in_executor(None, _delete_expired, delete_expired)


def _delete_expired(delete_expired):
    """Delete the expired entries of a ledger, logging a failure."""
    try:
        count = delete_expired(datetime.now(tz=UTC))
    except LedgerUnavailableError as error:
        logger.warning("expired budget entries not deleted: %s", error)
        return

    logger.debug("deleted %d expired budget entries", count)


class _TokenVerifier:
    """The SDK's TokenVerifier, on Leastward tokens.

    Checks the issuer trusted for the server, signature, expiry and
    audience (a token bound to another endpoint is rejected). A rejected
    token is answered by the SDK: 401 with `WWW-Authenticate: Bearer
    error="invalid_token", error_description="Authentication required",
    resource_metadata="<metadata URL>"`, the same for a missing, malformed,
    untrusted or expired token (the gateway gives the reason, and no error
    code without `Authorization` header). `AccessToken.subject` is the
    token's `user`.
    """

    def __init__(self, authorization):
        self.authorization = authorization

    async def verify_token(self, token):
        if not self.authorization.is_protecting:
            logger.error("token rejected: ServerAuthorization.protect() was not called")
            return None
        try:
            verified = self.authorization.verify(token)
        except rs.TokenError as error:
            self.authorization.emit_rejection(error)
            return None
        return AccessToken(token=token, client_id=verified.user or "", scopes=[],
                           subject=verified.user)


class _AuthorizationMiddleware:
    """The SDK's ServerMiddleware: per-method authorization of every request.

    Re-verifies the token the SDK verified (read from the HTTP request in
    the SDK context, `ctx.request.scope["user"]`), to get the Biscuit and
    its issuer. Per method, first failure wins:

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
      (`resource_server.get_listed_tool_set`), with the token's constraints
      shown in their description and `inputSchema`
      (`leastward.resource_server.listing`, switched by the
      `listing_constraint_*` parameters), or all of them unchanged with a
      catalog token (`catalog(server)`, issuer with `catalog=True`);
      `cacheScope: "private"`. Calls are still validated against the
      server's own schema.
    - `tools/call`: params of the wrong shape (`ts.read_call_params`: a
      `name` that is not a string, `arguments` present but not an object,
      `null` included, a UTF-16 surrogate in the name or the arguments):
      -32602. The SDK parses the body and the tool runs on that same value,
      so duplicate member names give no second reading. A tool
      `tools/list` would not show (unknown, ungranted, removed by a caveat
      block): -32602 (unknown tool); one hidden only because its schema
      changed since the token was compiled: a tool result with `isError:
      true` saying so and to get a new token
      (`resource_server.is_tool_listed`). Then the arguments are validated
      against the tool's `inputSchema` with jsonschema (the SDK validates
      only in the handler, after the middleware, and facts are projected by
      path) and authorized; a failure there is a tool result with `isError:
      true` and the reason (`resource_server.get_denial_reason`), so the
      model can adjust its call. Authorizations use `authorizer_max_time`;
      one stopped there (a busy host, cause `limit` for a call) is answered
      -32603 with `LIMIT_REASON`, not as a refusal (the middleware cannot
      set the HTTP status).
      A token that expired since it was verified is such a refusal too (the
      middleware cannot answer HTTP).
    - any other request (prompts, resources, completion, subscriptions,
      ping): -32601, as the gateway answers without passthrough. A server
      that wants unchecked methods serves them outside this server.
      Notifications pass.
    """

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
        try:
            if ctx.method == "tools/list":
                return await self._list_tools(ctx, call_next, verified)
            if ctx.method == "tools/call":
                return await self._call_tool(ctx, call_next, verified)
        # fail-closed audit: the event of this request could not be recorded
        except audit.AuditError:
            raise MCPError(INTERNAL_ERROR, "the request could not be audited") from None
        # an authorization stopped at the time limit: the host is busy
        except rs.ServerBusyError as error:
            raise MCPError(INTERNAL_ERROR, str(error)) from None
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
            self.authorization.emit_rejection(error)
            raise MCPError(INVALID_REQUEST, f"token rejected: {error}") from None

    async def _list_tools(self, ctx, call_next, verified):
        """Answer tools/list with the tools the token allows or catalogs."""
        result_dict = _get_wire_result(await self._call(ctx, call_next, verified))
        tool_list = result_dict.get("tools", [])
        authorization = self.authorization
        is_catalog = rs.has_catalog_access(verified.token, verified.issuer,
                                           authorization.server_name)
        if not is_catalog:
            try:
                listed_tool_set = rs.get_listed_tool_set(
                    verified.token, authorization.server_name,
                    {tool["name"]: tool.get("inputSchema") for tool in tool_list},
                    authorization.resource_uri, authorization.authorizer_max_time)
            except rs.TokenError as error:
                authorization.emit_rejection(error, verified)
                raise MCPError(INVALID_REQUEST, f"token rejected: {error}") from None
            tool_list = [tool for tool in tool_list if tool["name"] in listed_tool_set]
            tool_list = listing.annotate_tool_list(
                verified.token, authorization.server_name, tool_list,
                authorization.listing_constraint_description,
                authorization.listing_constraint_keywords,
                authorization.listing_constraint_description_max_length)

        authorization.emitter.listing_served(
            verified.token, verified.issuer.root_key_id, authorization.server_name,
            authorization.resource_uri, [tool["name"] for tool in tool_list], catalog=is_catalog)
        return {**result_dict, "tools": tool_list, "cacheScope": "private"}

    async def _call_tool(self, ctx, call_next, verified):
        """Authorize a tools/call and run it, or refuse it.

        Raises:
            audit.AuditError: The fail-closed audit sink failed.
        """
        authorization = self.authorization
        try:
            tool_name, arguments_dict = ts.read_call_params(ctx.params or {})
        except ts.InvalidRequestError as error:
            try:
                authorization.emitter.request_rejected(
                    verified.token, verified.issuer.root_key_id, error.code,
                    authorization.server_name, authorization.resource_uri, "tools/call")
            # the request is refused anyway
            except audit.AuditError:
                pass
            raise MCPError(INVALID_PARAMS, str(error)) from None
        schema_dict = await self._get_input_schema(tool_name)
        authorization.start_ledger_cleanup()
        try:
            decision = await decide_and_spend_async(
                verified.token, authorization.server_name, tool_name, arguments_dict,
                schema_dict, authorization.resource_uri, authorization.ledger,
                authorization.emitter, verified.issuer.root_key_id,
                copy_arguments=authorization.audit_arguments,
                max_time=authorization.authorizer_max_time,
                validate=lambda arguments: _validate(schema_dict, arguments))
        # the middleware cannot answer HTTP: a tool error says so
        except rs.TokenError as error:
            authorization.emit_rejection(error, verified)
            return _tool_error_result(f"token rejected: {error}")

        if decision.cause == rs.UNKNOWN_TOOL:
            raise MCPError(INVALID_PARAMS, f"Unknown tool: {tool_name}")
        if decision.cause == rs.LIMIT:
            raise MCPError(INTERNAL_ERROR, decision.reason)
        if decision.cause in (rs.VALIDATION, rs.LEDGER_UNAVAILABLE):
            return _tool_error_result(decision.reason)
        if not decision.is_allowed:
            return _tool_error_result(f"call denied by token: {decision.reason}")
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


def _validate(schema_dict, arguments_dict):
    """Return the refusal text of arguments the tool's schema rejects, or None."""
    try:
        validator = validator_for(schema_dict)(schema_dict, registry=Registry())
        error = best_match(validator.iter_errors(arguments_dict))
    except Unresolvable as unresolvable:
        return f"tool schema cannot be resolved: {unresolvable}"
    return None if error is None else f"invalid arguments: {error.message}"


def _tool_error_result(message):
    """Return a tools/call result reporting an error to the model."""
    return CallToolResult(content=[TextContent(type="text", text=message)], is_error=True)
