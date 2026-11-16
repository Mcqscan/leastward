"""
Intention:
    Resource server side of AgentDiet, shared by the gateway and by MCP (Model
    Context Protocol) servers that authorize their own calls (embedded mode):
    verify the Biscuit token presented with a request, list the tools it
    allows, tell whether it may read a server's whole tool catalog or a
    gateway's server list, and authorize tool calls against it. No web
    framework: callers parse HTTP and shape responses themselves.

Implementation details:
    - trusted issuers are `TrustedIssuer`s keyed by root key id: the token's
      `root_key_id` selects the issuer, whose public key verifies the
      signature. `verify_token` takes the base64 token itself (e.g. from the
      MCP SDK's `TokenVerifier`); `verify_authorization` first reads it from
      the request's `Authorization` headers (exactly one, `Bearer <base64>`).
      A missing or malformed header, an unknown key id, a bad signature, an
      issuer not trusted for the called server, an expired token, a token
      bound to another endpoint, or a
      token whose authority block names only compiler versions older than
      `ts.MIN_COMPILER_VERSION` (`OUTDATED_COMPILER_TEXT`: get a new token)
      raise `TokenError` (HTTP 401 for the caller); no `Authorization` header at
      all raises its subclass `MissingTokenError`, answered without an error
      code (RFC 6750, section 3.1). Requests not aimed at one server (a
      gateway's server list) skip the issuer trust check.
    - expiry: a token is expired when an authorization fails on a check that
      `agentdiet.caveats.is_expiry_check` recognizes, in any block (a holder
      may shorten the lifetime of a delegated token). Verification runs an
      authorizer with only `time(now)` and `allow if true` to find them, so
      every method gets 401; listings and calls check again, for tokens that
      expire in between. Expiry written as raw Datalog in another shape is
      a plain denial. A holder can forge an expiry failure in their own
      block (see `ts.get_failed_check_list`), which only gets their own
      token a 401. `is_expired` runs the same check on a verified token
      (e.g. to close server sessions of expired tokens).
    - granted tools are the `right(server, tool)` facts of the authority
      block: authorizer queries only see the authority block and the
      authorizer, so facts of appended blocks cannot widen the list.
    - listed tools (`get_listed_tool_set`) are the granted tools that also
      pass `agentdiet.tool_schema.authorize_listing`, so tools removed by a
      caveat block, and tools whose schema changed since the token was
      compiled (schema binding, `ts.get_schema_hash`), are left out.
    - `is_tool_listed` answers the same for the tool of a call, before the
      call is authorized: a tool the token does not list is an unknown
      tool for its holder. When the only checks hiding it are its schema
      bindings, it raises `CallDeniedError` instead, saying the tool's
      schema changed and to get a new token; a token whose caveat block
      removed the tool keeps it unknown.
    - every listing and call authorization gets `mcp:resource(uri)`, the
      canonical URI of the called endpoint, so a token can be bound to one
      server with `check if mcp:resource("<uri>")`. A failed check of
      exactly that shape (`cv.is_resource_check`), in any block, is a token
      error (`OTHER_AUDIENCE_TEXT`, HTTP 401), as MCP authorization
      answers a token for another audience, so that the client gets a new
      token; expiry is reported first. Verification checks it too when
      given the endpoint's URI (`resource_uri`), with
      `time(now)` and `mcp:resource(uri)` only. A holder can append an
      audience check of their own, which only gets their own token a 401.
    - every listing and call authorization also gets the compiler version
      check (`ts.get_compiler_check()`, added by `agentdiet.tool_schema`):
      tokens whose authority block was compiled before
      `ts.MIN_COMPILER_VERSION`, or without `ad:compiler`, are denied, so a
      compiler security fix can retire the tokens compiled with the flaw.
      Catalog access does not need it (it grants no call).
    - non-tool methods (`may_use_passthrough`, for gateway servers with
      passthrough): the token cannot restrict them one by one, but must list
      at least one tool of the server, so its rights and its caveat blocks
      still decide whether it reaches the server (its audience is checked
      first, as a token error).
    - catalog access is a `catalog(server)` fact of the authority block, for
      the same reason as rights. It lets the holder list every tool of the
      server (e.g. an issuer reading tool schemas), but grants no call:
      calls still need `right(server, tool)`.
    - server list access is a `catalog_index(true)` fact of the authority
      block, also for the same reason. It lets the holder see the names of
      the servers its issuer is trusted for.
    - catalog facts count only for issuers trusted with `catalog=True`.
    - `get_user` reads the `user(<user>)` fact of the authority block, which
      only the issuer can write: attenuated tokens keep it, appended blocks
      cannot change it. Only a string counts, and only when it is the one
      user of the block.
    - `authorize_call` runs `agentdiet.tool_schema.authorize_call` with the
      default policies. A denial, or an argument that cannot be projected
      into facts, raises `CallDeniedError` with a reason for the agent, and
      logs the raw Biscuit error (INFO, logger of this module). The
      projection checks the JSON type of every typed argument, so no
      validation against the tool's `inputSchema` is needed first; a
      server may still run one (e.g. for `enum` or `pattern`).
    - an argument that cannot be projected gets one fixed text per cause
      (`ts.ProjectionError.code`), naming its path: `argument rejected:
      `<path>` must be of type <types>, as the tool's schema says`, `...
      has more than 6 decimals`, `... is out of the range the token's
      checks can compare` (beyond +-(2^53 - 1), the int64 range once
      scaled, or a date before 1970), `... must be an RFC 3339 date-time
      with an offset, e.g. 2026-01-01T12:00:00Z`. A value of no JSON type
      gets `argument rejected: an argument is not a JSON value`.
    - the reason explains each failed check in plain words
      (`agentdiet.caveats.decompiler`): what the argument must be, its
      value, how to fix the call, and where the check comes from (`issuer
      grant` for the authority block, `attenuation block N` for an
      appended one, `server` for the authorizer's own checks), so the
      model knows what it may change. Checks the decompiler does not
      recognize are quoted. Messages are deduplicated and joined by
      newlines, at most `REASON_LENGTH` characters (`(and N more)` for the
      rest). A refusal at the authorizer's limits (the time limit of
      `max_time`) says the call is too large for the token's checks
      (`LIMIT_REASON`); one where a check met a value it cannot compare
      (`ts.TYPE_ERROR_TEXT`: a `null` against a bound or a pattern, or a
      value of another type than the check's) says so (`TYPE_ERROR_REASON`:
      Biscuit aborts, so no failed check is reported); one without failed
      checks says the token does not grant the tool. A block whose schema
      binding of the tool failed was compiled against another schema: its
      argument checks would be read in the wrong units (a bound of 100 on
      an integer reads 0.0001 once the argument is a number), so they are
      left out and the schema change is the reason. Values
      and parameters are quoted (`cv.quote_value`): a block written by
      another holder cannot turn the reason into instructions.
    - `max_time` (calls, listings, passthrough) is the authorizer's time
      limit; None means `ts.AUTHORIZER_MAX_TIME`. The expiry check keeps the
      default: it runs no argument check.
    - `now` (verification, calls, listings, passthrough) fixes the time of
      the authorization (`ts.authorize_call`) or of the expiry check; None
      means the current time.
    - no revocation check yet (see the root TODO.md).

Usage tips:
    issuer_by_key_id_dict = {1: TrustedIssuer("issuer", 1, public_key,
                                              frozenset({"orders"}), catalog=True)}
    token, issuer = verify_authorization(request.headers.getlist("authorization"),
                                         issuer_by_key_id_dict, "orders")
    token, issuer = verify_token(token_b64, issuer_by_key_id_dict, "orders")
    resource_uri = "https://mcp.example/orders/mcp"
    get_granted_tool_set(token, "orders")          # {"query_orders", ...}
    schema_by_tool_name_dict = {"query_orders": query_schema}
    get_listed_tool_set(token, "orders", schema_by_tool_name_dict, resource_uri)
    is_tool_listed(token, "orders", "query_orders", query_schema, resource_uri)
    may_use_passthrough(token, "orders", schema_by_tool_name_dict, resource_uri)
    has_catalog_access(token, issuer, "orders")    # True if catalog("orders")
    has_catalog_index_access(token, issuer)        # True if catalog_index(true)
    get_user(token)                                # "alice" or None
    is_expired(token)                              # True once expired
    authorize_call(token, "orders", "query_orders", arguments_dict, schema_dict,
                   resource_uri, max_time=timedelta(milliseconds=50))
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime

from biscuit_auth import (
    AuthorizationError,
    AuthorizerBuilder,
    Biscuit,
    Fact,
    Policy,
    PublicKey,
    Rule,
)

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import decompiler as dc
from agentdiet.tool_schema import tool_schema as ts

logger = logging.getLogger(__name__)

# the longest reason given to the agent
REASON_LENGTH = 300
# why a token compiled before ts.MIN_COMPILER_VERSION is rejected
OUTDATED_COMPILER_TEXT = "token compiled by an outdated issuer; get a new token"
# why a token whose expiry check fails is rejected
EXPIRED_TEXT = "token expired"
# why a token whose audience check fails at this endpoint is rejected
OTHER_AUDIENCE_TEXT = "token is for another server"
# reason of a call denied at the authorizer's time limit
LIMIT_REASON = ("the call is too large for the token's checks (time limit reached); "
                "send fewer items per call")
# reason of a call whose argument a check cannot compare (Biscuit aborts)
TYPE_ERROR_REASON = ("an argument has a value the token's checks cannot compare (a null, or "
                     "another type than the check's); send a value of the type the check "
                     "expects")
# reason of a call holding a value of no JSON type
NOT_JSON_REASON = "argument rejected: an argument is not a JSON value"
# per projection error code, the reason of a call; {path} is the argument
_PROJECTION_REASON_BY_CODE = {
    ts.WRONG_TYPE: "argument rejected: `{path}` must be of type {types}, as the tool's "
                   "schema says",
    ts.TOO_PRECISE: "argument rejected: `{path}` has more than 6 decimals",
    ts.OUT_OF_RANGE: "argument rejected: `{path}` is out of the range the token's checks "
                     "can compare",
    ts.INVALID_DATE_TIME: "argument rejected: `{path}` must be an RFC 3339 date-time with an "
                          "offset, e.g. 2026-01-01T12:00:00Z",
}


@dataclass(frozen=True)
class TrustedIssuer:
    """A token issuer the resource server trusts, and the servers it may grant.

    Attributes:
        name (str): Name of the issuer, for logs and errors.
        root_key_id (int): `root_key_id` of the tokens it signs.
        public_key (PublicKey): Key verifying their signature.
        server_set (frozenset[str]): Servers it may grant tools of.
        catalog (bool): Whether its catalog facts (`catalog(server)`,
            `catalog_index(true)`) count.
    """

    name: str
    root_key_id: int
    public_key: PublicKey
    server_set: frozenset
    catalog: bool = False


class TokenError(Exception):
    """The request carries no token the resource server accepts for this server."""


class MissingTokenError(TokenError):
    """The request carries no Authorization header."""


class CallDeniedError(Exception):
    """The token does not allow this tool call."""


def verify_authorization(authorization_list, issuer_by_key_id_dict, server_name=None,
                         resource_uri=None):
    """Verify the token of a request's Authorization headers.

    Args:
        authorization_list (list[str]): Values of the `Authorization`
            headers of the request.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.
        resource_uri (str | None): Canonical URI of the called endpoint;
            None skips the audience check, for requests not aimed at one
            endpoint.

    Returns:
        tuple[Biscuit, TrustedIssuer]: The verified token and its issuer.

    Raises:
        MissingTokenError: The request has no Authorization header.
        TokenError: The header is not one Bearer token, or `verify_token`
            rejects the token.
    """
    if not authorization_list:
        raise MissingTokenError("no Authorization header")
    if len(authorization_list) != 1:
        raise TokenError("expected exactly one Authorization header")
    scheme, _, token_b64 = authorization_list[0].strip().partition(" ")
    if scheme.lower() != "bearer" or not token_b64.strip():
        raise TokenError("expected a Bearer token")
    return verify_token(token_b64, issuer_by_key_id_dict, server_name, resource_uri)


def verify_token(token_b64, issuer_by_key_id_dict, server_name=None, resource_uri=None,
                 now=None):
    """Verify a base64 token and check its issuer may grant the server.

    Args:
        token_b64 (str): The token, base64 (URL-safe) as in a Bearer header.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.
        resource_uri (str | None): Canonical URI of the called endpoint
            (`mcp:resource`); None skips the audience check.
        now (datetime | None): Aware time of the expiry check; None means
            the current time.

    Returns:
        tuple[Biscuit, TrustedIssuer]: The verified token and its issuer.

    Raises:
        TokenError: The token is malformed, not signed by a trusted issuer,
            expired, bound to another endpoint, compiled by an outdated
            compiler, or its issuer is not trusted for `server_name`.
    """
    selected_issuer_list = []

    def get_public_key(root_key_id):
        issuer = issuer_by_key_id_dict.get(root_key_id)
        selected_issuer_list.append(issuer)
        # None makes verification fail
        return issuer.public_key if issuer is not None else None

    try:
        token = Biscuit.from_base64(token_b64.strip(), get_public_key)
    # broad on purpose: any decoding or verification failure is a rejection
    except Exception:  # noqa: BLE001
        raise TokenError("token is malformed or not signed by a trusted issuer") from None
    issuer = selected_issuer_list[-1]
    if server_name is not None and server_name not in issuer.server_set:
        raise TokenError("token issuer is not trusted for this server")

    _check_expiry(token, now, resource_uri)
    _check_compiler_version(token)
    return token, issuer


def get_granted_tool_set(token, server_name):
    """Return the tools of server_name granted by the token's authority block."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("granted($tool) <- right({server}, $tool)",
                                      {"server": server_name}))
    return {fact.terms[0] for fact in fact_list if isinstance(fact.terms[0], str)}


def get_listed_tool_set(token, server_name, schema_by_tool_name_dict, resource_uri,
                        max_time=None, now=None):
    """Return the tools the token allows, whatever their arguments.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        schema_by_tool_name_dict (Mapping[str, dict]): Candidate tools (e.g.
            the server's tools) and their `inputSchema`.
        resource_uri (str): Canonical URI of the called endpoint.
        max_time (timedelta | None): Time limit of each authorization.
        now (datetime | None): Aware time of the listing; None means the
            current time.

    Returns:
        set[str]: The candidates granted by the authority block and passing
        the checks of every block, for a listing.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
    """
    granted_tool_set = get_granted_tool_set(token, server_name)
    return {tool_name for tool_name, schema_dict in schema_by_tool_name_dict.items()
            if tool_name in granted_tool_set
            and _authorize_listing(token, server_name, tool_name, schema_dict, resource_uri,
                                   max_time, now) is None}


def is_tool_listed(token, server_name, tool_name, schema_dict, resource_uri, max_time=None,
                   now=None):
    """Return whether the token lists a tool, before a call of it is authorized.

    A tool the token does not list is unknown to its holder, except when
    the only checks that hide it are schema bindings of this tool (its
    schema changed since the token was compiled): then the holder learns
    it, so that it gets a new token.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        schema_dict (dict): The tool's `inputSchema`.
        resource_uri (str): Canonical URI of the called endpoint.
        max_time (timedelta | None): Time limit of the authorization.
        now (datetime | None): Aware time of the call; None means the
            current time.

    Returns:
        bool: True when listed, False when the tool is unknown to the token.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        CallDeniedError: Only the tool's schema bindings hide it; the
            message is the reason for the agent.
    """
    if tool_name not in get_granted_tool_set(token, server_name):
        return False
    error = _authorize_listing(token, server_name, tool_name, schema_dict, resource_uri,
                               max_time, now)
    if error is None:
        return True

    source_list = ts.get_failed_check_list(error)
    is_drift = bool(source_list) and all(
        _is_schema_binding_of(source, server_name, tool_name) for source in source_list)
    if is_drift:
        logger.info("tool hidden by its schema binding: server=%r tool=%r: %s", server_name,
                    tool_name, error)
        raise CallDeniedError(get_denial_reason(error, server_name, tool_name, {}, schema_dict))
    return False


def may_use_passthrough(token, server_name, schema_by_tool_name_dict, resource_uri,
                        max_time=None, now=None):
    """Return whether the token may use the server's non-tool methods.

    No fact describes non-tool methods yet, so the token cannot restrict
    them one by one. It must at least list one tool of the server: this
    enforces its audience (`mcp:resource`), its rights on the server, and
    caveat blocks that remove every tool of the server. Catalog facts do
    not count.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        schema_by_tool_name_dict (Mapping[str, dict]): The server's tools
            and their `inputSchema`.
        resource_uri (str): Canonical URI of the called endpoint.
        max_time (timedelta | None): Time limit of each authorization.
        now (datetime | None): Aware time of the request; None means the
            current time.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
    """
    return bool(get_listed_tool_set(token, server_name, schema_by_tool_name_dict, resource_uri,
                                    max_time, now))


def has_catalog_access(token, issuer, server_name):
    """Return whether the token may list every tool of server_name.

    True when the issuer is trusted with `catalog=True` and the token's
    authority block holds `catalog(server_name)`.
    """
    if not issuer.catalog:
        return False
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("catalog_granted($server) <- catalog($server)"))
    return any(fact.terms[0] == server_name for fact in fact_list)


def has_catalog_index_access(token, issuer):
    """Return whether the token may list the servers of its issuer.

    True when the issuer is trusted with `catalog=True` and the token's
    authority block holds `catalog_index(true)`.
    """
    if not issuer.catalog:
        return False
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("index_granted($value) <- catalog_index($value)"))
    return any(fact.terms[0] is True for fact in fact_list)


def get_user(token):
    """Return the `user` of the authority block, or None unless it is exactly one string."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("subject($user) <- user($user)"))
    user_set = {fact.terms[0] for fact in fact_list}
    if len(user_set) != 1 or not isinstance(next(iter(user_set)), str):
        return None
    return next(iter(user_set))


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict, resource_uri,
                   max_time=None, now=None):
    """Authorize one tools/call against a verified token.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): `params.arguments` of the request, already
            validated against `schema_dict`.
        schema_dict (dict): The tool's `inputSchema`.
        resource_uri (str): Canonical URI of the called endpoint.
        max_time (timedelta | None): Time limit of the authorization.
        now (datetime | None): Aware time of the call; None means the
            current time.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        CallDeniedError: The token's checks or policies deny the call, or an
            argument cannot be projected into facts; its message is the
            reason for the agent.
        ts.InvalidRequestError: The arguments are not an object, or the
            tool name or the arguments hold a surrogate: an invalid
            request, not a refusal.
    """
    try:
        ts.authorize_call(token, server_name, tool_name, arguments_dict, schema_dict,
                          extra_fact_list=[_get_resource_fact(resource_uri)],
                          max_time=max_time, now=now)
    except AuthorizationError as error:
        _raise_if_token_error(error)
        logger.info("call denied: server=%r tool=%r: %s", server_name, tool_name, error)
        reason = get_denial_reason(error, server_name, tool_name, arguments_dict, schema_dict)
        raise CallDeniedError(reason) from None
    except ts.ProjectionError as error:
        raise CallDeniedError(get_projection_reason(error)) from None
    except TypeError:
        raise CallDeniedError(NOT_JSON_REASON) from None


def get_denial_reason(error, server_name, tool_name, arguments_dict, schema_dict):
    """Return the reason for the agent of a denied call.

    Args:
        error (AuthorizationError): The denial.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): Arguments of the call.
        schema_dict (dict): The tool's `inputSchema`.

    Returns:
        str: One message per failed check (see the module docstring), at
        most `REASON_LENGTH` characters.
    """
    if ts.LIMIT_ERROR_TEXT in str(error):
        return LIMIT_REASON
    if ts.TYPE_ERROR_TEXT in str(error):
        return TYPE_ERROR_REASON
    detail_list = ts.get_failed_check_detail_list(error)
    if not detail_list:
        return f"the token does not grant the tool {cv.quote_value(tool_name)}"

    schema_by_tool_dict = {(server_name, tool_name): schema_dict}
    drifted_origin_set = {origin for origin, source in detail_list
                          if _is_schema_binding_of(source, server_name, tool_name)}
    message_list = []
    for origin, source in detail_list:
        # compiled against another schema: read in the wrong units
        if origin in drifted_origin_set and _is_argument_check(source, schema_by_tool_dict):
            continue
        message = _explain_failed_check(origin, source, schema_by_tool_dict, arguments_dict)
        if message not in message_list:
            message_list.append(message)
    return _join_messages(message_list)


def get_projection_reason(error):
    """Return the reason for the agent of a call with an unprojectable argument.

    Args:
        error (ts.ProjectionError): The error of the projection.

    Returns:
        str: The fixed text of its code (see the module docstring).
    """
    return _PROJECTION_REASON_BY_CODE[error.code].format(
        path=cv.format_path(error.path_list or []), types=" or ".join(error.type_list))


def is_expired(token):
    """Return whether an expiry check of a verified token fails now."""
    try:
        _check_expiry(token)
    except TokenError:
        return True
    return False


def _check_expiry(token, now=None, resource_uri=None):
    """Raise TokenError if an expiry or audience check of the token fails.

    At now (None: the current time); the audience only when resource_uri
    is given: without `mcp:resource`, every audience check fails.
    """
    if now is None:
        now = datetime.now(tz=UTC)
    fact_list = [Fact("time({now})", {"now": now.astimezone(UTC)})]
    if resource_uri is not None:
        fact_list.append(_get_resource_fact(resource_uri))
    builder = ts.build_authorizer_builder(fact_list, [Policy("allow if true")])
    try:
        builder.build(token).authorize()
    # other checks fail without call facts: only expiry and audience count
    except AuthorizationError as error:
        _raise_if_token_error(error, check_audience=resource_uri is not None)


def _authorize_listing(token, server_name, tool_name, schema_dict, resource_uri, max_time,
                       now):
    """Return None if the token lists the tool, else the AuthorizationError.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
    """
    try:
        ts.authorize_listing(token, server_name, tool_name, schema_dict,
                             extra_fact_list=[_get_resource_fact(resource_uri)],
                             max_time=max_time, now=now)
    except AuthorizationError as error:
        _raise_if_token_error(error)
        return error
    return None


def _is_schema_binding_of(source, server_name, tool_name):
    """Return whether a check source is a schema binding of server_name/tool_name."""
    recognized = dc.recognize_check(source)
    return (recognized is not None and recognized.kind == dc.SCHEMA_BINDING
            and (recognized.server_name, recognized.tool_name) == (server_name, tool_name))


def _is_argument_check(source, schema_by_tool_dict):
    """Return whether a check source is a constraint on the call's arguments."""
    recognized = dc.recognize_check(source, schema_by_tool_dict)
    return recognized is not None and recognized.kind in (dc.CONSTRAINT, dc.REQUIRED_ARRAY)


def _check_compiler_version(token):
    """Raise TokenError if the authority block names only compilers older than the minimum.

    Tokens without `ad:compiler` (e.g. catalog tokens) pass: they are
    denied at listings and calls, which check the version too.
    """
    authorizer = AuthorizerBuilder().build(token)
    version_list = [fact.terms[0] for fact in
                    authorizer.query(Rule("version($v) <- ad:compiler($v)"))]
    is_recent = any(isinstance(version, int) and not isinstance(version, bool)
                    and version >= ts.MIN_COMPILER_VERSION for version in version_list)
    if version_list and not is_recent:
        raise TokenError(OUTDATED_COMPILER_TEXT)


def _raise_if_token_error(error, check_audience=True):
    """Raise TokenError if an AuthorizationError lists a failed expiry or audience check.

    Expiry first. A failed audience check means another endpoint only
    when the authorizer had `mcp:resource` (check_audience).
    """
    source_list = ts.get_failed_check_list(error)
    if any(cv.is_expiry_check(source) for source in source_list):
        raise TokenError(EXPIRED_TEXT) from None
    if check_audience and any(cv.is_resource_check(source) for source in source_list):
        raise TokenError(OTHER_AUDIENCE_TEXT) from None


def _explain_failed_check(origin, source, schema_by_tool_dict, arguments_dict):
    """Return one failed check in plain words, prefixed with where it comes from."""
    if origin == ts.AUTHORIZER:
        where = "server"
    elif origin == 0:
        where = "issuer grant"
    else:
        where = f"attenuation block {origin}"

    recognized = dc.recognize_check(source, schema_by_tool_dict)
    if recognized is None:
        return f"{where}: this check failed: {cv.quote_value(source)}"
    if recognized.kind == dc.CONSTRAINT:
        value = dc.get_argument_value(arguments_dict, recognized.path_list)
        return f"{where}: {recognized.constraint.explain_violation(value)}"
    if recognized.kind == dc.COMPILER:
        return f"{where}: the token was compiled by an outdated issuer; get a new token"
    if recognized.kind == dc.PROJECTION:
        return f"{where}: the token needs a newer version of this server's authorizer"
    if recognized.kind == dc.SCHEMA_BINDING:
        return (f"{where}: the schema of the tool {cv.quote_value(recognized.tool_name)} "
                f"changed since the token was issued; get a new token")
    if recognized.kind == dc.TOOL_ALLOW:
        tool_list = [tool for _, tool in recognized.tool_pair_list]
        return f"{where}: only the tools {cv.quote_value(tool_list)} are allowed"

    if recognized.kind == dc.REQUIRED_ARRAY:
        path = cv.format_path(recognized.path_list)
        return f"{where}: `{path}` is missing; this token requires it"

    # an expiry or audience check: authorize_call raises a token error
    # before any reason
    return f"{where}: this check failed: {cv.quote_value(source)}"


def _join_messages(message_list):
    """Join messages by newlines within REASON_LENGTH, counting the ones left out."""
    # room for "(and N more)" after the first message, when others follow
    first_length = REASON_LENGTH
    if len(message_list) > 1:
        first_length -= len(f"\n(and {len(message_list) - 1} more)")
    text = message_list[0]
    if len(text) > first_length:
        text = text[:first_length - 3] + "..."
    for index, message in enumerate(message_list[1:], start=1):
        remaining_count = len(message_list) - index
        more = f"\n(and {remaining_count - 1} more)" if remaining_count > 1 else ""
        if len(text) + 1 + len(message) + len(more) > REASON_LENGTH:
            return f"{text}\n(and {remaining_count} more)"
        text += "\n" + message
    return text


def _get_resource_fact(resource_uri):
    """Return the `mcp:resource(uri)` fact of the called endpoint."""
    return Fact("mcp:resource({uri})", {"uri": resource_uri})
