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
      issuer not trusted for the called server, or an expired token raise
      `TokenError` (HTTP 401 for the caller); no `Authorization` header at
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
      caveat block are left out.
    - every listing and call authorization gets `mcp:resource(uri)`, the
      canonical URI of the called endpoint, so a token can be bound to one
      server with `check if mcp:resource("<uri>")`.
    - every listing and call authorization also gets the compiler version
      check (`agentdiet.caveats.get_compiler_check()`): tokens whose
      authority block was compiled before `cv.MIN_COMPILER_VERSION`, or
      without `ad:compiler`, are denied, so a compiler security fix can
      retire the tokens compiled with the flaw. Catalog access does not
      need it (it grants no call).
    - non-tool methods (`may_use_passthrough`, for gateway servers with
      passthrough): the token cannot restrict them one by one, but must list
      at least one tool of the server, so its audience binding, its rights
      and its caveat blocks still decide whether it reaches the server.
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
      cannot change it.
    - `authorize_call` runs `agentdiet.tool_schema.authorize_call` with the
      default policies. A denial, or an argument that cannot be projected
      into facts, raises `CallDeniedError` with a reason for the agent. The
      reason may quote failed checks, which any holder can read in the
      token anyway. Validate the arguments against the tool's `inputSchema`
      first: facts are projected by path, so `{"amount": [20]}` would not
      match an optional `amount` limit.
    - no revocation check yet (see the root TODO.md).

Usage tips:
    issuer_by_key_id_dict = {1: TrustedIssuer("issuer", 1, public_key,
                                              frozenset({"orders"}), catalog=True)}
    token, issuer = verify_authorization(request.headers.getlist("authorization"),
                                         issuer_by_key_id_dict, "orders")
    token, issuer = verify_token(token_b64, issuer_by_key_id_dict, "orders")
    resource_uri = "https://mcp.example/orders/mcp"
    get_granted_tool_set(token, "orders")          # {"query_orders", ...}
    get_listed_tool_set(token, "orders", ["query_orders"], resource_uri)
    may_use_passthrough(token, "orders", ["query_orders"], resource_uri)
    has_catalog_access(token, issuer, "orders")    # True if catalog("orders")
    has_catalog_index_access(token, issuer)        # True if catalog_index(true)
    get_user(token)                                # "alice" or None
    is_expired(token)                              # True once expired
    authorize_call(token, "orders", "query_orders", arguments_dict, schema_dict,
                   resource_uri)
"""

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
from agentdiet.tool_schema import tool_schema as ts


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


def verify_authorization(authorization_list, issuer_by_key_id_dict, server_name=None):
    """Verify the token of a request's Authorization headers.

    Args:
        authorization_list (list[str]): Values of the `Authorization`
            headers of the request.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.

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
    return verify_token(token_b64, issuer_by_key_id_dict, server_name)


def verify_token(token_b64, issuer_by_key_id_dict, server_name=None):
    """Verify a base64 token and check its issuer may grant the server.

    Args:
        token_b64 (str): The token, base64 (URL-safe) as in a Bearer header.
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.

    Returns:
        tuple[Biscuit, TrustedIssuer]: The verified token and its issuer.

    Raises:
        TokenError: The token is malformed, not signed by a trusted issuer,
            expired, or its issuer is not trusted for `server_name`.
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

    _check_expiry(token)
    return token, issuer


def get_granted_tool_set(token, server_name):
    """Return the tools of server_name granted by the token's authority block."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("granted($tool) <- right({server}, $tool)",
                                      {"server": server_name}))
    return {fact.terms[0] for fact in fact_list if isinstance(fact.terms[0], str)}


def get_listed_tool_set(token, server_name, tool_name_iterable, resource_uri):
    """Return the tools of tool_name_iterable the token allows, whatever arguments.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name_iterable (Iterable[str]): Candidate tools (e.g. the
            server's tools).
        resource_uri (str): Canonical URI of the called endpoint.

    Returns:
        set[str]: The candidates granted by the authority block and passing
        the checks of every block, for a listing.

    Raises:
        TokenError: The token expired.
    """
    granted_tool_set = get_granted_tool_set(token, server_name)
    listed_tool_set = set()
    for tool_name in tool_name_iterable:
        if tool_name not in granted_tool_set:
            continue
        try:
            ts.authorize_listing(token, server_name, tool_name,
                                 extra_fact_list=[_get_resource_fact(resource_uri)],
                                 extra_check_list=[cv.get_compiler_check()])
        except AuthorizationError as error:
            _raise_if_expired(error)
            continue
        listed_tool_set.add(tool_name)

    return listed_tool_set


def may_use_passthrough(token, server_name, tool_name_iterable, resource_uri):
    """Return whether the token may use the server's non-tool methods.

    No fact describes non-tool methods yet, so the token cannot restrict
    them one by one. It must at least list one tool of the server: this
    enforces its audience (`mcp:resource`), its rights on the server, and
    caveat blocks that remove every tool of the server. Catalog facts do
    not count.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name_iterable (Iterable[str]): The server's tools.
        resource_uri (str): Canonical URI of the called endpoint.

    Raises:
        TokenError: The token expired.
    """
    return bool(get_listed_tool_set(token, server_name, tool_name_iterable, resource_uri))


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
    """Return the `user` fact of the authority block, or None if not exactly one."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("subject($user) <- user($user)"))
    user_set = {fact.terms[0] for fact in fact_list}
    if len(user_set) != 1:
        return None
    return str(next(iter(user_set)))


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict, resource_uri):
    """Authorize one tools/call against a verified token.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): `params.arguments` of the request, already
            validated against `schema_dict`.
        schema_dict (dict): The tool's `inputSchema`.
        resource_uri (str): Canonical URI of the called endpoint.

    Raises:
        TokenError: The token expired.
        CallDeniedError: The token's checks or policies deny the call, or an
            argument cannot be projected into facts.
    """
    try:
        ts.authorize_call(token, server_name, tool_name, arguments_dict, schema_dict,
                          extra_fact_list=[_get_resource_fact(resource_uri)],
                          extra_check_list=[cv.get_compiler_check()])
    except AuthorizationError as error:
        _raise_if_expired(error)
        raise CallDeniedError(str(error)) from None
    except (ValueError, TypeError) as error:
        raise CallDeniedError(f"argument rejected: {error}") from None


def is_expired(token):
    """Return whether an expiry check of a verified token fails now."""
    try:
        _check_expiry(token)
    except TokenError:
        return True
    return False


def _check_expiry(token):
    """Raise TokenError if an expiry check of the token fails now."""
    builder = ts.build_authorizer_builder([Fact("time({now})", {"now": datetime.now(tz=UTC)})],
                                          [Policy("allow if true")])
    try:
        builder.build(token).authorize()
    # other checks fail without call facts: only expiry counts here
    except AuthorizationError as error:
        _raise_if_expired(error)


def _raise_if_expired(error):
    """Raise TokenError if an AuthorizationError lists a failed expiry check."""
    if any(cv.is_expiry_check(check) for check in ts.get_failed_check_list(error)):
        raise TokenError("token expired") from None


def _get_resource_fact(resource_uri):
    """Return the `mcp:resource(uri)` fact of the called endpoint."""
    return Fact("mcp:resource({uri})", {"uri": resource_uri})
