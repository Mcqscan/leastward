"""
Intention:
    Verify the Biscuit token presented with a request to an MCP (Model Context
    Protocol) server behind the gateway, list the tools it grants, tell
    whether it may read the server's whole tool catalog or the gateway's
    server list, and authorize tool calls against it.

Implementation details:
    - the token comes from a single `Authorization: Bearer <base64>` header.
      Its `root_key_id` selects the issuer, whose public key verifies the
      signature. A missing or malformed header, an unknown key id, a bad
      signature, or an issuer not trusted for the called server raise
      `TokenError` (HTTP 401 for the caller). Requests not aimed at one
      server (the server list) skip the issuer trust check.
    - granted tools are the `right(server, tool)` facts of the authority
      block: authorizer queries only see the authority block and the
      authorizer, so facts of appended blocks cannot widen the list. Rights
      removed by attenuation are not reflected (see TODO.md).
    - catalog access is a `catalog(server)` fact of the authority block, for
      the same reason. It lets the holder list every tool of the server
      (e.g. ad_studio building its catalog through the gateway), but grants
      no call: calls still need `right(server, tool)`.
    - server list access is a `catalog_index(true)` fact of the authority
      block, also for the same reason. It lets the holder see the names of
      the servers its issuer is trusted for.
    - `authorize_call` runs `agentdiet.tool_schema.authorize_call` with the
      default policies. A denial, or an argument that cannot be projected
      into facts, raises `CallDeniedError` with a reason for the agent. The
      reason may quote failed checks, which any holder can read in the
      token anyway.
    - no revocation check yet (see TODO.md).

Usage tips:
    token, issuer = verify_token(request.headers.getlist("authorization"),
                                 config.issuer_by_key_id_dict, "orders")
    get_granted_tool_set(token, "orders")          # {"query_orders", ...}
    has_catalog_access(token, "orders")            # True if catalog("orders")
    has_catalog_index_access(token)                # True if catalog_index(true)
    authorize_call(token, "orders", "query_orders", arguments_dict, schema_dict)
"""

from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import AuthorizationError, AuthorizerBuilder, Biscuit, Rule


class TokenError(Exception):
    """The request carries no token the gateway accepts for this server."""


class CallDeniedError(Exception):
    """The token does not allow this tool call."""


def verify_token(authorization_list, issuer_by_key_id_dict, server_name=None):
    """Verify the request's token and check its issuer may grant the server.

    Args:
        authorization_list (list[str]): Values of the `Authorization`
            headers of the request.
        issuer_by_key_id_dict (dict): Trusted issuers by root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.

    Returns:
        tuple[Biscuit, IssuerConfig]: The verified token and its issuer.

    Raises:
        TokenError: The token is missing, malformed, not signed by a trusted
            issuer, or its issuer is not trusted for `server_name`.
    """
    if len(authorization_list) != 1:
        raise TokenError("expected exactly one Authorization header")
    scheme, _, token_b64 = authorization_list[0].strip().partition(" ")
    token_b64 = token_b64.strip()
    if scheme.lower() != "bearer" or not token_b64:
        raise TokenError("expected a Bearer token")

    selected_issuer_list = []

    def get_public_key(root_key_id):
        issuer = issuer_by_key_id_dict.get(root_key_id)
        selected_issuer_list.append(issuer)
        # None makes verification fail
        return issuer.public_key if issuer is not None else None

    try:
        token = Biscuit.from_base64(token_b64, get_public_key)
    # broad on purpose: any decoding or verification failure is a rejection
    except Exception:
        raise TokenError("token is malformed or not signed by a trusted issuer") from None
    issuer = selected_issuer_list[-1]
    if server_name is not None and server_name not in issuer.server_set:
        raise TokenError("token issuer is not trusted for this server")
    return token, issuer


def get_granted_tool_set(token, server_name):
    """Return the tools of server_name granted by the token's authority block."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("granted($tool) <- right({server}, $tool)",
                                      {"server": server_name}))
    return {fact.terms[0] for fact in fact_list if isinstance(fact.terms[0], str)}


def has_catalog_access(token, server_name):
    """Return whether the token's authority block grants catalog(server_name)."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("catalog_granted($server) <- catalog($server)"))
    return any(fact.terms[0] == server_name for fact in fact_list)


def has_catalog_index_access(token):
    """Return whether the token's authority block grants catalog_index(true)."""
    authorizer = AuthorizerBuilder().build(token)
    fact_list = authorizer.query(Rule("index_granted($value) <- catalog_index($value)"))
    return any(fact.terms[0] is True for fact in fact_list)


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict):
    """Authorize one tools/call against a verified token.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): `params.arguments` of the request, already
            validated against `schema_dict`.
        schema_dict (dict): The tool's `inputSchema`.

    Raises:
        CallDeniedError: The token's checks or policies deny the call, or an
            argument cannot be projected into facts.
    """
    try:
        ts.authorize_call(token, server_name, tool_name, arguments_dict, schema_dict)
    except AuthorizationError as error:
        raise CallDeniedError(str(error)) from None
    except (ValueError, TypeError) as error:
        raise CallDeniedError(f"argument rejected: {error}") from None
