"""Resource server side of Leastward: token verification and authorization.

Shared by the gateway and by MCP (Model Context Protocol) servers in embedded
mode: verifies the Biscuit token presented with a request, lists the tools it
allows, tells whether it may read a server's whole tool catalog or a gateway's
server list, and authorizes tool calls against it. No web framework: callers
parse HTTP and shape responses themselves.

Implementation details:
    - every function wraps the core library, in Rust (`leastward._core`,
      the crate's `resource_server` module), except `decide_call`, which
      sequences the listing question, the deployment's `validate` and
      `authorize_call` here, so an exception `validate` raises propagates
      as it is. Verification and authorization release the GIL. The
      classes (`TrustedIssuer`, `TokenError`, `FailedCheck`,
      `CallDeniedError`, `CallDecision`) are Python's.
    - trusted issuers are `TrustedIssuer`s keyed by root key id: the token's
      `root_key_id` selects the issuer, whose public key verifies the
      signature (`verify_token`, `verify_authorization`). Every rejected
      token raises `TokenError` (HTTP 401 for the caller).
    - size and shape (sections 7.1 and 7.5 of the profile): verification
      rejects a token past `compression.MAX_TOKEN_BYTES` in either form as
      malformed; one of more blocks than `max_blocks`
      (`DEFAULT_MAX_TOKEN_BLOCKS` unless the caller sets another) as
      `too_costly`, before its signature is verified (the `TokenError`
      then carries no token); and one holding a rule, an expression of more than
      `MAX_EXPRESSION_OPS` operations (closure bodies included) or more
      than `MAX_TOKEN_SYMBOLS` symbols over its blocks (`TOO_COSTLY_TEXT`,
      class `too_costly`), before any of its checks is evaluated.
    - recognized blocks (section 7.1 of the profile): verification rejects a
      token holding a block that is not compiler output
      (`UNRECOGNIZED_BLOCK_TEXT`, class `unrecognized_lw_block`); holders
      attenuate with `leastward.caveats.compile_caveat_block`. Listings and
      calls accept any token.
    - cost (section 7.5 of the profile): the `Biscuit` that `verify_token`
      returns carries the token's pattern checks, and `authorize_call`
      denies a call whose values make them cost more than the core's
      `MAX_AUTHORIZATION_COST` (cause `cost`, `COST_REASON`) before the
      authorizer runs; a token read otherwise has them read at each call.
    - expiry (sections 7.1 and 7.3 of the profile): a token is expired
      when a check of the expiry shape (`leastward.caveats.is_expiry_check`)
      fails, in any block. Verification runs an authorizer with only
      `time(now)` and `allow if true` to find them, so every method gets
      401; listings and calls check again, for tokens that expire in
      between.
    - grants (`right(server, tool)`, `catalog(server)`,
      `catalog_index(true)`, `user(<user>)`) are read from the authority
      block only, with authorizer queries (section 7.2).
    - every listing and call authorization gets `mcp:resource(uri)`, the
      canonical URI of the called endpoint. A failed audience check
      (`cv.is_resource_check`), in any block, is a token error
      (`OTHER_AUDIENCE_TEXT`, HTTP 401), expiry reported first (sections
      7.1 and 7.3). Verification checks it too when given the endpoint's
      URI (`resource_uri`).
    - every listing and call authorization also gets the compiler check of
      section 7.3 (`ts.get_compiler_check()`, added by
      `leastward.tool_schema`). Catalog access does not need it (it grants
      no call).
    - budgets (`total_at_most`, `max_calls`): a resource server keeping a
      budget ledger passes `has_ledger=True` to `authorize_call` and
      `decide_call`; an allowed call then returns the `BudgetEntry`s it
      spends (`CallDecision.budget_entry_list`, read from the declarations
      the authorizer holds once the call is allowed, the authority block's
      first), each with the `key`, `amount`, `limit` and `expires_at` of
      section 7.6. The caller spends them all or none before the tool
      runs; for the first entry whose limit would be passed,
      `get_budget_denial(entry, spent)` gives the `CallDeniedError` (cause
      `budget`), and `get_ledger_unavailable_denial()` the one of a ledger
      that cannot be reached (`ledger_unavailable`). Without a ledger, a
      budgeted tool is refused by its presence check (section 5.4); a
      negative or `null` budgeted argument is refused before the ledger,
      as section 7.6 says.
    - `max_time` (calls, listings, passthrough) is the authorizer's time
      limit; None means `ts.AUTHORIZER_MAX_TIME`. The expiry check keeps the
      default: it runs no argument check.
    - run limits (section 7.5 of the profile): the step limit reached by
      the listing question or a query refuses the token (`TOO_COSTLY`), by
      a call's authorization only, the call (cause `cost`). The time limit
      depends on the host's load: a call stopped there is a decision of
      cause `limit` (`LIMIT_REASON`) to answer as a transient server
      error, a listing or a query raises `ServerBusyError`.
    - `now` (verification, calls, listings, passthrough) fixes the time of
      the authorization (`ts.authorize_call`) or of the expiry check; None
      means the current time.
    - verified tokens (`TokenCache`, module `token_cache`): with a cache,
      `verify_token` and `verify_authorization` return a token found there
      for the same server name, resource URI and trusted issuers once its
      expiry is compared with `now`, without verifying it again; a token
      they verify is stored. Rejected tokens are never stored.
    - no revocation check yet (issue #78).

Usage tips:
    issuer_by_key_id_dict = {1: TrustedIssuer("issuer", 1, public_key,
                                              frozenset({"orders"}), catalog=True)}
    token, issuer = verify_authorization(request.headers.getlist("authorization"),
                                         issuer_by_key_id_dict, "orders")
    token, issuer = verify_token(token_b64, issuer_by_key_id_dict, "orders")
    cache = TokenCache()
    token, issuer = verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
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
    decision = decide_call(token, "orders", "query_orders", arguments_dict, schema_dict,
                           resource_uri)
    decision.is_allowed, decision.cause, decision.reason    # False, "checks", "..."
    decision = decide_call(token, "bank", "transfer", arguments_dict, schema_dict,
                           resource_uri, has_ledger=True)
    decision.budget_entry_list   # [BudgetEntry(key='["…","bank","transfer",["amount"]]', ...)]
    get_budget_denial(decision.budget_entry_list[0], spent=480_000_000)   # CallDeniedError
"""

import hashlib
import logging
import math
import time
from dataclasses import dataclass, field

from leastward import _core
from leastward.biscuit import PublicKey

logger = logging.getLogger(__name__)

# longest reason of a refusal, in characters
REASON_LENGTH = _core.REASON_LENGTH
OUTDATED_COMPILER_TEXT = _core.OUTDATED_COMPILER_TEXT
EXPIRED_TEXT = _core.EXPIRED_TEXT
OTHER_AUDIENCE_TEXT = _core.OTHER_AUDIENCE_TEXT
# reason of a call whose values make the token's pattern checks too costly
COST_REASON = _core.COST_REASON
# reason of a call stopped at the authorizer's time limit (the host is busy)
LIMIT_REASON = _core.LIMIT_REASON
# reason of a call whose argument a check cannot compare (Biscuit aborts)
TYPE_ERROR_REASON = _core.TYPE_ERROR_REASON
# reason of a call holding a value of no JSON type
NOT_JSON_REASON = _core.NOT_JSON_REASON
# why a token holding a block that is not compiler output is rejected;
# {block} is the block's index
UNRECOGNIZED_BLOCK_TEXT = _core.UNRECOGNIZED_BLOCK_TEXT
# why a token of too many blocks, or holding a rule, an expression longer
# than MAX_EXPRESSION_OPS or more than MAX_TOKEN_SYMBOLS symbols, is rejected
TOO_COSTLY_TEXT = _core.TOO_COSTLY_TEXT
# most operations an expression of a token may hold, closure bodies included
MAX_EXPRESSION_OPS = _core.MAX_EXPRESSION_OPS
# most symbols a token may hold, summed over its blocks
MAX_TOKEN_SYMBOLS = _core.MAX_TOKEN_SYMBOLS
# most blocks a token may hold, the authority block included, unless the
# deployment sets another limit: an issued token holds two, and each
# attenuation adds one
DEFAULT_MAX_TOKEN_BLOCKS = _core.DEFAULT_MAX_TOKEN_BLOCKS
# reason of a call whose budgets could not be spent
LEDGER_UNAVAILABLE_REASON = _core.LEDGER_UNAVAILABLE_REASON

# rejection classes of a token (audit events)
MALFORMED_OR_UNTRUSTED = "malformed_or_untrusted"
UNTRUSTED_ISSUER = "untrusted_issuer"
EXPIRED = "expired"
OTHER_AUDIENCE = "other_audience"
OUTDATED_COMPILER = "outdated_compiler"
TOO_COSTLY = "too_costly"
UNRECOGNIZED_LW_BLOCK = "unrecognized_lw_block"
REJECTION_CLASS_LIST = [MALFORMED_OR_UNTRUSTED, UNTRUSTED_ISSUER, EXPIRED, OTHER_AUDIENCE,
                        OUTDATED_COMPILER, TOO_COSTLY, UNRECOGNIZED_LW_BLOCK]

# causes of a denied call (audit events)
UNKNOWN_TOOL = "unknown_tool"
SCHEMA_CHANGED = "schema_changed"
CHECKS = "checks"
NO_RIGHT = "no_right"
LIMIT = "limit"
EVALUATION_ERROR = "evaluation_error"
UNPROJECTABLE = "unprojectable"
VALIDATION = "validation"
BUDGET = "budget"
LEDGER_UNAVAILABLE = "ledger_unavailable"
COST = "cost"
DENIAL_CAUSE_LIST = [UNKNOWN_TOOL, SCHEMA_CHANGED, CHECKS, NO_RIGHT, LIMIT, EVALUATION_ERROR,
                     UNPROJECTABLE, VALIDATION, BUDGET, LEDGER_UNAVAILABLE, COST]

# the type of a failed check no compiled shape recognizes
OTHER_CHECK = "other"


@dataclass(frozen=True)
class TrustedIssuer:
    """A token issuer the resource server trusts, and the servers it may grant.

    Attributes:
        name (str): Name of the issuer, for logs and errors.
        root_key_id (int | None): `root_key_id` of the tokens it signs;
            None for tokens signed without one.
        public_key (PublicKey): Key verifying their signature.
        server_set (frozenset[str]): Servers it may grant tools of.
        catalog (bool): Whether its catalog facts (`catalog(server)`,
            `catalog_index(true)`) count.
    """

    name: str
    root_key_id: int | None
    public_key: PublicKey
    server_set: frozenset
    catalog: bool = False


class TokenError(Exception):
    """The request carries no token the resource server accepts for this server.

    Answered with HTTP 401.

    Attributes:
        rejection_class (str | None): Why, for audit events, one of
            `REJECTION_CLASS_LIST`: `malformed_or_untrusted` for a header,
            decoding (decompression included) or signature failure,
            `untrusted_issuer`, `expired`, `other_audience`,
            `outdated_compiler`, `too_costly` for a rule, an expression
            longer than `MAX_EXPRESSION_OPS` or more than
            `MAX_TOKEN_SYMBOLS` symbols, `unrecognized_lw_block` for a block
            that is not compiler output; None for `MissingTokenError`.
        token (Biscuit | None): The token, once its signature is verified.
        issuer (TrustedIssuer | None): Its issuer, likewise.
    """

    def __init__(self, message, rejection_class=MALFORMED_OR_UNTRUSTED, token=None,
                 issuer=None):
        super().__init__(message)
        self.rejection_class = rejection_class
        self.token = token
        self.issuer = issuer


class MissingTokenError(TokenError):
    """The request carries no Authorization header.

    Answered without an error code (RFC 6750, section 3.1).
    """

    def __init__(self, message):
        super().__init__(message, rejection_class=None)


class ServerBusyError(Exception):
    """A listing or a query of the token stopped at the authorizer's time limit.

    The host is too busy: not a decision on the token or the call, which
    may pass later (`LIMIT_REASON`; HTTP 503 at the gateway). A call
    stopped there is a decision instead, cause `LIMIT`.
    """


@dataclass(frozen=True)
class FailedCheck:
    """One failed check of a denied call, read back.

    Attributes:
        origin (int | str): Index of its block, or `ts.AUTHORIZER`.
        check_type (str): The constraint type of a constraint (JSON form),
            the kind of another recognized check (`schema_binding`,
            `required_array`, ...), or `OTHER_CHECK`.
        path (list | None): Argument path, for constraints and required
            arrays.
        message (str | None): Its message for the agent, without where it
            comes from; None for an argument check of a block whose
            binding check names the called tool and failed (its values
            would be read in the wrong units), and for a binding check
            that does not name a tool the token does not grant.
    """

    origin: int | str
    check_type: str
    path: list | None = None
    message: str | None = None


class CallDeniedError(Exception):
    """The token does not allow this tool call; the message is the reason for the agent.

    Attributes:
        cause (str): Why, one of `DENIAL_CAUSE_LIST`.
        failed_check_list (list[FailedCheck]): The failed checks, in the
            order Biscuit reports them.
        code (str | None): The projection error code, for `UNPROJECTABLE`.
        path (list | None): The unprojectable argument's path.
        detail (str | None): Biscuit's error, for the operator's logs; None
            when the authorizer did not run.
    """

    def __init__(self, reason, cause, failed_check_list=(), code=None, path=None, detail=None):
        super().__init__(reason)
        self.cause = cause
        self.failed_check_list = list(failed_check_list)
        self.code = code
        self.path = path
        self.detail = detail


@dataclass(frozen=True)
class BudgetEntry:
    """One budget an allowed call spends against.

    Attributes:
        key (str): The ledger key: the canonical JSON of the revocation id
            (hex) of the block the declaration names, server, tool and path
            (`"calls"` for `max_calls`).
        amount (int): This call's amount, at least 0: the argument in
            millionths for a `number` argument, as it is for an `integer`
            one, 1 for `max_calls`.
        limit (int): The budget, in the same units.
        expires_at (datetime | None): When the ledger may delete the
            entry, the authority block's expiry: no token can spend against
            it afterwards. None for a token without one: the ledger's
            retention applies.
        block (int): Index of the block the declaration names, 0 for the
            issuer's.
        server (str): The called server.
        tool (str): The called tool.
        path (list | None): The argument's path; None for `max_calls`.
        is_scaled (bool): Whether amounts are in millionths.
    """

    key: str
    amount: int
    limit: int
    expires_at: object = None
    block: int = 0
    server: str = ""
    tool: str = ""
    path: list | None = None
    is_scaled: bool = False


@dataclass(frozen=True)
class CallDecision:
    """The decision on one tools/call (`decide_call`).

    Attributes:
        cause (str | None): None when allowed, else one of
            `DENIAL_CAUSE_LIST`.
        reason (str | None): The reason for the agent; None when allowed
            and for `UNKNOWN_TOOL` (answered as an unknown tool).
        failed_check_list (list[FailedCheck]): The failed checks; for
            `UNKNOWN_TOOL`, those of the listing question.
        code (str | None): The projection error code, for `UNPROJECTABLE`.
        path (list | None): The unprojectable argument's path, or the
            budgeted argument's for `BUDGET` and `EVALUATION_ERROR`.
        budget_entry_list (list[BudgetEntry]): For an allowed call with a
            ledger, the budgets to spend before the tool runs.
    """

    cause: str | None = None
    reason: str | None = None
    failed_check_list: list = field(default_factory=list)
    code: str | None = None
    path: list | None = None
    budget_entry_list: list = field(default_factory=list)

    @property
    def is_allowed(self):
        """Whether the call is allowed."""
        return self.cause is None

    @classmethod
    def from_denial(cls, denied):
        """Return the decision of a CallDeniedError."""
        reason = None if denied.cause == UNKNOWN_TOOL else str(denied)
        return cls(denied.cause, reason, denied.failed_check_list, denied.code, denied.path)


def verify_authorization(authorization_list, issuer_by_key_id_dict, server_name=None,
                         resource_uri=None, cache=None, max_blocks=None):
    """Verify the token of a request's Authorization headers.

    The request must carry exactly one header, `Bearer <token>`; the token
    is then verified by `verify_token`.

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
        cache (TokenCache | None): Verified tokens to look the token up in
            and to store it in (see `verify_token`); None verifies it.
        max_blocks (int | None): Most blocks the token may hold (see
            `verify_token`); None means `DEFAULT_MAX_TOKEN_BLOCKS`.

    Returns:
        tuple[Biscuit, TrustedIssuer]: The verified token, carrying its
        pattern checks for `authorize_call`, and its issuer.

    Raises:
        MissingTokenError: The request has no Authorization header.
        TokenError: The header is not one Bearer token, or `verify_token`
            rejects the token.
    """
    token_b64 = _core.rs_get_bearer_text(list(authorization_list))
    return verify_token(token_b64, issuer_by_key_id_dict, server_name, resource_uri,
                        cache=cache, max_blocks=max_blocks)


def verify_token(token_b64, issuer_by_key_id_dict, server_name=None, resource_uri=None,
                 now=None, cache=None, max_blocks=None):
    """Verify a token's text and check its issuer may grant the server.

    Takes the token's text itself (e.g. from the MCP SDK's
    `TokenVerifier`). The text is read by `compression.decompress_token`,
    then verified by `Biscuit.from_bytes` with the public key of the issuer
    its `root_key_id` selects.

    Args:
        token_b64 (str): The token as in a Bearer header: compressed
            (`leastward.compression`) or plain (URL-safe base64).
        issuer_by_key_id_dict (dict[int, TrustedIssuer]): Trusted issuers by
            root key id.
        server_name (str | None): Name of the called server; None skips the
            issuer trust check, for requests not aimed at one server.
        resource_uri (str | None): Canonical URI of the called endpoint
            (`mcp:resource`); None skips the audience check.
        now (datetime | None): Aware time of the expiry check; None means
            the current time.
        cache (TokenCache | None): Verified tokens: a token found there
            for the same server and resource URI, verified against the same
            issuers, is returned after its expiry alone is compared with
            `now`; a token verified here is stored. None verifies the token
            every time.
        max_blocks (int | None): Most blocks the token may hold, the
            authority block included (section 7.5 of the profile); None
            means `DEFAULT_MAX_TOKEN_BLOCKS`. The count is read before the
            signature.

    Returns:
        tuple[Biscuit, TrustedIssuer]: The verified token, carrying its
        pattern checks for `authorize_call`, and its issuer.

    Raises:
        TokenError: The token is malformed (unknown key id, bad
            signature, past `compression.MAX_TOKEN_BYTES`), not signed by a
            trusted issuer, holds more blocks than `max_blocks` (without
            the token: no signature is verified), a rule, an expression longer than
            `MAX_EXPRESSION_OPS` or more than `MAX_TOKEN_SYMBOLS` symbols
            (`TOO_COSTLY_TEXT`), holds a block that is not compiler output
            (`UNRECOGNIZED_BLOCK_TEXT`), is
            expired, bound to another endpoint, its authority block names
            only compiler versions older than `ts.MIN_COMPILER_VERSION`
            (`OUTDATED_COMPILER_TEXT`: get a new token), or its issuer is
            not trusted for `server_name`. Carries the token and its issuer
            once the signature is verified.
        ValueError: `now` is a naive datetime, or `max_blocks` is not a
            positive integer.
    """
    check_max_blocks(max_blocks)
    if cache is None:
        token, issuer, _, _ = _core.rs_verify_token(token_b64, issuer_by_key_id_dict, server_name,
                                                    resource_uri, now, max_blocks)
        return token, issuer

    key = (hashlib.sha256(token_b64.strip().encode()).digest(), server_name, resource_uri,
           max_blocks)
    found = cache.get(key, issuer_by_key_id_dict, _get_unix_seconds(now))
    if found is not None:
        return found

    token, issuer, expires_at, size = _core.rs_verify_token(
        token_b64, issuer_by_key_id_dict, server_name, resource_uri, now, max_blocks)
    cache.put(key, issuer_by_key_id_dict, token, issuer, expires_at, size)
    return token, issuer


def check_max_blocks(max_blocks):
    """Raise ValueError unless max_blocks is None or a positive integer.

    For the settings that take a block limit (`verify_token`, the embedded
    server, the functions mode), so a wrong one fails where it is set.
    """
    if max_blocks is None:
        return

    if isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or max_blocks < 1:
        raise ValueError(f"max_blocks must be a positive integer: {max_blocks!r}")


def _get_unix_seconds(now):
    """Unix seconds of `now`, as the core's expiry check reads it; None means the current time."""
    if now is None:
        return int(time.time())

    if now.utcoffset() is None:
        raise ValueError("now must be an aware datetime")
    return math.floor(now.timestamp())


def get_granted_tool_set(token, server_name):
    """Return the tools of server_name the authority block grants (`right`).

    Facts of appended blocks cannot widen the set.
    """
    return _core.rs_get_granted_tool_set(token, server_name)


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
        `leastward.tool_schema.authorize_listing`: tools removed by a
        caveat block, and tools whose schema changed since the token was
        compiled (binding check, `ts.get_schema_hash`), are left out.

    Raises:
        TokenError: The token expired, is bound to another endpoint, or
            its listing question reached the step limit (`TOO_COSTLY`).
        ServerBusyError: An authorization stopped at the time limit.
    """
    return _core.rs_get_listed_tool_set(token, server_name, schema_by_tool_name_dict,
                                        resource_uri, max_time, now)


def is_tool_listed(token, server_name, tool_name, schema_dict, resource_uri, max_time=None,
                   now=None):
    """Return whether the token lists one tool (see `get_listed_tool_set`).

    Asked for the tool of a call, before the call is authorized: a tool
    the token does not list is an unknown tool for its holder. A binding
    check that does not name the tool (a caveat block removed it) keeps it
    unknown.

    Raises:
        TokenError: The token expired, is bound to another endpoint, or
            its listing question reached the step limit (`TOO_COSTLY`).
        ServerBusyError: A query of the token stopped at the time limit.
        CallDeniedError: Only binding checks naming the tool (with another
            hash) hide it; the schema changed since the token was issued
            (`SCHEMA_CHANGED`), and the reason says to get a new token.
    """
    return _core.rs_is_tool_listed(token, server_name, tool_name, schema_dict, resource_uri,
                                   max_time, now)


def decide_call(token, server_name, tool_name, arguments_dict, schema_dict, resource_uri,
                max_time=None, now=None, validate=None, has_ledger=False):
    """Decide one tools/call: listed, valid, then authorized.

    The whole decision on a call, as the gateway and the embedded server
    take it: whether the token lists the tool (`UNKNOWN_TOOL`, keeping the
    failed checks of the listing question, or `SCHEMA_CHANGED`), the
    deployment's own validation, then `authorize_call`. The decision is
    the input of a `call_decided` audit event (`leastward.audit`). The
    projection checks the JSON type of every typed argument, so no
    validation against the tool's `inputSchema` is needed first; a server
    may still run one (e.g. for `enum` or `pattern`).

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): Arguments of the call, read by
            `read_call_params`.
        schema_dict (dict | None): The tool's `inputSchema`; None when the
            server has no such tool.
        resource_uri (str): Canonical URI of the called endpoint.
        max_time (timedelta | None): Time limit of each authorization.
        now (datetime | None): Aware time of the call; None means the
            current time.
        validate (Callable[[dict], str | None] | None): The deployment's
            argument validation, run once the tool is listed: a message
            refuses the call (`VALIDATION`); an exception it raises
            propagates.
        has_ledger (bool): Whether the caller keeps a budget ledger: an
            allowed call then carries its budget entries.

    Returns:
        CallDecision: Allowed (with the budgets to spend), or the cause and
        reason of the denial. Cause `LIMIT` is no decision on the token or
        the call: the authorizer stopped at its time limit, the host is
        busy, and the caller answers a transient server error.

    Raises:
        TokenError: The token expired, is bound to another endpoint, or
            its listing question reached the step limit (`TOO_COSTLY`).
        ServerBusyError: A query of the token stopped at the time limit.
    """
    if schema_dict is None:
        return CallDecision(UNKNOWN_TOOL)
    denied = _core.rs_get_listing_denial(token, server_name, tool_name, schema_dict,
                                         resource_uri, max_time, now)
    if denied is not None:
        return CallDecision.from_denial(denied)

    if validate is not None:
        message = validate(arguments_dict)
        if message is not None:
            return CallDecision(VALIDATION, message)

    try:
        budget_entry_list = authorize_call(token, server_name, tool_name, arguments_dict,
                                           schema_dict, resource_uri, max_time, now,
                                           has_ledger)
    except CallDeniedError as denied_call:
        return CallDecision.from_denial(denied_call)
    return CallDecision(budget_entry_list=budget_entry_list)


def may_use_passthrough(token, server_name, schema_by_tool_name_dict, resource_uri,
                        max_time=None, now=None):
    """Return whether the token may use the server's non-tool methods.

    For gateway servers with passthrough. The token cannot restrict these
    methods one by one, but must list at least one tool of the server, so
    its rights and its caveat blocks still decide whether it reaches the
    server (its audience is checked first, as a token error).
    """
    return _core.rs_may_use_passthrough(token, server_name, schema_by_tool_name_dict,
                                        resource_uri, max_time, now)


def has_catalog_access(token, issuer, server_name):
    """Return whether the token may list every tool of server_name.

    True when the issuer is trusted with `catalog=True` and the token's
    authority block holds `catalog(server_name)`. Lets the holder list
    every tool of the server (e.g. an issuer reading tool schemas), but
    grants no call: calls still need `right(server, tool)`.
    """
    return _core.rs_has_catalog_access(token, issuer, server_name)


def has_catalog_index_access(token, issuer):
    """Return whether the token may list the servers of its issuer.

    True when the issuer is trusted with `catalog=True` and the token's
    authority block holds `catalog_index(true)`: the holder sees the names
    of the servers its issuer is trusted for.
    """
    return _core.rs_has_catalog_index_access(token, issuer)


def get_user(token):
    """Return the `user` of the authority block, or None unless it is exactly one string.

    Only the issuer can write the fact: attenuated tokens keep it, appended
    blocks cannot change it.
    """
    return _core.rs_get_user(token)


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict, resource_uri,
                   max_time=None, now=None, has_ledger=False):
    """Authorize one tools/call; raise with the reason for the agent when denied.

    Runs `leastward.tool_schema.authorize_call` with the default policies,
    after the cost of the token's pattern checks on the call's values
    (cause `cost` past the core's `MAX_AUTHORIZATION_COST`). The raw
    Biscuit error of a denial is logged at DEBUG (logger of this module).

    Returns:
        list[BudgetEntry]: With a ledger (`has_ledger`), the budgets the
        call spends, the authority block's first; empty otherwise.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        CallDeniedError: The call is denied (checks, no right, a limit, its
            cost, an evaluation error, an unprojectable argument, a negative
            budgeted argument), with the reason for the agent (`get_denial_reason`,
            `get_projection_reason`), its cause, the failed checks read back
            and, for an unprojectable argument, its code and path.
        InvalidRequestError: The arguments are not an object, are nested too
            deep, or hold a surrogate.
    """
    try:
        return _core.rs_authorize_call(token, server_name, tool_name, arguments_dict,
                                       schema_dict, resource_uri, max_time, now, has_ledger)
    except CallDeniedError as error:
        if error.detail is not None:
            logger.debug("call denied: server=%r tool=%r: %s", server_name, tool_name,
                         error.detail)
        raise


def get_budget_denial(entry, spent):
    """Return the CallDeniedError of a call the ledger refused (cause `budget`).

    Args:
        entry (BudgetEntry): The first entry whose limit the call would pass.
        spent (int): Its total before the call, in its units.
    """
    return _core.rs_get_budget_denial(entry, spent)


def get_ledger_unavailable_denial():
    """Return the CallDeniedError of a call whose budgets could not be spent."""
    return _core.rs_get_ledger_unavailable_denial()


def get_denial_reason(error, token, server_name, tool_name, arguments_dict, schema_dict):
    """Return the reason for the agent of a denied call (`ts.authorize_call`'s error).

    The reason explains each failed check in plain words
    (`leastward.caveats.decompiler`): what the argument must be, its value,
    how to fix the call, and where the check comes from (`issuer grant` for
    the authority block, `attenuation block N` for an appended one,
    `server` for the authorizer's own checks), so the model knows what it
    may change. Checks the decompiler does not recognize are quoted.
    Messages are deduplicated and joined by newlines (`(and N more)` for
    the rest).

    A call stopped at the authorizer's time limit (`max_time`) says the
    server is too busy (`LIMIT_REASON`), at another limit (the step limit)
    that the call is too large for the token's checks (`COST_REASON`); one
    where a check met a value it cannot compare (a `null` against a bound
    or a pattern, or a value of another type than the check's) says so
    (`TYPE_ERROR_REASON`: Biscuit aborts, so no failed check is reported);
    both are told by the error's whole message (`ts.is_limit_error`,
    `ts.is_type_error`), which a failed check holding the same text in a
    string cannot equal; one without a message says the token does not
    grant the tool.

    A failed binding check reads by the called tool: named, its schema
    changed since the token was compiled; not named, the block does not
    allow it ("only the tools ... are allowed") when the token grants the
    tool (the allow policy matched, `ts.is_allow_policy_matched`), and no
    message otherwise, so that a tool without a right is refused as not
    granted. A block whose binding check names the tool and failed was
    compiled against another schema: its argument checks would be read in
    the wrong units (a bound of 100 on an integer reads 0.0001 once the
    argument is a number), so they are left out and the schema change is
    the reason. Values and parameters are quoted (`cv.quote_value`): a
    block written by another holder cannot turn the reason into
    instructions.

    Returns:
        str: One message per failed check, at most `REASON_LENGTH`
        characters.
    """
    return _core.rs_get_denial_reason(error, server_name, tool_name, arguments_dict,
                                      schema_dict)


def get_failed_check_list(error, token, server_name, tool_name, arguments_dict, schema_dict):
    """Return the failed checks of a denied call, read back (list of `FailedCheck`)."""
    return _core.rs_get_failed_check_list(error, server_name, tool_name, arguments_dict,
                                          schema_dict)


def get_projection_reason(error):
    """Return the reason for the agent of a call with an unprojectable argument.

    One fixed text per cause (`ts.ProjectionError.code`), naming its path:
    `argument rejected: `<path>` must be of type <types>, as the tool's
    schema says`, `... has more than 6 decimals`, `... is out of the range
    the token's checks can compare` (beyond +-(2^53 - 1), the int64 range
    once scaled, or a date before 1970), `... must be an RFC 3339
    date-time with an offset, e.g. 2026-01-01T12:00:00Z`. A value of no
    JSON type gets `argument rejected: an argument is not a JSON value`.
    """
    return _core.rs_get_projection_reason(error)


def is_expired(token, now=None):
    """Return whether an expiry check of a verified token fails (now: the current time).

    The same check as verification's, e.g. to close server sessions of
    expired tokens.
    """
    return _core.rs_is_expired(token, now)
