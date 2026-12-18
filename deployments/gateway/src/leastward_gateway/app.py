"""HTTP entry point of the Leastward gateway.

The gateway is the only entry point to the MCP (Model Context Protocol) servers
behind it, one Streamable HTTP endpoint per server (`/<server>/mcp`). It
verifies the Biscuit token of every request, lists only the tools the token
grants, authorizes each call against it and forwards authorized calls with its
own credentials: the token never reaches the servers.

Implementation details:
    - protocol revision 2026-07-28 only towards clients (stateless: no
      sessions, no `initialize`, no GET stream); other revisions get
      `UnsupportedProtocolVersion`. The server behind may speak an older
      revision when its `protocol_versions` allow it: it is then a
      `HandshakeUpstream` (`upstream_handshake`), else an `Upstream`.
    - routes: `GET /.well-known/oauth-protected-resource/<server>/mcp`
      (`handle_resource_metadata`), `GET /servers` (`handle_servers`) and
      `POST /<server>/mcp` (`handle_mcp`, which dispatches `tools/list` and
      `tools/call` to `_handle_tools_list` and `_handle_tools_call`); the
      request pipeline and each method's behaviour are in their docstrings.
    - listing and call authorizations get `mcp:resource(<uri>)`, the
      endpoint's canonical URI (`<public_base_url>/<server>/mcp`), and the
      configured time limit (`authorizer_max_time_ms`). One stopped there
      (a busy host) gets HTTP 503 with JSON-RPC error -32603
      (`resource_server.LIMIT_REASON`), whatever the method.
    - audit events (`leastward.audit`, emitter `gateway` named by
      `public_base_url`, sink given to `create_app`, default the
      `leastward.audit` logger): the authorizer's events of section 10 of
      the profile (`token_rejected`, none on `GET /servers`;
      `listing_served`; `call_decided`, from `resource_server.decide_call`;
      `request_rejected`), each before the call is forwarded (section 10.6
      of the profile); arguments copied only with the server's
      `audit_arguments`. With `audit_fail_closed`, a sink failure answers
      -32603 instead.
    - verified tokens are kept in one `resource_server.TokenCache` for every
      server and `GET /servers` (`token_cache`, `token_cache_size`; kept in
      `app.state.token_cache`, None when off): a token seen before has only
      its expiry checked. Verification refuses a token of more blocks than
      `token_max_blocks` before its signature is verified.
    - forwarding is the upstream's (`Upstream.forward`, overridden for
      older servers): this module stays revision-agnostic.
    - JSON-RPC errors use the SDK's code to HTTP status table.
    - `GET /servers` lets an issuer discover the servers it is trusted for, to
      list their tools with catalog tokens; each server publishes OAuth 2.0
      protected resource metadata (RFC 9728) naming the authorization server
      (the issuer), so standard MCP clients find where to get a token.

Usage tips:
    config = load_config("gateway.json")
    uvicorn.run(create_app(config), host="127.0.0.1", port=8100)
"""

import logging
from contextlib import asynccontextmanager
from datetime import UTC, datetime

import anyio
from jsonschema.exceptions import best_match
from leastward.audit import GATEWAY, AuditError, Emitter, audit
from leastward.budgets import InMemoryLedger, LedgerUnavailableError, decide_and_spend_async
from leastward.resource_server import (
    LEDGER_UNAVAILABLE,
    LIMIT,
    UNKNOWN_TOOL,
    VALIDATION,
    MissingTokenError,
    ServerBusyError,
    TokenCache,
    TokenError,
    annotate_tool_list,
    get_listed_tool_set,
    has_catalog_access,
    has_catalog_index_access,
    may_use_passthrough,
    verify_authorization,
)
from leastward.tool_schema import (
    InvalidRequestError,
    parse_request_body,
    read_call_params,
)
from leastward.tool_schema import tool_schema as ts
from mcp.shared.inbound import (
    ERROR_CODE_HTTP_STATUS,
    InboundLadderRejection,
    classify_inbound_request,
    find_duplicated_routing_header,
    validate_mcp_param_headers,
)
from mcp_types import SERVER_INFO_META_KEY
from mcp_types.jsonrpc import (
    HEADER_MISMATCH,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from referencing.exceptions import Unresolvable
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from leastward_gateway.upstream import ForwardError, Upstream
from leastward_gateway.upstream_handshake import HandshakeUpstream

logger = logging.getLogger(__name__)

_ANY_ORIGIN_HEADER_DICT = {"Access-Control-Allow-Origin": "*"}
_PREFLIGHT_MAX_AGE_S = 600


class _RequestRejected(Exception):
    """A tools/call refused as an invalid request after the listing check (no decision)."""

    def __init__(self, rejection):
        super().__init__(rejection.message)
        self.rejection = rejection


def create_app(config, audit_sink=None):
    """Return the gateway ASGI app for a validated GatewayConfig.

    The budget ledger is opened here (an SQLite file that cannot be opened
    fails it) and kept in `app.state.budget_ledger` (None without
    `budget_ledger`); the token cache in `app.state.token_cache` (None
    with `token_cache` off).

    Args:
        config (GatewayConfig): The configuration.
        audit_sink (Callable[[dict], None] | None): Receives each audit
            event; None writes them to the `leastward.audit` logger.
    """
    emitter = Emitter(GATEWAY, config.public_base_url, sink=audit_sink,
                      fail_closed=config.audit_fail_closed)
    upstream_by_name_dict = {
        # handshake revisions: older servers through initialize
        name: (HandshakeUpstream if server_config.uses_handshake else Upstream)(server_config)
        for name, server_config in config.server_by_name_dict.items()
    }
    ledger = None if config.budget_ledger is None else config.budget_ledger.open()
    token_cache = TokenCache(config.token_cache_size) if config.token_cache else None

    @asynccontextmanager
    async def lifespan(_app):
        """Run one `Upstream.run` task per server, and the ledger cleanup.

        Upstreams are started in configuration order; a server unreachable
        at startup fails the startup. Later connection losses are handled
        by that task, which reconnects. With a ledger, one more task
        deletes its expired entries every `cleanup_seconds`.
        """
        async with anyio.create_task_group() as task_group:
            for upstream in upstream_by_name_dict.values():
                await task_group.start(upstream.run)
            if ledger is not None:
                task_group.start_soon(_delete_expired_periodically, ledger,
                                      config.budget_ledger.cleanup_seconds)
            yield
            task_group.cancel_scope.cancel()

    async def handle_mcp(request):
        """Serve `POST /<server>/mcp`, the server's MCP endpoint.

        Request pipeline, first failure wins:

        1. unknown server: 404 (methods other than POST: 405, from the
           route);
        2. `Origin` header present: 403 (DNS rebinding protection; the spec
           requires validating it, and agents are not browsers);
        3. token (see `leastward.resource_server`): 401 with
           `WWW-Authenticate: Bearer resource_metadata="<metadata URL>",
           error="invalid_token"`, also for an expired token and a token
           bound to another endpoint (its audience check fails against the
           endpoint's URI), any method; without `Authorization` header,
           `resource_metadata` only (no error code, RFC 6750);
        4. body: one JSON-RPC request object, read by
           `ts.parse_request_body` (see `_parse_body`): NaN / Infinity are
           a parse error (-32700); two members of the same name in one
           object, or a string holding a UTF-16 surrogate, are an invalid
           request (-32600), so the gateway and the server cannot read
           different values from the same bytes;
        5. routing headers (`MCP-Protocol-Version`, `Mcp-Method`,
           `Mcp-Name`) against the body and the `_meta` envelope, with the
           SDK's validation ladder;
        6. dispatch on the method: `server/discover`
           (`_get_discover_result`), `tools/list` (`_handle_tools_list`),
           `tools/call` (`_handle_tools_call`).

        Any other method is forwarded when the server has `passthrough` and
        the token lists at least one of its tools
        (`resource_server.may_use_passthrough`: rights, caveat blocks;
        catalog facts do not count), else 404 with -32601 (method not
        found, or not allowed by the token). The token cannot restrict the
        forwarded methods themselves.
        """
        upstream = upstream_by_name_dict.get(request.path_params["server_name"])
        if upstream is None:
            return Response(status_code=404)
        if "origin" in request.headers:
            return Response(status_code=403)
        resource_metadata_url = config.get_resource_metadata_url(upstream.config.name)
        resource_uri = config.get_resource_uri(upstream.config.name)
        try:
            token, issuer = verify_authorization(request.headers.getlist("authorization"),
                                                 config.issuer_by_key_id_dict,
                                                 upstream.config.name, resource_uri,
                                                 cache=token_cache,
                                                 max_blocks=config.token_max_blocks)
        except TokenError as error:
            _emit_rejection(emitter, error, upstream.config.name, resource_uri)
            return _unauthorized_response(error, resource_metadata_url)

        def reject(request_id, rejection, request_class, method=None):
            if request_class is not None:
                _emit_request_rejection(emitter, token, issuer, request_class,
                                        upstream.config.name, resource_uri, method)
            return _error_response(request_id, rejection)

        body_dict, request_class = _parse_body(await request.body())
        if isinstance(body_dict, InboundLadderRejection):
            return reject(None, body_dict, request_class)
        request_id = body_dict["id"]
        method = body_dict["method"]
        duplicated_header = find_duplicated_routing_header(request.headers.items())
        if duplicated_header is not None:
            return reject(request_id, InboundLadderRejection(
                HEADER_MISMATCH, f"{duplicated_header} header appears more than once"),
                audit.HEADER_MISMATCH, method)
        route = classify_inbound_request(
            body_dict, headers={key.lower(): value for key, value in request.headers.items()},
            supported_modern_versions=MODERN_PROTOCOL_VERSIONS)
        if isinstance(route, InboundLadderRejection):
            return reject(request_id, route, _get_rejection_class(route), method)

        if method == "server/discover":
            return _result_response(request_id, _get_discover_result(upstream))
        try:
            max_time = config.authorizer_max_time
            if method == "tools/list":
                return _handle_tools_list(request_id, body_dict, upstream, token, issuer,
                                          resource_uri, config, emitter)
            if method == "tools/call":
                return await _handle_tools_call(request, request_id, body_dict, upstream,
                                                token, issuer, resource_uri, max_time, ledger,
                                                emitter, reject)
            is_forwarded = upstream.config.passthrough and may_use_passthrough(
                token, upstream.config.name, _get_schema_by_tool_name_dict(upstream),
                resource_uri, max_time)
        # the token expired since it was verified
        except TokenError as error:
            _emit_rejection(emitter, error, upstream.config.name, resource_uri, token, issuer)
            return _unauthorized_response(error, resource_metadata_url)
        # fail-closed audit: the event of this request could not be recorded
        except AuditError:
            return _error_response(request_id, InboundLadderRejection(
                INTERNAL_ERROR, "the request could not be audited"))
        # an authorization stopped at the time limit: the host is busy
        except ServerBusyError as error:
            return _busy_response(request_id, str(error))
        if is_forwarded:
            return await _forward(request, body_dict, upstream, token)
        if upstream.config.passthrough:
            return _error_response(request_id, InboundLadderRejection(
                METHOD_NOT_FOUND, f"Method not allowed by the token: {method}"))
        return _error_response(request_id, InboundLadderRejection(
            METHOD_NOT_FOUND, f"Method not found: {method}"))

    async def handle_resource_metadata(request):
        """Serve the server's OAuth protected resource metadata (RFC 9728).

        `GET /.well-known/oauth-protected-resource/<server>/mcp` answers
        `{"resource": <canonical URI>, "authorization_servers":
        [<authorization_server>], "bearer_methods_supported": ["header"]}`;
        no `scopes_supported` (no scopes: rights and caveats are in the
        token); unknown server: 404. Public, no token needed. Any origin
        may read it, for browser-based clients: `Access-Control-Allow-Origin:
        *` (no credentials), and an `OPTIONS` preflight allowing GET and the
        requested headers (e.g. `MCP-Protocol-Version`). The MCP endpoints
        send no CORS headers. With a path in `public_base_url`, the reverse
        proxy must map `/.well-known/oauth-protected-resource<path>/<server>/mcp`
        to this endpoint (see `GatewayConfig.get_resource_metadata_url`).
        """
        if request.method == "OPTIONS":
            return Response(status_code=204, headers={
                **_ANY_ORIGIN_HEADER_DICT,
                "Access-Control-Allow-Methods": "GET",
                "Access-Control-Allow-Headers":
                    request.headers.get("access-control-request-headers", ""),
                "Access-Control-Max-Age": str(_PREFLIGHT_MAX_AGE_S),
            })
        server_name = request.path_params["server_name"]
        if server_name not in config.server_by_name_dict:
            return Response(status_code=404, headers=_ANY_ORIGIN_HEADER_DICT)
        return JSONResponse({
            "resource": config.get_resource_uri(server_name),
            "authorization_servers": [config.authorization_server],
            "bearer_methods_supported": ["header"],
        }, headers=_ANY_ORIGIN_HEADER_DICT)

    async def handle_servers(request):
        """Serve `GET /servers`, the servers the token's issuer is trusted for.

        `Origin` header: 403; token verified as on the MCP endpoints,
        without the per-server trust check (401); a token without
        `catalog_index(true)` in its authority block, or from an issuer
        without `catalog: true`: 403 with `insufficient_scope`. Answers
        `{"servers": [...]}`, the configured servers the token's issuer is
        trusted for, in configuration order. Not an MCP endpoint: its 401
        names no resource metadata.
        """
        if "origin" in request.headers:
            return Response(status_code=403)
        try:
            token, issuer = verify_authorization(request.headers.getlist("authorization"),
                                                 config.issuer_by_key_id_dict,
                                                 cache=token_cache,
                                                 max_blocks=config.token_max_blocks)
        except TokenError as error:
            return _unauthorized_response(error)
        if not has_catalog_index_access(token, issuer):
            return Response(status_code=403, headers={
                "WWW-Authenticate": 'Bearer error="insufficient_scope", '
                                    'error_description="token lacks catalog_index(true) or its '
                                    'issuer is not trusted for catalogs"',
            })
        return JSONResponse({"servers": [name for name in config.server_by_name_dict
                                         if name in issuer.server_set]})

    app = Starlette(
        routes=[
            Route("/.well-known/oauth-protected-resource/{server_name}/mcp",
                  handle_resource_metadata, methods=["GET", "OPTIONS"]),
            Route("/servers", handle_servers, methods=["GET"]),
            Route("/{server_name}/mcp", handle_mcp, methods=["POST"]),
        ],
        lifespan=lifespan,
    )
    app.state.budget_ledger = ledger
    app.state.token_cache = token_cache
    return app


async def _delete_expired_periodically(ledger, interval_seconds):
    """Delete the ledger's expired entries every interval, until cancelled.

    An SQLite ledger is cleaned in a worker thread; a failure is logged and
    retried at the next interval.
    """
    while True:
        await anyio.sleep(interval_seconds)
        now = datetime.now(tz=UTC)
        try:
            if isinstance(ledger, InMemoryLedger):
                count = ledger.delete_expired(now)
            else:
                count = await anyio.to_thread.run_sync(ledger.delete_expired, now)
        except LedgerUnavailableError as error:
            logger.warning("expired budget entries not deleted: %s", error)
            continue

        logger.debug("deleted %d expired budget entries", count)


def _get_discover_result(upstream):
    """Return the server's discover result as the gateway exposes it.

    For an older server, the result is the one `upstream_handshake` builds
    from its `initialize` result. Versions are limited to the ones the
    gateway accepts. Without passthrough, capabilities are reduced to
    `tools`, without `listChanged` (`subscriptions/listen` is not forwarded
    then).
    """
    result_dict = dict(upstream.discover_dict)
    result_dict["supportedVersions"] = [version
                                        for version in result_dict.get("supportedVersions", [])
                                        if version in MODERN_PROTOCOL_VERSIONS]
    if not upstream.config.passthrough:
        result_dict["capabilities"] = {"tools": {}}
    return result_dict


def _get_schema_by_tool_name_dict(upstream):
    """Return the inputSchema of each cached tool of upstream, by name."""
    return {name: entry.tool_dict["inputSchema"]
            for name, entry in upstream.tool_by_name_dict.items()}


def _handle_tools_list(request_id, body_dict, upstream, token, issuer, resource_uri, config,
                       emitter):
    """Answer tools/list with the cached tools the token allows or catalogs.

    Only tools the token allows whatever their arguments are listed
    (granted by the authority block, not removed by a caveat block, and
    with the schema the token was compiled against, see
    `resource_server.get_listed_tool_set`), with the token's constraints
    added to their description and `inputSchema`
    (`leastward.resource_server.listing`, switched by the
    `listing_constraint_*` settings; keywords never stricter than the
    token), or all of them unchanged if it grants `catalog(server)` and its
    issuer has `catalog: true`, in one page, with `cacheScope: "private"`
    since the list depends on the token. Calls are still checked against
    the cached, unannotated schemas.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        AuditError: The fail-closed audit sink failed.
    """
    if body_dict["params"].get("cursor") is not None:
        return _error_response(request_id, InboundLadderRejection(INVALID_PARAMS,
                                                                  "Invalid cursor"))
    is_catalog = has_catalog_access(token, issuer, upstream.config.name)
    if is_catalog:
        tool_list = [entry.tool_dict for entry in upstream.tool_by_name_dict.values()]
    else:
        listed_tool_set = get_listed_tool_set(token, upstream.config.name,
                                              _get_schema_by_tool_name_dict(upstream),
                                              resource_uri, config.authorizer_max_time)
        tool_list = [entry.tool_dict for name, entry in upstream.tool_by_name_dict.items()
                     if name in listed_tool_set]
        tool_list = annotate_tool_list(token, upstream.config.name, tool_list,
                                       config.listing_constraint_description,
                                       config.listing_constraint_keywords,
                                       config.listing_constraint_description_max_length)
    emitter.listing_served(token, issuer.root_key_id, upstream.config.name, resource_uri,
                           [tool_dict["name"] for tool_dict in tool_list], catalog=is_catalog)
    return _result_response(request_id, {
        "tools": tool_list,
        "ttlMs": upstream.tool_list_ttl_ms,
        "cacheScope": "private",
        **_get_server_info_meta(upstream),
    })


async def _handle_tools_call(request, request_id, body_dict, upstream, token, issuer,
                             resource_uri, max_time, ledger, emitter, reject):
    """Authorize a tools/call, spend its budgets and forward it, or refuse it.

    Params of the wrong shape (`ts.read_call_params`: a `name` that is not
    a string, `arguments` present but not an object, `null` included) get
    -32602 (invalid params). An unknown tool, or one `tools/list` would not
    show (ungranted, removed by a caveat block), gets JSON-RPC error -32602
    (unknown tool); one hidden only because its schema changed since the
    token was compiled gets a tool result with `isError: true` saying so
    and to get a new token (`resource_server.decide_call`). Then
    `Mcp-Param-*` headers must match the arguments (400 otherwise), the
    arguments must validate against the `inputSchema` and pass the token's
    checks; a failure there is a tool result with `isError: true` and the
    reason, so the model can adjust its call. An authorization stopped at
    the time limit (a busy host, cause `limit`) is no refusal: HTTP 503
    with JSON-RPC error -32603 and `LIMIT_REASON`, so the client retries.
    Schema validation comes first
    because the framework projects facts by path: `{"amount": [20]}` would
    not match an optional `amount` limit. Allowed calls are forwarded,
    including multi round-trip retries (re-authorized each time).

    Budgets (`total_at_most`, `max_calls`): an allowed call spends its
    budgets in the configured ledger (`budget_ledger`) before it is
    forwarded, never refunded, even when the server fails
    (`leastward.budgets.decide_and_spend_async`: an SQLite ledger is called
    in a worker thread, off the event loop). An exhausted budget is a tool
    result with `isError: true` and the totals, cause `budget`; a ledger
    that cannot answer is one asking to try again later, cause
    `ledger_unavailable`. Without a ledger, calls of a budgeted tool are
    refused; the tool is still listed.

    `reject(request_id, rejection, request_class, method)` answers an
    invalid request and emits its `request_rejected` event.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        AuditError: The fail-closed audit sink failed.
    """
    try:
        tool_name, arguments_dict = read_call_params(body_dict["params"])
    except InvalidRequestError as error:
        return reject(request_id, InboundLadderRejection(INVALID_PARAMS, str(error)),
                      error.code, "tools/call")
    entry = upstream.tool_by_name_dict.get(tool_name)
    schema_dict = None if entry is None else entry.tool_dict["inputSchema"]

    def validate(arguments):
        rejection = validate_mcp_param_headers(schema_dict, arguments, request.headers)
        if rejection is not None:
            raise _RequestRejected(rejection)
        try:
            error = best_match(entry.validator.iter_errors(arguments))
        except Unresolvable as unresolvable:
            return f"tool schema cannot be resolved: {unresolvable}"
        return None if error is None else f"invalid arguments: {error.message}"

    try:
        decision = await decide_and_spend_async(
            token, upstream.config.name, tool_name, arguments_dict, schema_dict, resource_uri,
            ledger, emitter, issuer.root_key_id, copy_arguments=upstream.config.audit_arguments,
            max_time=max_time, validate=validate)
    except _RequestRejected as rejected:
        return reject(request_id, rejected.rejection, _get_rejection_class(rejected.rejection),
                      "tools/call")

    if decision.cause == UNKNOWN_TOOL:
        return _error_response(request_id, InboundLadderRejection(
            INVALID_PARAMS, f"Unknown tool: {tool_name}"))
    if decision.cause == LIMIT:
        return _busy_response(request_id, decision.reason)
    if decision.cause in (VALIDATION, LEDGER_UNAVAILABLE):
        return _tool_error_response(request_id, decision.reason)
    if not decision.is_allowed:
        return _tool_error_response(request_id, f"call denied by token: {decision.reason}")
    return await _forward(request, body_dict, upstream, token)


def _get_rejection_class(rejection):
    """Return the request_rejected class of a ladder rejection, or None for no event.

    A protocol revision the gateway does not speak is not a malformed
    request: no event.
    """
    if rejection.code == HEADER_MISMATCH:
        return audit.HEADER_MISMATCH
    if rejection.code == INVALID_PARAMS:
        return ts.INVALID_PARAMS
    return None


def _emit_request_rejection(emitter, token, issuer, request_class, server_name, resource_uri,
                            method):
    """Emit the request_rejected event of an invalid request; it is refused anyway."""
    try:
        emitter.request_rejected(token, issuer.root_key_id, request_class, server_name,
                                 resource_uri, method)
    except AuditError:
        pass


def _emit_rejection(emitter, error, server_name, resource_uri, token=None, issuer=None):
    """Emit the token_rejected event of a TokenError, if it names a class."""
    if error.rejection_class is None:
        return
    if error.token is not None:
        token, issuer = error.token, error.issuer
    try:
        emitter.token_rejected(error.rejection_class, server_name, resource_uri, token,
                               None if issuer is None else issuer.root_key_id)
    # the request is refused anyway
    except AuditError:
        pass


async def _forward(request, body_dict, upstream, token):
    """Forward the request through its upstream, or answer its refusal.

    A request the upstream does not forward, or the server failed
    (`ForwardError`), gets a JSON-RPC error with the status it names (502
    for an unreachable server or rejected credentials).
    """
    try:
        return await upstream.forward(request, body_dict, token)
    except ForwardError as error:
        return _error_response(body_dict["id"], InboundLadderRejection(error.code, error.message),
                               status_code=error.status_code)


def _parse_body(raw_body):
    """Parse one JSON-RPC request object.

    Returns:
        tuple: `(body_dict, None)`, or the rejection and its
        request_rejected class.
    """
    try:
        body_dict = parse_request_body(raw_body)
    except InvalidRequestError as error:
        return InboundLadderRejection(INVALID_REQUEST, f"Invalid request: {error}"), error.code
    except ValueError as error:
        return InboundLadderRejection(PARSE_ERROR, f"Parse error: {error}"), audit.PARSE_ERROR
    if not isinstance(body_dict, dict) or body_dict.get("jsonrpc") != "2.0":
        return (InboundLadderRejection(INVALID_REQUEST, "expected one JSON-RPC 2.0 request "
                                                        "object"), audit.INVALID_REQUEST)
    if not isinstance(body_dict.get("method"), str):
        return (InboundLadderRejection(INVALID_REQUEST, "expected a request with a string "
                                                        "method"), audit.INVALID_REQUEST)
    request_id = body_dict.get("id")
    # bool is an int subclass: reject it explicitly
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        return (InboundLadderRejection(INVALID_REQUEST, "expected a request with a string or "
                                                        "integer id; notifications are not "
                                                        "accepted"), audit.INVALID_REQUEST)
    return body_dict, None


def _get_server_info_meta(upstream):
    """Return the `_meta` entry identifying the server, if it sent one."""
    server_info = upstream.discover_dict.get("_meta", {}).get(SERVER_INFO_META_KEY)
    if server_info is None:
        return {}
    return {"_meta": {SERVER_INFO_META_KEY: server_info}}


def _unauthorized_response(error, resource_metadata_url=None):
    """Return the HTTP 401 response for a missing or rejected token."""
    parameter_list = []
    if resource_metadata_url is not None:
        parameter_list.append(f'resource_metadata="{resource_metadata_url}"')
    # RFC 6750: no error code when the request has no credentials at all
    if not isinstance(error, MissingTokenError):
        parameter_list += ['error="invalid_token"', f'error_description="{error}"']
    challenge = f"Bearer {', '.join(parameter_list)}" if parameter_list else "Bearer"
    return Response(status_code=401, headers={"WWW-Authenticate": challenge})


def _result_response(request_id, result_dict):
    """Return a JSON-RPC result response."""
    return JSONResponse({"jsonrpc": "2.0", "id": request_id,
                         "result": {"resultType": "complete", **result_dict}})


def _tool_error_response(request_id, message):
    """Return a tools/call result reporting an error to the model."""
    return _result_response(request_id, {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    })


def _busy_response(request_id, message):
    """Return the HTTP 503 response of an authorization stopped at the time limit."""
    return _error_response(request_id, InboundLadderRejection(INTERNAL_ERROR, message),
                           status_code=503)


def _error_response(request_id, rejection, status_code=None):
    """Return a JSON-RPC error response for a rejection."""
    error_dict = {"code": rejection.code, "message": rejection.message}
    if rejection.data is not None:
        error_dict["data"] = rejection.data
    if status_code is None:
        status_code = ERROR_CODE_HTTP_STATUS.get(rejection.code, 200)
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error_dict},
                        status_code=status_code)
