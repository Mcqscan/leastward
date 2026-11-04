"""
Intention:
    HTTP entry point of the AgentDiet gateway: the only entry point to the MCP
    (Model Context Protocol) servers behind it. Each configured server gets
    its own Streamable HTTP endpoint, `/<server>/mcp`. The gateway verifies
    the Biscuit token presented with every request, shows the agent only the
    tools its token grants, authorizes each tool call against the token
    (server, tool, arguments, date) and forwards authorized calls with its
    own credentials for that server. The token never reaches the servers.
    `GET /servers` lets an issuer discover the servers it is trusted for, to
    list their tools with catalog tokens. Each server publishes OAuth 2.0
    protected resource metadata (RFC 9728) naming the authorization server
    (the issuer), so standard MCP clients find where to get a token.

Implementation details:
    - `GET /.well-known/oauth-protected-resource/<server>/mcp`: `{"resource":
      <canonical URI>, "authorization_servers": [<authorization_server>],
      "bearer_methods_supported": ["header"]}`; no `scopes_supported` (no
      scopes: rights and caveats are in the token); unknown server: 404.
      Public, no token needed. Any origin may read it, for browser-based
      clients: `Access-Control-Allow-Origin: *` (no credentials), and an
      `OPTIONS` preflight allowing GET and the requested headers (e.g.
      `MCP-Protocol-Version`). The MCP endpoints send no CORS headers.
      With a path in `public_base_url`, the reverse proxy must map
      `/.well-known/oauth-protected-resource<path>/<server>/mcp` to this
      endpoint (see `GatewayConfig.get_resource_metadata_url`).
    - `GET /servers`: `Origin` header: 403; token verified as below, without
      the per-server trust check (401); a token without `catalog_index(true)`
      in its authority block, or from an issuer without `catalog: true`: 403
      with `insufficient_scope`. Answers `{"servers": [...]}`, the
      configured servers the token's issuer is trusted for, in
      configuration order. Not an MCP endpoint: its 401 names no resource
      metadata.
    - protocol revision 2026-07-28 only towards clients (stateless: no
      sessions, no `initialize`, no GET stream); other revisions get
      `UnsupportedProtocolVersion`. The server behind may speak an older
      revision when its `protocol_versions` allow it: it is then a
      `HandshakeUpstream` (`upstream_back_compat`), else an `Upstream`.
    - request pipeline, first failure wins:
      1. unknown server: 404; methods other than POST: 405;
      2. `Origin` header present: 403 (DNS rebinding protection; the spec
         requires validating it, and agents are not browsers);
      3. token (see `authorization`): 401 with `WWW-Authenticate: Bearer
         resource_metadata="<metadata URL>", error="invalid_token"`, also
         for an expired token (any method); without `Authorization` header,
         `resource_metadata` only (no error code, RFC 6750);
      4. body: one JSON-RPC request object; duplicate keys and NaN /
         Infinity are rejected, so the gateway and the server cannot read
         different values from the same bytes;
      5. routing headers (`MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`)
         against the body and the `_meta` envelope, with the SDK's
         validation ladder;
      6. dispatch on the method.
    - methods:
      - `server/discover`: answered from the server's discover result (for
        an older server, the one `upstream_back_compat` builds from its
        `initialize` result), versions limited to the ones the gateway accepts. Without
        passthrough, capabilities are reduced to `tools`, without
        `listChanged` (`subscriptions/listen` is not forwarded then).
      - `tools/list`: answered from the cached list, so the schemas the
        agent sees are the ones calls are checked against. Only tools the
        token allows whatever their arguments are listed (granted by the
        authority block and not removed by a caveat block, see
        `authorization.get_listed_tool_set`), or all of them if it grants
        `catalog(server)` and its issuer has `catalog: true`, in one page,
        with `cacheScope: "private"` since the list depends on the token.
      - `tools/call`: an unknown tool, or one `tools/list` would not show
        (ungranted, removed by a caveat block), gets JSON-RPC error -32602
        (unknown tool). Then `Mcp-Param-*` headers must match the
        arguments (400 otherwise), the arguments must validate against
        the `inputSchema` and pass the token's checks; a failure there is
        a tool result with `isError: true` and the reason, so the model can
        adjust its call. Schema validation comes first because the
        framework projects facts by path: `{"amount": [20]}` would not
        match an optional `amount` limit. Allowed calls are forwarded,
        including multi round-trip retries (re-authorized each time).
      - listing and call authorizations get `mcp:resource(<uri>)`, the
        endpoint's canonical URI (`<public_base_url>/<server>/mcp`).
      - each `tools/call` decision is logged (INFO) with the token's `user`
        fact, server, tool and outcome; the arguments are not logged.
      - any other method: forwarded when the server has `passthrough` and
        the token lists at least one of its tools
        (`authorization.may_use_passthrough`: audience, rights, caveat
        blocks; catalog facts do not count), else 404 with -32601 (method
        not found, or not allowed by the token). The token cannot restrict
        the forwarded methods themselves.
    - forwarding sends the parsed body re-serialized, the MCP routing
      headers and `Mcp-Param-*` headers, and the gateway's credentials. The
      response (JSON or SSE) is streamed back; when the agent closes its
      stream, the server's stream is closed too (cancellation). A server
      answering 401/403 rejected the gateway's credentials: 502. An
      unreachable server: 502.
    - JSON-RPC errors use the SDK's code to HTTP status table.
    - lifespan: one `Upstream.run` task per server (see `upstream`), started
      in configuration order; a server unreachable at startup fails the
      startup. Later connection losses are handled by that task, which
      reconnects.

Usage tips:
    config = load_config("gateway.json")
    uvicorn.run(create_app(config), host="127.0.0.1", port=8100)
"""

import json
import logging
from contextlib import asynccontextmanager

import anyio
from jsonschema.exceptions import best_match
from mcp.shared.inbound import (
    ERROR_CODE_HTTP_STATUS,
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PARAM_HEADER_PREFIX,
    MCP_PROTOCOL_VERSION_HEADER,
    InboundLadderRejection,
    classify_inbound_request,
    find_duplicated_routing_header,
    validate_mcp_param_headers,
)
from mcp_types import SERVER_INFO_META_KEY
from mcp_types.jsonrpc import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
)
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from referencing.exceptions import Unresolvable
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from agentdiet_gateway.authorization import (
    CallDeniedError,
    MissingTokenError,
    TokenError,
    authorize_call,
    get_listed_tool_set,
    get_user,
    has_catalog_access,
    has_catalog_index_access,
    may_use_passthrough,
    verify_token,
)
from agentdiet_gateway.upstream import Upstream, UpstreamError
from agentdiet_gateway.upstream_back_compat import HandshakeUpstream

logger = logging.getLogger(__name__)

# implementation-defined JSON-RPC error code for server failures
_UPSTREAM_ERROR = -32000
_FORWARDED_HEADER_SET = {MCP_PROTOCOL_VERSION_HEADER, MCP_METHOD_HEADER, MCP_NAME_HEADER}
_PARAM_HEADER_PREFIX = MCP_PARAM_HEADER_PREFIX.lower()
_ANY_ORIGIN_HEADER_DICT = {"Access-Control-Allow-Origin": "*"}
_PREFLIGHT_MAX_AGE_S = 600


def create_app(config):
    """Return the gateway ASGI app for a validated GatewayConfig."""
    upstream_by_name_dict = {
        # back compat: older servers through the initialize handshake
        name: (HandshakeUpstream if server_config.uses_handshake else Upstream)(server_config)
        for name, server_config in config.server_by_name_dict.items()
    }

    @asynccontextmanager
    async def lifespan(_app):
        async with anyio.create_task_group() as task_group:
            for upstream in upstream_by_name_dict.values():
                await task_group.start(upstream.run)
            yield
            task_group.cancel_scope.cancel()

    async def handle_mcp(request):
        upstream = upstream_by_name_dict.get(request.path_params["server_name"])
        if upstream is None:
            return Response(status_code=404)
        if "origin" in request.headers:
            return Response(status_code=403)
        resource_metadata_url = config.get_resource_metadata_url(upstream.config.name)
        try:
            token, issuer = verify_token(request.headers.getlist("authorization"),
                                         config.issuer_by_key_id_dict, upstream.config.name)
        except TokenError as error:
            return _unauthorized_response(error, resource_metadata_url)
        resource_uri = config.get_resource_uri(upstream.config.name)

        body_dict = _parse_body(await request.body())
        if isinstance(body_dict, InboundLadderRejection):
            return _error_response(None, body_dict)
        request_id = body_dict["id"]
        duplicated_header = find_duplicated_routing_header(request.headers.items())
        if duplicated_header is not None:
            return _error_response(request_id, InboundLadderRejection(
                HEADER_MISMATCH, f"{duplicated_header} header appears more than once"))
        route = classify_inbound_request(
            body_dict, headers={key.lower(): value for key, value in request.headers.items()},
            supported_modern_versions=MODERN_PROTOCOL_VERSIONS)
        if isinstance(route, InboundLadderRejection):
            return _error_response(request_id, route)

        method = body_dict["method"]
        if method == "server/discover":
            return _result_response(request_id, _get_discover_result(upstream))
        try:
            if method == "tools/list":
                return _handle_tools_list(request_id, body_dict, upstream, token, issuer,
                                          resource_uri)
            if method == "tools/call":
                return await _handle_tools_call(request, request_id, body_dict, upstream,
                                                token, resource_uri)
            is_forwarded = upstream.config.passthrough and may_use_passthrough(
                token, upstream.config.name, upstream.tool_by_name_dict, resource_uri)
        # the token expired since it was verified
        except TokenError as error:
            return _unauthorized_response(error, resource_metadata_url)
        if is_forwarded:
            return await _forward(request, body_dict, upstream)
        if upstream.config.passthrough:
            return _error_response(request_id, InboundLadderRejection(
                METHOD_NOT_FOUND, f"Method not allowed by the token: {method}"))
        return _error_response(request_id, InboundLadderRejection(
            METHOD_NOT_FOUND, f"Method not found: {method}"))

    async def handle_resource_metadata(request):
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
        if "origin" in request.headers:
            return Response(status_code=403)
        try:
            token, issuer = verify_token(request.headers.getlist("authorization"),
                                         config.issuer_by_key_id_dict)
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

    return Starlette(
        routes=[
            Route("/.well-known/oauth-protected-resource/{server_name}/mcp",
                  handle_resource_metadata, methods=["GET", "OPTIONS"]),
            Route("/servers", handle_servers, methods=["GET"]),
            Route("/{server_name}/mcp", handle_mcp, methods=["POST"]),
        ],
        lifespan=lifespan,
    )


def _get_discover_result(upstream):
    """Return the server's discover result as the gateway exposes it."""
    result_dict = dict(upstream.discover_dict)
    result_dict["supportedVersions"] = [version
                                        for version in result_dict.get("supportedVersions", [])
                                        if version in MODERN_PROTOCOL_VERSIONS]
    if not upstream.config.passthrough:
        result_dict["capabilities"] = {"tools": {}}
    return result_dict


def _handle_tools_list(request_id, body_dict, upstream, token, issuer, resource_uri):
    """Answer tools/list with the cached tools the token allows or catalogs."""
    if body_dict["params"].get("cursor") is not None:
        return _error_response(request_id, InboundLadderRejection(INVALID_PARAMS,
                                                                  "Invalid cursor"))
    if has_catalog_access(token, issuer, upstream.config.name):
        tool_list = [entry.tool_dict for entry in upstream.tool_by_name_dict.values()]
    else:
        listed_tool_set = get_listed_tool_set(token, upstream.config.name,
                                              upstream.tool_by_name_dict, resource_uri)
        tool_list = [entry.tool_dict for name, entry in upstream.tool_by_name_dict.items()
                     if name in listed_tool_set]
    return _result_response(request_id, {
        "tools": tool_list,
        "ttlMs": upstream.tool_list_ttl_ms,
        "cacheScope": "private",
        **_get_server_info_meta(upstream),
    })


async def _handle_tools_call(request, request_id, body_dict, upstream, token, resource_uri):
    """Authorize a tools/call and forward it, or refuse it.

    Raises:
        TokenError: The token expired.
    """
    params_dict = body_dict["params"]
    tool_name = params_dict.get("name")
    if not isinstance(tool_name, str):
        return _error_response(request_id, InboundLadderRejection(
            INVALID_PARAMS, "params.name must be a string"))
    entry = upstream.tool_by_name_dict.get(tool_name)
    if entry is None or not get_listed_tool_set(token, upstream.config.name, [tool_name],
                                                resource_uri):
        _log_call(token, upstream, tool_name, "unknown tool")
        return _error_response(request_id, InboundLadderRejection(
            INVALID_PARAMS, f"Unknown tool: {tool_name}"))
    arguments_dict = params_dict.get("arguments")
    if arguments_dict is None:
        arguments_dict = {}
    if not isinstance(arguments_dict, dict):
        return _error_response(request_id, InboundLadderRejection(
            INVALID_PARAMS, "params.arguments must be an object"))

    schema_dict = entry.tool_dict["inputSchema"]
    rejection = validate_mcp_param_headers(schema_dict, arguments_dict, request.headers)
    if rejection is not None:
        return _error_response(request_id, rejection)
    try:
        error = best_match(entry.validator.iter_errors(arguments_dict))
    except Unresolvable as unresolvable:
        _log_call(token, upstream, tool_name, "unresolvable schema")
        return _tool_error_response(request_id, f"tool schema cannot be resolved: {unresolvable}")
    if error is not None:
        _log_call(token, upstream, tool_name, "invalid arguments")
        return _tool_error_response(request_id, f"invalid arguments: {error.message}")
    try:
        authorize_call(token, upstream.config.name, tool_name, arguments_dict, schema_dict,
                       resource_uri)
    except CallDeniedError as denied:
        _log_call(token, upstream, tool_name, "denied by token")
        return _tool_error_response(request_id, f"call denied by token: {denied}")
    _log_call(token, upstream, tool_name, "allowed")
    return await _forward(request, body_dict, upstream)


def _log_call(token, upstream, tool_name, outcome):
    """Log one tools/call decision with the token's user."""
    logger.info("tools/call user=%r server=%r tool=%r: %s", get_user(token),
                upstream.config.name, tool_name, outcome)


async def _forward(request, body_dict, upstream):
    """Forward the request and stream the server's response back."""
    header_list = [(key, value) for key, value in request.headers.items()
                   if key.lower() in _FORWARDED_HEADER_SET
                   or key.lower().startswith(_PARAM_HEADER_PREFIX)]
    try:
        response = await upstream.forward(body_dict, header_list)
    except UpstreamError:
        return _error_response(body_dict["id"], InboundLadderRejection(
            _UPSTREAM_ERROR, "server unavailable"), status_code=502)
    if response.status_code in (401, 403):
        await response.aclose()
        return _error_response(body_dict["id"], InboundLadderRejection(
            _UPSTREAM_ERROR, "server rejected the gateway's credentials"), status_code=502)

    header_dict = {}
    content_type = response.headers.get("content-type")
    if content_type is not None:
        header_dict["Content-Type"] = content_type
        if content_type.startswith("text/event-stream"):
            header_dict["X-Accel-Buffering"] = "no"

    async def iterate_body():
        try:
            async for chunk in response.aiter_bytes():
                yield chunk
        finally:
            await response.aclose()

    return StreamingResponse(iterate_body(), status_code=response.status_code,
                             headers=header_dict)


def _parse_body(raw_body):
    """Parse one JSON-RPC request object, or return the rejection."""
    try:
        body_dict = json.loads(raw_body, object_pairs_hook=_reject_duplicate_keys,
                               parse_constant=_reject_constant)
    except ValueError as error:
        return InboundLadderRejection(PARSE_ERROR, f"Parse error: {error}")
    if not isinstance(body_dict, dict) or body_dict.get("jsonrpc") != "2.0":
        return InboundLadderRejection(INVALID_REQUEST, "expected one JSON-RPC 2.0 request object")
    if not isinstance(body_dict.get("method"), str):
        return InboundLadderRejection(INVALID_REQUEST, "expected a request with a string method")
    request_id = body_dict.get("id")
    # bool is an int subclass: reject it explicitly
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        return InboundLadderRejection(INVALID_REQUEST, "expected a request with a string or "
                                                       "integer id; notifications are not accepted")
    return body_dict


def _reject_duplicate_keys(pair_list):
    """object_pairs_hook for json.loads that rejects duplicate keys."""
    object_dict = {}
    for key, value in pair_list:
        if key in object_dict:
            raise ValueError(f"duplicate key {key!r}")
        object_dict[key] = value
    return object_dict


def _reject_constant(name):
    """parse_constant hook for json.loads that rejects NaN and Infinity."""
    raise ValueError(f"invalid constant {name}")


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


def _error_response(request_id, rejection, status_code=None):
    """Return a JSON-RPC error response for a rejection."""
    error_dict = {"code": rejection.code, "message": rejection.message}
    if rejection.data is not None:
        error_dict["data"] = rejection.data
    if status_code is None:
        status_code = ERROR_CODE_HTTP_STATUS.get(rejection.code, 200)
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error_dict},
                        status_code=status_code)
