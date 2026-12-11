"""JSON API of the consent page.

The consent page (Leastward Studio, served by the issuer at `/consent`) uses it
to show the signed-in user what a client asks for and what the operator grants
them, let them narrow it (tools, argument constraints, lifetime), preview the
result, and approve or deny the authorization request.

Implementation details:
    - routes, all under `/consent/api/requests/{request_id}`: `GET`
      (`handle_get`), `POST .../compile` (`handle_compile`), `POST
      .../dry-run` (`handle_dry_run`), `POST .../approve`
      (`handle_approve`), `POST .../deny` (`handle_deny`).
    - every route needs a login session bound to the request's user, and
      same-origin, CSRF-protected POSTs (`load`); errors and caching are
      answered alike for all of them (`endpoint`). The API sends no CORS
      headers.

Usage tips:
    route_list = get_route_list(config, store)

    # from the consent page (same origin, session cookie sent)
    GET  /consent/api/requests/<id>
    POST /consent/api/requests/<id>/approve
         X-CSRF-Token: <csrf_token>
         {"policies": [{"server": "orders", "tool": "query_orders",
                        "constraints": [{"type": "equals", "path": ["customer"],
                                         "value": "alice"}]}],
          "lifetime_seconds": 3600}
"""

import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from leastward.biscuit import Fact, KeyPair
from leastward.budgets import InMemoryLedger
from leastward.caveats import json_form
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts
from starlette.responses import JSONResponse
from starlette.routing import Route

from leastward_issuer.catalog import get_schema_by_tool_dict
from leastward_issuer.issuance import CAVEAT_BLOCK_INDEX, build_caveat_block, build_root_block
from leastward_issuer.login import get_session_login
from leastward_issuer.oauth import RequestNotFoundError

_CSRF_SESSION_KEY = "csrf_token"
_CSRF_HEADER = "x-csrf-token"
_NO_STORE_HEADER_DICT = {"Cache-Control": "no-store"}
_PREFIX = "/consent/api/requests/{request_id}"


class _ApiError(Exception):
    """An error answered with `{"detail": message}`."""

    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def get_route_list(config, store):
    """Return the consent API routes."""
    parts = urlsplit(config.public_url)
    origin = f"{parts.scheme}://{parts.netloc}"

    async def load(request, is_post):
        """Check origin, session, CSRF; return (pending, login, body).

        Needs a login session (`login.get_session_login`, 401 otherwise)
        whose user the request is bound to (404 otherwise, also for unknown
        or expired requests). Same origin only: a request whose `Origin`
        differs from `public_url`'s origin gets 403; POSTs must carry
        `Origin`, a JSON body (`Content-Type: application/json`) and the
        session's CSRF token in `X-CSRF-Token` (403 otherwise). Invalid
        JSON: 400.
        """
        request_origin = request.headers.get("origin")
        if request_origin is not None and request_origin != origin:
            raise _ApiError(403, "cross-origin request")
        login_dict = get_session_login(request.session)
        if login_dict is None:
            raise _ApiError(401, "not signed in")
        try:
            pending = store.get_user_request(request.path_params["request_id"],
                                             login_dict["user"])
        except RequestNotFoundError:
            raise _ApiError(404, "unknown or expired authorization request") from None
        if not is_post:
            return pending, login_dict, None

        if request_origin is None:
            raise _ApiError(403, "missing Origin header")
        csrf_token = request.session.get(_CSRF_SESSION_KEY)
        if not csrf_token or not hmac.compare_digest(
                request.headers.get(_CSRF_HEADER, ""), csrf_token):
            raise _ApiError(403, "missing or invalid CSRF token")
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise _ApiError(403, "expected an application/json body")
        try:
            body_dict = json.loads(await request.body())
        except ValueError:
            raise _ApiError(400, "invalid JSON") from None
        if not isinstance(body_dict, dict):
            raise _ApiError(400, "expected a JSON object")
        return pending, login_dict, body_dict

    def endpoint(handler, is_post):
        """Wrap a handler with load() and error answers.

        Error bodies are `{"detail": "<message>"}` (policies, calls or
        lifetimes that do not fit: 422). Responses carry `Cache-Control:
        no-store`.
        """
        async def wrapped(request):
            try:
                pending, login_dict, body_dict = await load(request, is_post)
                result_dict = await handler(request, pending, login_dict, body_dict)
            except _ApiError as error:
                return JSONResponse({"detail": error.message}, status_code=error.status_code,
                                    headers=_NO_STORE_HEADER_DICT)
            return JSONResponse(result_dict, headers=_NO_STORE_HEADER_DICT)
        return wrapped

    async def handle_get(request, pending, login_dict, _body_dict):
        """Answer `GET`: the request, the client and the user's rights.

        `{"request_id", "client": {"client_id", "name", "redirect_uri",
        "metadata_document"}, "server", "resource", "user",
        "max_lifetime_seconds", "csrf_token", "tools": [{"name",
        "description", "input_schema", "arguments"}]}`. Tools are the
        user's rights on the server, `arguments` the constraint targets of
        `json_form.get_argument_list` (kind, `format`, offered and
        suggested constraint types). `redirect_uri` is where the code goes,
        for the page to show its host (MCP requires it for metadata
        document clients); `metadata_document` is true for a client the
        operator did not register, identified by its metadata document. The
        CSRF token is created by the first GET of the session.
        """
        csrf_token = request.session.get(_CSRF_SESSION_KEY)
        if not csrf_token:
            csrf_token = secrets.token_urlsafe(32)
            request.session[_CSRF_SESSION_KEY] = csrf_token
        right_name_set = {right.tool for right in pending.right_list}
        return {
            "request_id": pending.request_id,
            "client": {"client_id": pending.client.client_id, "name": pending.client.name,
                       "redirect_uri": pending.redirect_uri,
                       "metadata_document": pending.client.has_metadata_document},
            "server": pending.server_name,
            "resource": pending.resource_uri,
            "user": login_dict["user"],
            "max_lifetime_seconds": config.max_lifetime_seconds,
            "csrf_token": csrf_token,
            "tools": [
                {
                    "name": tool_dict["name"],
                    "description": tool_dict.get("description", ""),
                    "input_schema": tool_dict["inputSchema"],
                    "arguments": json_form.get_argument_list(tool_dict["inputSchema"]),
                }
                for tool_dict in pending.tool_list if tool_dict["name"] in right_name_set
            ],
        }

    async def handle_compile(_request, pending, _login_dict, body_dict):
        """Answer `POST .../compile` `{"policies"}` -> `{"datalog", "notices"}`.

        The caveat block the policies (JSON form of
        `leastward.caveats.json_form`) compile to, and the arguments of the
        allowed tools that look sensitive (a recipient, a URL, a path, a
        branch, by `format` or name) but are left unconstrained
        (`json_form.get_unconstrained_argument_list`), for a notice before
        approval.
        """
        block = _compile_caveat_block(pending, body_dict)
        schema_by_tool_dict = get_schema_by_tool_dict(pending.server_name, pending.tool_list)
        notice_list = json_form.get_unconstrained_argument_list(_parse_policies(body_dict),
                                                                schema_by_tool_dict)
        return {"datalog": str(block), "notices": notice_list}

    async def handle_dry_run(_request, pending, login_dict, body_dict):
        """Answer `POST .../dry-run` `{"policies", "call": {"tool", "arguments"}}`.

        Returns `{"allowed", "reason", "policy_datalog",
        "authorizer_datalog"}`: the call authorized as the gateway would
        (`resource_server.authorize_call`: `mcp:resource`, compiler version
        check, time limit) against the real root block (the user's rights,
        maximum lifetime) plus the caveat block, signed by a throwaway key.
        `reason` is the one the agent would get. A projection error is a
        deny, as in production. Budgets are counted as for the token's
        first call: the call is authorized as by a gateway keeping a budget
        ledger, and spent in a new, empty one (an amount past a total is
        refused, cause `budget`).
        """
        schema_by_tool_dict = get_schema_by_tool_dict(pending.server_name, pending.tool_list)
        block = _compile_caveat_block(pending, body_dict)
        call_dict = body_dict.get("call")
        if not isinstance(call_dict, dict):
            raise _ApiError(422, "'call' must be an object")
        tool_name = call_dict.get("tool")
        arguments_dict = call_dict.get("arguments", {})
        if (pending.server_name, tool_name) not in schema_by_tool_dict:
            raise _ApiError(422, f"unknown tool: {tool_name!r}")
        if not isinstance(arguments_dict, dict):
            raise _ApiError(422, "'call.arguments' must be an object")
        schema_dict = schema_by_tool_dict[(pending.server_name, tool_name)]

        expires_at = datetime.now(tz=UTC) + timedelta(seconds=config.max_lifetime_seconds)
        try:
            root_builder = build_root_block(login_dict["user"], pending.resource_uri,
                                            pending.right_list, schema_by_tool_dict,
                                            expires_at)
        except ValueError as error:
            raise _ApiError(422, str(error)) from None
        token = root_builder.build(KeyPair().private_key).append(block)
        resource_fact = Fact("mcp:resource({uri})", {"uri": pending.resource_uri})
        result_dict = {"allowed": False, "reason": None, "policy_datalog": str(block),
                       "authorizer_datalog": None}
        try:
            fact_list = ts.get_fact_list(pending.server_name, tool_name, arguments_dict,
                                         schema_dict)
        except (ValueError, TypeError) as error:
            result_dict["reason"] = f"argument projection failed: {error}"
            return result_dict
        result_dict["authorizer_datalog"] = ts.get_authorizer_source(
            fact_list + [resource_fact], ts.get_policy_list())
        try:
            budget_entry_list = rs.authorize_call(token, pending.server_name, tool_name,
                                                  arguments_dict, schema_dict,
                                                  pending.resource_uri, has_ledger=True)
        except (rs.CallDeniedError, rs.TokenError) as error:
            result_dict["reason"] = str(error)
            return result_dict

        exhausted = InMemoryLedger().try_spend(budget_entry_list)
        if exhausted is not None:
            result_dict["reason"] = str(rs.get_budget_denial(exhausted.entry, exhausted.spent))
            return result_dict

        result_dict["allowed"] = True
        return result_dict

    async def handle_approve(_request, pending, login_dict, body_dict):
        """Answer `POST .../approve` `{"policies", "lifetime_seconds"}`.

        Returns `{"redirect_uri"}`: the client redirect with `code`,
        `state`, `iss` (see `oauth.AuthorizationStore.approve`); the page
        navigates to it.
        """
        policy_list = _parse_policies(body_dict)
        try:
            redirect_uri = store.approve(pending.request_id, login_dict["user"], policy_list,
                                         body_dict.get("lifetime_seconds"))
        except ValueError as error:
            raise _ApiError(422, str(error)) from None
        return {"redirect_uri": redirect_uri}

    async def handle_deny(_request, pending, login_dict, _body_dict):
        """Answer `POST .../deny` `{}`: `{"redirect_uri"}` with `access_denied`."""
        return {"redirect_uri": store.deny(pending.request_id, login_dict["user"])}

    return [
        Route(_PREFIX, endpoint(handle_get, is_post=False), methods=["GET"]),
        Route(f"{_PREFIX}/compile", endpoint(handle_compile, is_post=True), methods=["POST"]),
        Route(f"{_PREFIX}/dry-run", endpoint(handle_dry_run, is_post=True), methods=["POST"]),
        Route(f"{_PREFIX}/approve", endpoint(handle_approve, is_post=True), methods=["POST"]),
        Route(f"{_PREFIX}/deny", endpoint(handle_deny, is_post=True), methods=["POST"]),
    ]


def _parse_policies(body_dict):
    """Return the ToolPolicy list of a body's `policies`; 422 if malformed."""
    try:
        return json_form.tool_policy_list_from_json(body_dict.get("policies"))
    except (ValueError, TypeError) as error:
        raise _ApiError(422, str(error)) from None


def _compile_caveat_block(pending, body_dict):
    """Return the caveat block of a body's policies; 422 if they do not fit."""
    policy_list = _parse_policies(body_dict)
    schema_by_tool_dict = get_schema_by_tool_dict(pending.server_name, pending.tool_list)
    try:
        return build_caveat_block(policy_list, pending.right_list, schema_by_tool_dict,
                                  CAVEAT_BLOCK_INDEX)
    except (ValueError, TypeError) as error:
        raise _ApiError(422, str(error)) from None
