"""The issuer's OAuth 2.1 authorization server.

Built as MCP (Model Context Protocol) clients expect it: authorization code +
PKCE for public clients, one token per server, behind the gateway or embedded
(RFC 8707 `resource`), `iss` in the authorization response (RFC 9207), server
metadata (RFC 8414), and clients that are pre-registered or identified by a
Client ID Metadata Document (CIMD).

Implementation details:
    - routes: `GET /.well-known/oauth-authorization-server`
      (`handle_metadata`), `GET /authorize` (`handle_authorize`), `POST
      /token` (`handle_token`); pending requests and codes are kept by
      `AuthorizationStore`. After `/authorize`, the user goes to
      `/login?request=<id>` (see `login.py`), then to the consent page.
    - metadata and `/token` allow any origin (CORS, no credentials, see
      `cors.py`), for browser-based clients; `/authorize` is a browser
      navigation and needs none.
    - not in v1: refresh tokens, revoking tokens issued with a reused code
      (no revocation yet), `private_key_jwt` for metadata document clients.

Usage tips:
    store = AuthorizationStore(config)
    route_list = get_route_list(config, store, catalog, ClientMetadataResolver())

    # consent API side
    redirect_uri = store.approve(request_id, "alice", approved_policy_list, 3600)
    redirect_uri = store.deny(request_id, "alice")
"""

import base64
import hashlib
import hmac
import logging
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

from leastward import InternalError, compression
from leastward.audit import AuditError
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from leastward_issuer.catalog import get_schema_by_tool_dict
from leastward_issuer.client_metadata import (
    ClientMetadataError,
    is_metadata_document_client_id,
)
from leastward_issuer.cors import allow_any_origin
from leastward_issuer.issuance import (
    CAVEAT_BLOCK_INDEX,
    build_caveat_block,
    build_root_block,
    issue_token,
)
from leastward_issuer.policy import get_rights

logger = logging.getLogger(__name__)

REQUEST_LIFETIME_SECONDS = 600
CODE_LIFETIME_SECONDS = 60
MAX_UNBOUND_REQUESTS = 1000

# S256 challenges are base64url SHA-256 digests, without padding
_CODE_CHALLENGE_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
_CODE_VERIFIER_PATTERN = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_LOOPBACK_HOST_SET = {"127.0.0.1", "::1", "localhost"}
_AUTHORIZE_PARAMETER_LIST = ["response_type", "client_id", "redirect_uri", "state",
                             "code_challenge", "code_challenge_method", "resource", "scope"]
_NO_STORE_HEADER_DICT = {"Cache-Control": "no-store", "Pragma": "no-cache"}


class RequestNotFoundError(Exception):
    """The authorization request is unknown, expired or not the user's."""


class TooManyRequestsError(Exception):
    """Too many authorization requests wait for a login."""


@dataclass
class PendingRequest:
    """An authorization request waiting for login and consent."""

    request_id: str
    client: object
    redirect_uri: str
    state: str | None
    code_challenge: str
    resource_uri: str
    server_name: str
    tool_list: list
    created_at: float
    user: str | None = None
    group_list: list = field(default_factory=list)
    right_list: list = field(default_factory=list)


@dataclass(frozen=True)
class CodeGrant:
    """What an authorization code redeems for."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    resource_uri: str
    server_name: str
    user: str
    right_list: list
    approved_policy_list: list
    schema_by_tool_dict: dict
    lifetime_seconds: int
    created_at: float


class AuthorizationStore:
    """Pending authorization requests and codes, in memory (one issuer process).

    Pending requests last `REQUEST_LIFETIME_SECONDS`, bound to the user
    once signed in, with the user's rights (`policy.get_rights`); codes last
    `CODE_LIFETIME_SECONDS`, single use. `approve` and `deny` (called by the
    consent API) end a request and return the client redirect URI. Expired
    entries are dropped on each access; `clock` (monotonic seconds) can be
    replaced in tests.
    """

    def __init__(self, config, clock=time.monotonic):
        self.config = config
        self.clock = clock
        self._request_by_id_dict = {}
        self._grant_by_code_dict = {}

    def has_room(self):
        """Return whether a new request may wait for a login."""
        self._drop_expired()
        unbound_count = sum(pending.user is None
                            for pending in self._request_by_id_dict.values())
        return unbound_count < MAX_UNBOUND_REQUESTS

    def add_request(self, client, redirect_uri, state, code_challenge, resource_uri,
                    server_name, tool_list):
        """Store a validated authorization request and return it.

        Raises:
            TooManyRequestsError: `MAX_UNBOUND_REQUESTS` requests already
                wait for a login.
        """
        if not self.has_room():
            raise TooManyRequestsError()
        pending = PendingRequest(secrets.token_urlsafe(32), client, redirect_uri, state,
                                 code_challenge, resource_uri, server_name, tool_list,
                                 self.clock())
        self._request_by_id_dict[pending.request_id] = pending
        return pending

    def get_request(self, request_id):
        """Return a pending request, or None if unknown or expired."""
        self._drop_expired()
        return self._request_by_id_dict.get(request_id)

    def bind_user(self, request_id, user, group_list):
        """Record the signed-in user of a request and compute their rights.

        Raises:
            RequestNotFoundError: The request is unknown or expired.
        """
        pending = self.get_request(request_id)
        if pending is None:
            raise RequestNotFoundError(request_id)
        # computed first: an error leaves the request unbound
        right_list = get_rights(self.config.rights_policy, group_list, pending.server_name,
                                [tool_dict["name"] for tool_dict in pending.tool_list])
        pending.user = user
        pending.group_list = list(group_list)
        pending.right_list = right_list
        return pending

    def get_user_request(self, request_id, user):
        """Return a pending request bound to user.

        Raises:
            RequestNotFoundError: The request is unknown, expired, or bound
                to no user or another one.
        """
        pending = self.get_request(request_id)
        if pending is None or pending.user is None or pending.user != user:
            raise RequestNotFoundError(request_id)
        return pending

    def approve(self, request_id, user, approved_policy_list, lifetime_seconds):
        """End a request with an authorization code for the user's choices.

        Validates the choices (rights, lifetime up to
        `max_lifetime_seconds`, constraints compile) before issuing a code.

        Args:
            request_id (str): The pending request.
            user (str): The signed-in user approving it.
            approved_policy_list (list[ToolPolicy]): Tools the user approved,
                with their constraints.
            lifetime_seconds (int): Token lifetime, up to the configured
                maximum.

        Returns:
            str: The client redirect URI, with `code`, `state` and `iss`.

        Raises:
            RequestNotFoundError: See `get_user_request`.
            ValueError: The lifetime is out of range, the user has no
                rights, or the choices do not fit the rights or schemas.
        """
        pending = self.get_user_request(request_id, user)
        if (isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int)
                or not 0 < lifetime_seconds <= self.config.max_lifetime_seconds):
            raise ValueError(f"lifetime must be an integer in [1, "
                             f"{self.config.max_lifetime_seconds}] seconds")
        schema_by_tool_dict = get_schema_by_tool_dict(pending.server_name, pending.tool_list)
        # compile now, so invalid choices fail at consent, not at /token
        build_root_block(user, pending.resource_uri, pending.right_list, schema_by_tool_dict,
                         datetime.now(tz=UTC) + timedelta(seconds=lifetime_seconds))
        build_caveat_block(approved_policy_list, pending.right_list, schema_by_tool_dict,
                           CAVEAT_BLOCK_INDEX)

        code = secrets.token_urlsafe(32)
        self._grant_by_code_dict[code] = CodeGrant(
            pending.client.client_id, pending.redirect_uri, pending.code_challenge,
            pending.resource_uri, pending.server_name, user, pending.right_list,
            list(approved_policy_list), schema_by_tool_dict, lifetime_seconds, self.clock())
        del self._request_by_id_dict[request_id]
        return self._get_client_redirect_uri(pending, {"code": code})

    def deny(self, request_id, user):
        """End a request the user refused; return the client redirect URI.

        Raises:
            RequestNotFoundError: See `get_user_request`.
        """
        self.get_user_request(request_id, user)
        return self.reject(request_id, "access_denied")

    def reject(self, request_id, error, description=None):
        """End a request with an error; return the client redirect URI.

        Raises:
            RequestNotFoundError: The request is unknown or expired.
        """
        pending = self.get_request(request_id)
        if pending is None:
            raise RequestNotFoundError(request_id)
        del self._request_by_id_dict[request_id]
        return self._get_client_redirect_uri(pending, {"error": error,
                                                       "error_description": description})

    def pop_code(self, code):
        """Consume an authorization code; return its grant, or None."""
        self._drop_expired()
        return self._grant_by_code_dict.pop(code, None)

    def _get_client_redirect_uri(self, pending, parameter_dict):
        """Return the request's redirect URI with parameters, state and iss."""
        return build_redirect_uri(pending.redirect_uri, {
            **parameter_dict, "state": pending.state, "iss": self.config.public_url,
        })

    def _drop_expired(self):
        """Drop requests and codes older than their lifetime."""
        now = self.clock()
        for request_id, pending in list(self._request_by_id_dict.items()):
            if now - pending.created_at > REQUEST_LIFETIME_SECONDS:
                del self._request_by_id_dict[request_id]
        for code, grant in list(self._grant_by_code_dict.items()):
            if now - grant.created_at > CODE_LIFETIME_SECONDS:
                del self._grant_by_code_dict[code]


def get_route_list(config, store, catalog, client_resolver, emitter=None):
    """Return the routes of the authorization server."""

    async def handle_metadata(_request):
        """Serve the authorization server metadata (RFC 8414).

        Issuer, endpoints, `jwks_uri`, `response_types_supported:
        ["code"]`, `grant_types_supported: ["authorization_code"]`,
        `code_challenge_methods_supported: ["S256"]`,
        `token_endpoint_auth_methods_supported: ["none"]`,
        `authorization_response_iss_parameter_supported: true`,
        `client_id_metadata_document_supported: true`. No scopes: rights
        and caveats are in the token. With a path in `public_url`, the
        reverse proxy must map
        `/.well-known/oauth-authorization-server/<path>` to this endpoint.
        """
        return JSONResponse({
            "issuer": config.public_url,
            "authorization_endpoint": f"{config.public_url}/authorize",
            "token_endpoint": f"{config.public_url}/token",
            "jwks_uri": f"{config.public_url}/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
        })

    def too_many_requests():
        logger.warning("authorization refused: %d requests wait for a login",
                       MAX_UNBOUND_REQUESTS)
        return PlainTextResponse("too many pending authorization requests, try again later",
                                 status_code=503)

    async def handle_authorize(request):
        """Serve `GET /authorize`: check the request, store it, go to the login.

        Anyone can send it, before any login, so it is bounded: at most
        `MAX_UNBOUND_REQUESTS` pending requests not yet bound to a
        signed-in user; beyond, HTTP 503 before any other work (no metadata
        document fetch, no catalog read). Server tool lists come from the
        catalog's cache (`catalog.GATEWAY_CACHE_SECONDS`). A flood can thus
        hold off new authorizations for up to `REQUEST_LIFETIME_SECONDS`,
        but not exhaust memory nor load the gateway.

        The client is the pre-registered one with that `client_id`, else,
        for an `https://` client id, the client its metadata document
        describes (`client_metadata.ClientMetadataResolver`). Unknown
        `client_id`, a metadata document that cannot be fetched or is
        invalid, missing or unregistered `redirect_uri`, or one of them
        repeated: HTTP 400, no redirect (the redirect target is not
        trusted). Redirect URIs match exactly, except that the port of a
        loopback http URI may differ (RFC 8252).

        Other errors redirect to the client with `error`, `state` and
        `iss`: repeated parameter, missing `code_challenge` or a method
        other than `S256` (`invalid_request`); `response_type` other than
        `code` (`unsupported_response_type`); missing `resource`
        (`invalid_request`), or one that names no server the catalog has
        (`invalid_target`): neither a configured resource server's
        `resource` nor `<gateway public base URL>/<server>/mcp`; catalog
        failure (`server_error`). `scope` is ignored.

        The request is stored with the server's current tool list (the
        schemas consent and issuance use), then the user goes to
        `/login?request=<id>`.
        """
        if not store.has_room():
            return too_many_requests()
        query = request.query_params
        if any(len(query.getlist(name)) > 1 for name in ("client_id", "redirect_uri")):
            return PlainTextResponse("client_id and redirect_uri must appear once",
                                     status_code=400)
        client_id = query.get("client_id")
        client = config.client_by_id_dict.get(client_id)
        if client is None and client_id is not None and is_metadata_document_client_id(client_id):
            try:
                client = await client_resolver.get_client(client_id)
            except ClientMetadataError as error:
                logger.warning("client metadata document %r refused: %s", client_id, error)
                return PlainTextResponse(f"invalid client metadata document: {error}",
                                         status_code=400)
        if client is None:
            return PlainTextResponse("unknown client_id", status_code=400)
        redirect_uri = query.get("redirect_uri")
        if redirect_uri is None or not any(_matches_redirect_uri(registered, redirect_uri)
                                           for registered in client.redirect_uri_list):
            return PlainTextResponse("missing or unregistered redirect_uri", status_code=400)

        state = query.get("state")

        def redirect_error(error, description):
            return RedirectResponse(build_redirect_uri(redirect_uri, {
                "error": error, "error_description": description, "state": state,
                "iss": config.public_url,
            }), status_code=302)

        if any(len(query.getlist(name)) > 1 for name in _AUTHORIZE_PARAMETER_LIST):
            return redirect_error("invalid_request", "repeated parameter")
        if query.get("response_type") != "code":
            return redirect_error("unsupported_response_type", "response_type must be code")
        code_challenge = query.get("code_challenge")
        if (query.get("code_challenge_method") != "S256" or code_challenge is None
                or not _CODE_CHALLENGE_PATTERN.fullmatch(code_challenge)):
            return redirect_error("invalid_request", "PKCE with S256 is required")
        resource_uri = query.get("resource")
        if resource_uri is None:
            return redirect_error("invalid_request", "resource is required")
        server_name = config.get_server_name(resource_uri)
        if server_name is None:
            return redirect_error("invalid_target", "resource names no known server")
        try:
            tool_list = await catalog.get_tool_list(server_name)
        # ValueError: CatalogError, or invalid JSON in the tools file
        except (OSError, ValueError) as error:
            logger.warning("cannot list the tools of server %r: %s", server_name, error)
            return redirect_error("server_error", "cannot list the server's tools")
        if tool_list is None:
            return redirect_error("invalid_target", "resource names no known server")

        try:
            pending = store.add_request(client, redirect_uri, state, code_challenge,
                                        resource_uri, server_name, tool_list)
        # filled up while this request awaited the metadata document or catalog
        except TooManyRequestsError:
            return too_many_requests()
        return RedirectResponse(f"{config.public_url}/login?request={pending.request_id}",
                                status_code=302)

    async def handle_token(request):
        """Serve `POST /token`: redeem an authorization code for a token.

        Form-encoded, public clients, no client authentication:
        `grant_type=authorization_code`, `code`, `client_id`,
        `code_verifier`, optional `redirect_uri` and `resource` (must match
        the authorization request when present). The code is consumed by
        the first attempt, failed or not. Errors: repeated or missing
        parameter, wrong content type (`invalid_request`), other grant
        types (`unsupported_grant_type`), unknown client: neither
        pre-registered nor an `https://` client id (`invalid_client`, 401;
        a metadata document client is not fetched again: its code was
        issued to it after validation), unknown, expired, used or
        mismatched code or failed PKCE check (`invalid_grant`), other
        resource (`invalid_target`). Success: `{"access_token",
        "token_type": "Bearer", "expires_in"}`, the token issued now for
        the approved lifetime (`issuance.issue_token`), in compressed form
        (`leastward.compression`). Responses carry `Cache-Control:
        no-store`.
        """
        content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            return _token_error("invalid_request", "expected a form-encoded body")
        try:
            value_list_by_name_dict = parse_qs((await request.body()).decode("utf-8"),
                                               keep_blank_values=True)
        except UnicodeDecodeError:
            return _token_error("invalid_request", "body is not UTF-8")
        if any(len(value_list) > 1 for value_list in value_list_by_name_dict.values()):
            return _token_error("invalid_request", "repeated parameter")
        param_dict = {name: value_list[0]
                      for name, value_list in value_list_by_name_dict.items()}

        if param_dict.get("grant_type") != "authorization_code":
            return _token_error("unsupported_grant_type", "only authorization_code")
        missing_list = [name for name in ("code", "client_id", "code_verifier")
                        if not param_dict.get(name)]
        if missing_list:
            return _token_error("invalid_request", f"missing {', '.join(missing_list)}")
        if (param_dict["client_id"] not in config.client_by_id_dict
                and not is_metadata_document_client_id(param_dict["client_id"])):
            return _token_error("invalid_client", "unknown client_id", status_code=401)

        grant = store.pop_code(param_dict["code"])
        if grant is None or grant.client_id != param_dict["client_id"]:
            return _token_error("invalid_grant", "unknown, expired or used code")
        redirect_uri = param_dict.get("redirect_uri")
        if redirect_uri is not None and redirect_uri != grant.redirect_uri:
            return _token_error("invalid_grant", "redirect_uri does not match")
        if not _verify_pkce(param_dict["code_verifier"], grant.code_challenge):
            return _token_error("invalid_grant", "PKCE verification failed")
        resource_uri = param_dict.get("resource")
        if resource_uri is not None and resource_uri != grant.resource_uri:
            return _token_error("invalid_target", "resource does not match the authorization")

        expires_at = datetime.now(tz=UTC) + timedelta(seconds=grant.lifetime_seconds)
        try:
            token = issue_token(config.get_active_signing_key(), grant.client_id, grant.user,
                                grant.server_name, grant.resource_uri, grant.right_list,
                                grant.approved_policy_list, grant.schema_by_tool_dict,
                                expires_at, emitter)
            access_token = compression.compress_token(token)
        # validated at approval: a failure here is a server bug
        except (ValueError, InternalError):
            logger.exception("cannot issue an approved token")
            return _token_error("server_error", "cannot issue the token", status_code=500)
        # fail-closed audit: no token without its event
        except AuditError:
            return _token_error("server_error", "cannot audit the token", status_code=500)
        return JSONResponse({"access_token": access_token,
                             "token_type": "Bearer",
                             "expires_in": grant.lifetime_seconds},
                            headers=_NO_STORE_HEADER_DICT)

    return [
        Route("/.well-known/oauth-authorization-server", allow_any_origin(handle_metadata, "GET"),
              methods=["GET", "OPTIONS"]),
        Route("/authorize", handle_authorize, methods=["GET"]),
        Route("/token", allow_any_origin(handle_token, "POST"), methods=["POST", "OPTIONS"]),
    ]


def build_redirect_uri(redirect_uri, parameter_dict):
    """Return redirect_uri with parameters added to its query (None skipped)."""
    parts = urlsplit(redirect_uri)
    query_list = parse_qsl(parts.query, keep_blank_values=True)
    query_list += [(name, value) for name, value in parameter_dict.items() if value is not None]
    return urlunsplit(parts._replace(query=urlencode(query_list)))


def _matches_redirect_uri(registered, presented):
    """Return whether presented matches a registered redirect URI.

    Exact match, except that a loopback http URI may use any port (RFC 8252).
    """
    if presented == registered:
        return True
    registered_parts = urlsplit(registered)
    presented_parts = urlsplit(presented)
    try:
        _ = presented_parts.port  # ValueError on an invalid port
    except ValueError:
        return False
    return (registered_parts.scheme == presented_parts.scheme == "http"
            and registered_parts.hostname in _LOOPBACK_HOST_SET
            and "@" not in presented_parts.netloc
            and presented_parts.hostname == registered_parts.hostname
            and presented_parts.path == registered_parts.path
            and presented_parts.query == registered_parts.query
            and not presented_parts.fragment)


def _verify_pkce(code_verifier, code_challenge):
    """Return whether code_verifier hashes (S256) to code_challenge."""
    if not _CODE_VERIFIER_PATTERN.fullmatch(code_verifier):
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected, code_challenge)


def _token_error(error, description, status_code=400):
    """Return a token endpoint error response (RFC 6749, section 5.2)."""
    return JSONResponse({"error": error, "error_description": description},
                        status_code=status_code, headers=_NO_STORE_HEADER_DICT)
