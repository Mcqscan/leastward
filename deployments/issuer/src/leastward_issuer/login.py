"""
Intention:
    Sign users in at the operator's identity provider (IdP) during an
    authorization request: the issuer is an OpenID Connect client
    (authorization code, confidential client) of the IdP, maps the ID
    token's `sub` to the token's `user` fact and a configurable groups claim
    to the groups of the rights policy, and keeps no IdP token.

Implementation details:
    - Authlib's Starlette client (`authlib.integrations.starlette_client`)
      does the OpenID Connect work: discovery
      (`<idp.issuer>/.well-known/openid-configuration`), state, nonce, PKCE
      (S256), client secret, and ID token validation (signature by the IdP
      JWKS, `iss`, `aud`, `exp`, `nonce`).
    - routes: `GET /login?request=<id>` (`handle_login`) and
      `GET /login/callback` (`handle_callback`).
    - the session is Starlette's signed cookie (see `app.py`): HttpOnly,
      `SameSite=Lax` (the IdP redirect is a top-level GET back to the
      issuer), `Secure` when `public_url` is https.

Usage tips:
    idp_client = create_idp_client(config)
    route_list = get_route_list(config, store, idp_client)
"""

import logging
import time

from authlib.integrations.starlette_client import OAuth
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.routing import Route

from leastward_issuer.oauth import RequestNotFoundError

logger = logging.getLogger(__name__)

SESSION_LIFETIME_SECONDS = 600
_PENDING_REQUEST_KEY = "pending_request_id"
_LOGIN_KEY = "login"


def create_idp_client(config):
    """Return the Authlib client of the configured IdP.

    Scope `openid` only: the groups claim must be in the ID token (e.g. a
    Keycloak group mapper with "Add to ID token").
    """
    oauth = OAuth()
    return oauth.register(
        "idp",
        client_id=config.idp.client_id,
        client_secret=config.idp.client_secret,
        server_metadata_url=f"{config.idp.issuer.rstrip('/')}/.well-known/openid-configuration",
        client_kwargs={"scope": "openid", "code_challenge_method": "S256"},
    )


def get_route_list(config, store, idp_client):
    """Return the login routes."""

    async def handle_login(request):
        """Serve `GET /login?request=<id>`: reuse the login or go to the IdP.

        An unknown or expired authorization request gets HTTP 400. A login
        session younger than `SESSION_LIFETIME_SECONDS` is reused;
        otherwise the user is redirected to the IdP, with the request id
        kept in the session.
        """
        request_id = request.query_params.get("request")
        if not request_id or store.get_request(request_id) is None:
            return _bad_request("unknown or expired authorization request")
        login_dict = get_session_login(request.session)
        if login_dict is not None:
            return _bind_and_continue(request_id, login_dict)
        request.session[_PENDING_REQUEST_KEY] = request_id
        return await idp_client.authorize_redirect(request, f"{config.public_url}/login/callback")

    async def handle_callback(request):
        """Serve `GET /login/callback`, where the IdP sends the user back.

        Needs the request id in the session (400 otherwise). Any login
        failure (user refused at the IdP, state or ID token mismatch, IdP
        unreachable, no `sub`) ends the authorization request with
        `access_denied` for the client, and is logged. On success the
        session holds only `{"user", "groups", "at"}`, the request is bound
        to the user (rights computed), and the user goes to
        `/consent?request=<id>`.
        """
        request_id = request.session.pop(_PENDING_REQUEST_KEY, None)
        if not request_id or store.get_request(request_id) is None:
            return _bad_request("no authorization request in progress")
        try:
            token_dict = await idp_client.authorize_access_token(request)
            user, group_list = _get_identity(token_dict.get("userinfo"),
                                             config.idp.groups_claim)
        # broad on purpose: any IdP, state, ID token or transport failure
        # is a failed login
        except Exception as error:  # noqa: BLE001
            logger.warning("login failed: %s: %s", type(error).__name__, error)
            return RedirectResponse(store.reject(request_id, "access_denied", "login failed"),
                                    status_code=302)
        login_dict = {"user": user, "groups": group_list, "at": time.time()}
        request.session[_LOGIN_KEY] = login_dict
        return _bind_and_continue(request_id, login_dict)

    def _bind_and_continue(request_id, login_dict):
        try:
            store.bind_user(request_id, login_dict["user"], login_dict["groups"])
        except RequestNotFoundError:
            return _bad_request("unknown or expired authorization request")
        return RedirectResponse(f"{config.public_url}/consent?request={request_id}",
                                status_code=302)

    return [
        Route("/login", handle_login, methods=["GET"]),
        Route("/login/callback", handle_callback, methods=["GET"]),
    ]


def get_session_login(session):
    """Return the session's login `{"user", "groups", "at"}`, or None if stale."""
    login_dict = session.get(_LOGIN_KEY)
    if not isinstance(login_dict, dict):
        return None
    logged_at = login_dict.get("at")
    if not isinstance(logged_at, (int, float)) or \
            time.time() - logged_at > SESSION_LIFETIME_SECONDS:
        return None
    return login_dict


def _get_identity(claim_dict, groups_claim):
    """Return (sub, groups) from validated ID token claims; raise if no sub.

    A groups claim that is not a list of strings counts as no groups.
    """
    if claim_dict is None:
        raise ValueError("the IdP returned no ID token")
    user = claim_dict.get("sub")
    if not isinstance(user, str) or not user:
        raise ValueError("the ID token has no sub")
    group_list = claim_dict.get(groups_claim)
    if not isinstance(group_list, list) or not all(isinstance(group, str)
                                                   for group in group_list):
        group_list = []
    return user, group_list


def _bad_request(message):
    return PlainTextResponse(message, status_code=400)
