"""
Intention:
    HTTP entry point of the AgentDiet issuer, deployed by the gateway operator
    beside ad_gateway. It issues Biscuit tokens to MCP (Model Context
    Protocol) clients through the MCP authorization flow (OAuth 2.1), signs
    users in at the operator's identity provider (IdP), and publishes its
    public keys.

Implementation details:
    - `GET /jwks.json`: the public halves of every configured signing key,
      as OKP JWKs (RFC 8037) with `kid` = root key id (see `keys.py`), for
      the gateway operator and for harnesses that attenuate tokens offline
      (biscuit-python 0.4.0 must verify a token before appending a block).
    - OAuth metadata, `/authorize` and `/token`: see `oauth.py`; IdP login
      (`/login`, `/login/callback`): see `login.py`; consent API
      (`/consent/api/requests/<id>/...`): see `consent_api.py`. The consent
      page itself (`/consent?request=<id>`, where the login ends) is served
      in Phase 3 of the issuer shift plan.
    - one `AuthorizationStore` per app, in memory (single process), exposed
      as `app.state.authorization_store`.
    - session: Starlette's `SessionMiddleware`, a cookie signed with the
      configured session secret: `ad_issuer_session`, HttpOnly,
      `SameSite=Lax`, `Secure` when `public_url` is https, expiring after
      `login.SESSION_LIFETIME_SECONDS` without use.
    - every response carries `Content-Security-Policy: frame-ancestors
      'none'` and `X-Frame-Options: DENY`, so the login and consent pages
      cannot be framed (clickjacking).

Usage tips:
    config = load_config("issuer_config.json")
    uvicorn.run(create_app(config), host="127.0.0.1", port=8200)
    curl http://127.0.0.1:8200/.well-known/oauth-authorization-server
"""

from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentdiet_issuer import consent_api, login, oauth
from agentdiet_issuer.catalog import Catalog
from agentdiet_issuer.keys import get_jwks_dict


class FrameDenyMiddleware:
    """ASGI middleware: forbid framing of every response."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                header_dict = MutableHeaders(scope=message)
                header_dict["Content-Security-Policy"] = "frame-ancestors 'none'"
                header_dict["X-Frame-Options"] = "DENY"
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(config):
    """Return the issuer ASGI app for a validated IssuerConfig."""
    store = oauth.AuthorizationStore(config)
    catalog = Catalog(config.gateway.url, config.tools_file, config.get_active_signing_key())
    idp_client = login.create_idp_client(config)

    async def handle_jwks(_request):
        return JSONResponse(get_jwks_dict(config.signing_key_list))

    app = Starlette(
        routes=[
            Route("/jwks.json", handle_jwks, methods=["GET"]),
            *oauth.get_route_list(config, store, catalog),
            *login.get_route_list(config, store, idp_client),
            *consent_api.get_route_list(config, store),
        ],
        middleware=[
            Middleware(FrameDenyMiddleware),
            Middleware(SessionMiddleware, secret_key=config.session_secret,
                       session_cookie="ad_issuer_session",
                       max_age=login.SESSION_LIFETIME_SECONDS, same_site="lax",
                       https_only=config.public_url.startswith("https://")),
        ],
    )
    app.state.authorization_store = store
    return app
