"""
Intention:
    HTTP entry point of the Leastward issuer, deployed by the gateway operator
    beside the gateway. It issues Biscuit tokens to MCP (Model Context
    Protocol) clients through the MCP authorization flow (OAuth 2.1), signs
    users in at the operator's identity provider (IdP), and publishes its
    public keys.

Implementation details:
    - `GET /jwks.json` (`handle_jwks`): the issuer's public keys.
    - OAuth metadata, `/authorize` and `/token`: see `oauth.py`; clients
      with a metadata document: see `client_metadata.py`; IdP login
      (`/login`, `/login/callback`): see `login.py`; consent API
      (`/consent/api/requests/<id>/...`): see `consent_api.py`.
    - consent page (`/consent?request=<id>`, where the login ends): the
      built Leastward Studio (`_get_consent_page_route_list`). The API
      routes come first, so a static file cannot shadow them.
    - one `AuthorizationStore` per app, in memory (single process).
    - session: a signed cookie (`create_app`); no response may be framed
      (`FrameDenyMiddleware`).

Usage tips:
    config = load_config("issuer_config.json")
    app = create_app(config, studio_dir=Path("studio/frontend/dist"))
    uvicorn.run(app, host="127.0.0.1", port=8200)
    curl http://127.0.0.1:8200/.well-known/oauth-authorization-server
"""

from pathlib import Path

from leastward.audit import ISSUER, Emitter
from starlette.applications import Starlette
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from leastward_issuer import consent_api, login, oauth
from leastward_issuer.catalog import GATEWAY_CACHE_SECONDS, Catalog
from leastward_issuer.client_metadata import ClientMetadataResolver
from leastward_issuer.cors import allow_any_origin
from leastward_issuer.keys import get_jwks_dict


class FrameDenyMiddleware:
    """ASGI middleware: forbid framing of every response.

    Every response carries `Content-Security-Policy: frame-ancestors
    'none'` and `X-Frame-Options: DENY`, so the login and consent pages
    cannot be framed (clickjacking).
    """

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


def create_app(config, studio_dir=None, client_resolver=None, audit_sink=None):
    """Return the issuer ASGI app.

    The app's `AuthorizationStore` is exposed as
    `app.state.authorization_store`. Session: Starlette's
    `SessionMiddleware`, a cookie signed with the configured session
    secret: `lw_issuer_session`, HttpOnly, `SameSite=Lax`, `Secure` when
    `public_url` is https, expiring after `login.SESSION_LIFETIME_SECONDS`
    without use.

    Args:
        config (IssuerConfig): The validated configuration.
        studio_dir (str | Path | None): Built consent page (`index.html`,
            `assets/`); None answers 503 on the page.
        client_resolver (ClientMetadataResolver | None): Resolver of client
            metadata documents; None makes one that fetches them from the
            network (tests pass one with a mock connection pool).
        audit_sink (Callable[[dict], None] | None): Receives each audit
            event (`token_issued`, catalog tokens included); None writes them
            to the `leastward.audit` logger.

    Raises:
        RuntimeError: `studio_dir` has no `index.html`.
    """
    store = oauth.AuthorizationStore(config)
    emitter = Emitter(ISSUER, config.public_url, sink=audit_sink,
                      fail_closed=config.audit_fail_closed)
    catalog = Catalog(
        config.gateway.url if config.gateway is not None else None, config.tools_file,
        config.get_active_signing_key(), cache_seconds=GATEWAY_CACHE_SECONDS,
        resource_server_url_by_name_dict={
            name: resource_server.url
            for name, resource_server in config.resource_server_by_name_dict.items()
            if resource_server.url is not None},
        emitter=emitter)
    idp_client = login.create_idp_client(config)
    if client_resolver is None:
        client_resolver = ClientMetadataResolver()

    async def handle_jwks(_request):
        """Serve `GET /jwks.json`, the public halves of every signing key.

        OKP JWKs (RFC 8037) with `kid` = root key id (see `keys.py`), for
        the gateway operator and for harnesses that attenuate tokens
        offline. Any origin may read it (CORS, see `cors.py`).
        """
        return JSONResponse(get_jwks_dict(config.signing_key_list))

    app = Starlette(
        routes=[
            Route("/jwks.json", allow_any_origin(handle_jwks, "GET"), methods=["GET", "OPTIONS"]),
            *oauth.get_route_list(config, store, catalog, client_resolver, emitter),
            *login.get_route_list(config, store, idp_client),
            *consent_api.get_route_list(config, store),
            *_get_consent_page_route_list(studio_dir),
        ],
        middleware=[
            Middleware(FrameDenyMiddleware),
            Middleware(SessionMiddleware, secret_key=config.session_secret,
                       session_cookie="lw_issuer_session",
                       max_age=login.SESSION_LIFETIME_SECONDS, same_site="lax",
                       https_only=config.public_url.startswith("https://")),
        ],
    )
    app.state.authorization_store = store
    return app


def _get_consent_page_route_list(studio_dir):
    """Return the routes serving the built consent page, or a 503 page.

    The built Leastward Studio (`studio/frontend`, `pnpm build`), from
    `studio_dir`: `index.html` at `/consent` and `/consent/` (with
    `Cache-Control: no-store`, so a new build is picked up), its files
    (`assets/...`) under `/consent/`.

    Raises:
        RuntimeError: `studio_dir` has no `index.html` (at startup).
    """
    if studio_dir is None:
        async def handle_missing_page(_request):
            return PlainTextResponse("consent page not installed: set LW_ISSUER_STUDIO_DIR",
                                     status_code=503)
        return [Route("/consent", handle_missing_page, methods=["GET"]),
                Route("/consent/", handle_missing_page, methods=["GET"])]

    index_path = Path(studio_dir) / "index.html"
    if not index_path.is_file():
        raise RuntimeError(f"consent page: {index_path} not found (build studio/frontend)")

    async def handle_page(_request):
        return FileResponse(index_path, headers={"Cache-Control": "no-store"})

    return [Route("/consent", handle_page, methods=["GET"]),
            Route("/consent/", handle_page, methods=["GET"]),
            Mount("/consent", StaticFiles(directory=studio_dir))]
