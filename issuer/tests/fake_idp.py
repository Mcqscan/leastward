"""
Intention:
    An in-process OpenID Connect provider standing in for the operator's
    identity provider (IdP) in the issuer tests, served over real HTTP so the
    issuer's OIDC client (Authlib, httpx) talks to it as to a real IdP.

Implementation details:
    - endpoints: discovery (`/.well-known/openid-configuration`), `/authorize`
      (no login page: the configured user is signed in at once and
      redirected back with a code, or with `error=access_denied` when
      `deny` is set), `/token` (client_secret_basic, single-use codes,
      PKCE S256 checked) and `/jwks` (one RSA key, RS256 ID tokens).
    - ID tokens carry `iss`, `sub`, `aud`, `iat`, `exp`, the `nonce` of the
      authorization request, and `groups` when the user has some.
    - behaviour is set through attributes: `user`, `group_list`, `deny`,
      `nonce_override` (to forge a bad nonce).
    - `ServerThread` runs an ASGI app under uvicorn on its own loop in a
      daemon thread, on a free local port (as in the gateway's tests), or on
      a socket bound beforehand (`bind_free_socket`) when the app needs its
      own URL in its configuration.

Usage tips:
    idp = FakeIdp("ad-issuer", "idp-secret")
    server_thread = ServerThread(idp.app)
    server_thread.start()
    idp.issuer = server_thread.base_url
"""

import asyncio
import base64
import hashlib
import secrets
import socket
import threading
import time
from urllib.parse import parse_qs

import uvicorn
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.applications import Starlette
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route

from agentdiet_issuer.oauth import build_redirect_uri

_STARTUP_TIMEOUT_S = 10
_ID_TOKEN_LIFETIME_S = 300


class FakeIdp:
    """A minimal OpenID Connect provider with one signed-in user."""

    def __init__(self, client_id, client_secret):
        self.client_id = client_id
        self.client_secret = client_secret
        self.issuer = None
        self.user = "alice"
        self.group_list = []
        self.deny = False
        self.nonce_override = None
        self.key = RSAKey.generate_key(2048, auto_kid=True)
        self._grant_by_code_dict = {}
        self.app = Starlette(routes=[
            Route("/.well-known/openid-configuration", self._handle_discovery),
            Route("/authorize", self._handle_authorize),
            Route("/token", self._handle_token, methods=["POST"]),
            Route("/jwks", self._handle_jwks),
        ])

    async def _handle_discovery(self, _request):
        return JSONResponse({
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        })

    async def _handle_authorize(self, request):
        query = request.query_params
        redirect_uri = query["redirect_uri"]
        if self.deny:
            return RedirectResponse(build_redirect_uri(redirect_uri, {
                "error": "access_denied", "state": query.get("state")}), status_code=302)
        assert query["client_id"] == self.client_id
        assert query["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self._grant_by_code_dict[code] = {
            "redirect_uri": redirect_uri, "nonce": query.get("nonce"),
            "code_challenge": query["code_challenge"],
        }
        return RedirectResponse(build_redirect_uri(redirect_uri, {
            "code": code, "state": query.get("state")}), status_code=302)

    async def _handle_token(self, request):
        expected = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
        if request.headers.get("authorization") != f"Basic {expected}":
            return JSONResponse({"error": "invalid_client"}, status_code=401)
        param_dict = {name: value_list[0] for name, value_list
                      in parse_qs((await request.body()).decode()).items()}
        grant = self._grant_by_code_dict.pop(param_dict.get("code"), None)
        if grant is None or param_dict.get("redirect_uri") != grant["redirect_uri"]:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        digest = hashlib.sha256(param_dict.get("code_verifier", "").encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != grant["code_challenge"]:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        now = int(time.time())
        claim_dict = {"iss": self.issuer, "sub": self.user, "aud": self.client_id,
                      "iat": now, "exp": now + _ID_TOKEN_LIFETIME_S,
                      "nonce": self.nonce_override or grant["nonce"]}
        if self.group_list:
            claim_dict["groups"] = self.group_list
        id_token = jwt.encode({"alg": "RS256", "kid": self.key.kid}, claim_dict, self.key)
        return JSONResponse({"access_token": secrets.token_urlsafe(16), "token_type": "Bearer",
                             "expires_in": _ID_TOKEN_LIFETIME_S, "id_token": id_token})

    async def _handle_jwks(self, _request):
        return JSONResponse({"keys": [self.key.as_dict(private=False)]})


def bind_free_socket():
    """Return a socket bound to a free local port, and its base URL."""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, f"http://127.0.0.1:{sock.getsockname()[1]}"


class ServerThread:
    """An ASGI app served by uvicorn on its own loop in a daemon thread.

    Pass `sock` (from `bind_free_socket`) when the app must know its own URL
    before it is built.
    """

    def __init__(self, app, sock=None):
        if sock is None:
            sock, _ = bind_free_socket()
        self.base_url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        self.server = uvicorn.Server(uvicorn.Config(app, log_level="warning",
                                                    timeout_graceful_shutdown=1))
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_until_complete,
                                        args=(self.server.serve(sockets=[sock]),),
                                        daemon=True)

    def start(self):
        self._thread.start()
        deadline = time.monotonic() + _STARTUP_TIMEOUT_S
        while not self.server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError(f"server at {self.base_url} did not start")
            time.sleep(0.05)

    def stop(self):
        self.server.should_exit = True
        self._thread.join(timeout=_STARTUP_TIMEOUT_S)
        if not self._thread.is_alive():
            self.loop.close()
