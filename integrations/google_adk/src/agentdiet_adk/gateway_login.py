"""
Intention:
    Get the Biscuit token of one server behind an AgentDiet MCP (Model
    Context Protocol) gateway through the standard MCP authorization flow,
    inside the ADK (Agent Development Kit) agent process, instead of a token
    pasted in `.env`: discovery from the gateway, sign-in and consent in the
    browser, authorization code with PKCE (Proof Key for Code Exchange) and
    a loopback redirect (RFC 8252). Also give the agents the issuer's public
    key, read from its JWKS (JSON Web Key Set), to attenuate the token
    offline.

Implementation details:
    - ADK 2.13's `McpToolset` does not run the MCP authorization flow (no
      protected resource discovery, no `resource` parameter), and wraps the
      MCP session creation in a short timeout that a browser sign-in cannot
      fit in. So the flow runs before a toolset connects:
      `GatewayLogin.header_provider` is an async ADK `header_provider` that
      returns `Authorization: Bearer <token>`, running the flow first when
      there is no valid token.
    - the flow itself is the MCP SDK's `OAuthClientProvider` (an `httpx2`
      auth): protected resource metadata (RFC 9728), authorization server
      metadata (RFC 8414), PKCE S256, `resource` (RFC 8707), `state` and
      `iss` (RFC 9207) checks. It is driven by one `server/discover`
      request to the gateway: the gateway answers 401, the provider
      authorizes and retries the request with the token.
    - client: pre-registered at the issuer (`client_id`, loopback
      `redirect_uri`; the issuer accepts any port on a registered loopback
      redirect URI). `FileTokenStorage` gives it to the SDK, so no dynamic
      client registration is attempted (the issuer has none).
    - `LoopbackCallback` opens the browser on the authorization URL (also
      printed to stderr), listens on the redirect URI's host and port for
      the single authorization response, then closes; an `error` response
      (e.g. the user denied) raises `OAuthFlowError`.
    - one token per gateway server (one resource URL), stored in
      `$XDG_CACHE_HOME/agentdiet_adk/` (default `~/.cache`), one file per
      gateway URL, mode 0600, with its expiry time. A token within
      `_EXPIRY_MARGIN_SECONDS` of its expiry counts as expired: the next
      request runs the flow again (no refresh tokens in v1 of the issuer).
    - issuer key: the gateway's protected resource metadata names the
      issuer, whose metadata gives `jwks_uri`; the Ed25519 OKP keys
      (RFC 8037) are mapped by `kid` (the Biscuit `root_key_id`). The key
      is only needed because biscuit-python cannot serialize a token parsed
      without verification: the gateway verifies every request anyway.

Usage tips:
    login = login_from_env()          # AD_GATEWAY_URL, AD_OAUTH_CLIENT_ID,
                                      # AD_OAUTH_REDIRECT_URI (optional)
    McpToolset(connection_params=StreamableHTTPConnectionParams(url=...),
               header_provider=login.header_provider)
    token_text = await login.get_access_token()     # compressed or plain
    Biscuit.from_bytes(compression.decompress_token(token_text),
                       await login.get_issuer_key_provider())
    rm ~/.cache/agentdiet_adk/*.json  # forget the tokens
"""

import asyncio
import base64
import html
import json
import os
import sys
import time
import webbrowser
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

import httpx2
from biscuit_auth import Algorithm, PublicKey
from mcp.client.auth import OAuthClientProvider, OAuthFlowError
from mcp.shared.auth import (
    AuthorizationCodeResult,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthToken,
)

PROTOCOL_VERSION = "2026-07-28"
DEFAULT_REDIRECT_URI = "http://127.0.0.1:8765/callback"
CLIENT_NAME = "AgentDiet ADK agents"
_EXPIRY_MARGIN_SECONDS = 60
_CALLBACK_TIMEOUT_SECONDS = 300
_HTTP_TIMEOUT_SECONDS = 30


def get_token_dir():
    """Return the folder of stored tokens."""
    cache_dir = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(cache_dir) / "agentdiet_adk"


class FileTokenStorage:
    """MCP SDK `TokenStorage`: the token in a private file, a pre-registered client."""

    def __init__(self, path, client_info):
        self.path = path
        self.client_info = client_info

    def get_valid_token(self):
        """Return the stored token, or None if missing or about to expire."""
        try:
            entry_dict = json.loads(self.path.read_text())
        except FileNotFoundError:
            return None
        expires_at = entry_dict["expires_at"]
        if expires_at is not None and expires_at - _EXPIRY_MARGIN_SECONDS <= time.time():
            return None
        return OAuthToken.model_validate(entry_dict["token"])

    async def get_tokens(self):
        return self.get_valid_token()

    async def set_tokens(self, tokens):
        expires_at = None if tokens.expires_in is None else time.time() + tokens.expires_in
        content = json.dumps({"token": tokens.model_dump(mode="json", exclude_none=True),
                              "expires_at": expires_at})
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary_path = self.path.with_suffix(".tmp")
        file_descriptor = os.open(temporary_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(file_descriptor, "w") as file:
            file.write(content)
        os.replace(temporary_path, self.path)

    async def get_client_info(self):
        return self.client_info

    async def set_client_info(self, client_info):
        self.client_info = client_info


class LoopbackCallback:
    """Receives one authorization response on a loopback redirect URI (RFC 8252)."""

    def __init__(self, redirect_uri):
        parts = urlsplit(redirect_uri)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"redirect URI must be http on a loopback host: {redirect_uri}")
        self.host = parts.hostname
        self.port = parts.port or 80
        self.path = parts.path or "/"
        self._server = None
        self._future = None

    async def open_browser(self, authorization_url):
        """Listen for the response, then send the user to `authorization_url`."""
        self._future = asyncio.get_running_loop().create_future()
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        print(f"Sign in and approve the agent's access in your browser:\n  {authorization_url}",
              file=sys.stderr)
        webbrowser.open(authorization_url)

    async def wait_for_code(self):
        """Return the authorization response; raise OAuthFlowError on an error response."""
        try:
            param_dict = await asyncio.wait_for(self._future, _CALLBACK_TIMEOUT_SECONDS)
        except TimeoutError:
            raise OAuthFlowError("no authorization response in time") from None
        finally:
            self._server.close()
            await self._server.wait_closed()
        if "error" in param_dict:
            raise OAuthFlowError(f"authorization refused: {param_dict['error']} "
                                 f"{param_dict.get('error_description', '')}".strip())
        return AuthorizationCodeResult(code=param_dict.get("code", ""),
                                       state=param_dict.get("state"),
                                       iss=param_dict.get("iss"))

    async def _handle(self, reader, writer):
        try:
            request_line = (await reader.readline()).decode("latin-1")
            while (await reader.readline()) not in (b"\r\n", b"\n", b""):
                pass
            method, target, _version = request_line.split(" ", 2)
            parts = urlsplit(target)
            if method != "GET" or parts.path != self.path or self._future.done():
                self._respond(writer, "404 Not Found", "Not found.")
                return
            param_dict = dict(parse_qsl(parts.query))
            self._future.set_result(param_dict)
            if "error" in param_dict:
                self._respond(writer, "200 OK", "Authorization refused. You can close this tab.")
            else:
                self._respond(writer, "200 OK", "Signed in. You can close this tab.")
        except ValueError:
            self._respond(writer, "400 Bad Request", "Bad request.")
        finally:
            await writer.drain()
            writer.close()

    @staticmethod
    def _respond(writer, status, message):
        body = f"<!doctype html><title>AgentDiet</title><p>{html.escape(message)}</p>".encode()
        writer.write(f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
                     f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)


class GatewayLogin:
    """Gets and keeps the token of one gateway server (one MCP resource URL)."""

    def __init__(self, gateway_url, client_id, redirect_uri=DEFAULT_REDIRECT_URI):
        self.gateway_url = gateway_url
        client_metadata = OAuthClientMetadata(redirect_uris=[redirect_uri],
                                              token_endpoint_auth_method="none",
                                              grant_types=["authorization_code"],
                                              response_types=["code"],
                                              client_name=CLIENT_NAME)
        client_info = OAuthClientInformationFull(client_id=client_id,
                                                 **client_metadata.model_dump())
        token_path = get_token_dir() / f"{quote(gateway_url, safe='')}.json"
        self.storage = FileTokenStorage(token_path, client_info)
        callback = LoopbackCallback(redirect_uri)
        self.provider = OAuthClientProvider(server_url=gateway_url,
                                            client_metadata=client_metadata,
                                            storage=self.storage,
                                            redirect_handler=callback.open_browser,
                                            callback_handler=callback.wait_for_code)
        self._lock = asyncio.Lock()

    async def get_access_token(self):
        """Return a valid token (base64), running the authorization flow if needed."""
        async with self._lock:
            token = self.storage.get_valid_token()
            if token is None:
                await self._authorize()
                token = self.storage.get_valid_token()
                if token is None:
                    raise OAuthFlowError("the authorization flow gave no valid token")
            return token.access_token

    async def header_provider(self, _readonly_context):
        """ADK `header_provider`: the token as `Authorization` header."""
        return {"Authorization": f"Bearer {await self.get_access_token()}"}

    async def _authorize(self):
        # the provider would otherwise send the expiring token it holds
        self.provider.context.clear_tokens()
        body_dict = {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {
            "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                      "io.modelcontextprotocol/clientCapabilities": {}}}}
        header_dict = {"Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": "server/discover"}
        async with httpx2.AsyncClient(auth=self.provider,
                                      timeout=_HTTP_TIMEOUT_SECONDS) as client:
            await client.post(self.gateway_url, json=body_dict, headers=header_dict)

    async def get_issuer_key_provider(self):
        """Return a Biscuit root key provider (`root_key_id` -> PublicKey) from the issuer's JWKS."""
        parts = urlsplit(self.gateway_url)
        origin = f"{parts.scheme}://{parts.netloc}"
        async with httpx2.AsyncClient(timeout=_HTTP_TIMEOUT_SECONDS) as client:
            resource_dict = await _get_json(
                client, f"{origin}/.well-known/oauth-protected-resource{parts.path}")
            issuer_url = resource_dict["authorization_servers"][0]
            issuer_parts = urlsplit(issuer_url)
            issuer_dict = await _get_json(
                client, f"{issuer_parts.scheme}://{issuer_parts.netloc}"
                        f"/.well-known/oauth-authorization-server{issuer_parts.path.rstrip('/')}")
            if issuer_dict.get("issuer") != issuer_url:
                raise ValueError(f"issuer metadata names {issuer_dict.get('issuer')!r}, "
                                 f"not {issuer_url!r}")
            jwks_dict = await _get_json(client, issuer_dict["jwks_uri"])
        key_by_id_dict = {int(jwk_dict["kid"]): _get_public_key(jwk_dict)
                          for jwk_dict in jwks_dict["keys"]
                          if jwk_dict.get("kty") == "OKP" and jwk_dict.get("crv") == "Ed25519"}

        def get_key(root_key_id):
            if root_key_id not in key_by_id_dict:
                raise ValueError(f"the issuer has no key with id {root_key_id}")
            return key_by_id_dict[root_key_id]

        return get_key


async def _get_json(client, url):
    response = await client.get(url)
    response.raise_for_status()
    return response.json()


def _get_public_key(jwk_dict):
    x = jwk_dict["x"]
    return PublicKey.from_bytes(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)),
                                Algorithm.Ed25519)


def login_from_env():
    """Return a GatewayLogin configured by the environment.

    `AD_GATEWAY_URL` (`http://<gateway>/<server>/mcp`), `AD_OAUTH_CLIENT_ID`
    and optionally `AD_OAUTH_REDIRECT_URI`.
    """
    return GatewayLogin(os.environ["AD_GATEWAY_URL"], os.environ["AD_OAUTH_CLIENT_ID"],
                        os.environ.get("AD_OAUTH_REDIRECT_URI", DEFAULT_REDIRECT_URI))
