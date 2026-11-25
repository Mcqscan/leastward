"""
Intention:
    Fixtures for the live tests of the ADK (Agent Development Kit) agents
    (`test_agents_live.py`): they run the real agents, with a real Gemini
    model, against the running AgentDiet demo (`../../../demo`), and
    check that every sub-agent gets a token narrowed (attenuated) from the
    root token, as due.

Implementation details:
    - `.env` of the recipe (`google_adk/.env`) is loaded here, as the `adk`
      CLI would: `GOOGLE_API_KEY`, `AD_GATEWAY_URL`, `AD_OAUTH_CLIENT_ID`,
      optionally `AD_OAUTH_REDIRECT_URI`. Shell variables take precedence.
    - the `demo` fixture skips the live tests unless the key is set and the
      gateway answers. It points `XDG_CACHE_HOME` to a temporary folder, so
      the agents' token cache (`gateway_login.py`) never touches the user's.
    - `Demo.get_token_response` replaces the browser: it runs the
      authorization code flow with PKCE (Proof Key for Code Exchange) as the
      demo smoke test does (`demo/scripts/smoke_test.py`): Keycloak's
      login form, then the consent API with the given policies. Installing
      the response in an agent's token storage makes the agent use it
      without opening a browser.
    - `Demo` also calls the gateway directly with any token (MCP revision
      2026-07-28), to see what a token lists and allows, and to set up and
      clean up notes.
    - tokens are parsed with the issuer's public keys from its JWKS
      (`GatewayLogin.get_issuer_key_provider`).

Usage tips:
    # with the demo running (docker compose -f demo/compose.yaml up -d)
    uv run pytest -m live -v
"""

import asyncio
import base64
import hashlib
import html
import json
import os
import re
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
import pytest
from agentdiet import compression
from agentdiet.biscuit import Biscuit
from dotenv import load_dotenv

load_dotenv(Path(__file__).parents[1] / ".env")

PROTOCOL_VERSION = "2026-07-28"
DEFAULT_REDIRECT_URI = "http://127.0.0.1:8765/callback"
TOKEN_LIFETIME_SECONDS = 600
_MAX_REDIRECT_COUNT = 10


class Demo:
    """The running demo, seen from a test: tokens and direct gateway calls."""

    def __init__(self, gateway_url, client_id, redirect_uri):
        from agentdiet_adk.gateway_login import GatewayLogin

        self.gateway_url = gateway_url
        self.client_id = client_id
        self.redirect_uri = redirect_uri
        self.client = httpx2.Client(follow_redirects=False, timeout=30)
        login = GatewayLogin(gateway_url, client_id, redirect_uri)
        self.key_provider = asyncio.run(login.get_issuer_key_provider())
        parts = urlsplit(gateway_url)
        metadata_dict = self.client.get(f"{parts.scheme}://{parts.netloc}"
                                        f"/.well-known/oauth-protected-resource{parts.path}"
                                        ).json()
        self.issuer_url = metadata_dict["authorization_servers"][0]

    def get_token_response(self, policy_list, user="alice", password=None):
        """Sign in and approve `policy_list` (tool names or policy dicts); return /token's JSON."""
        code_verifier = secrets.token_urlsafe(48)
        digest = hashlib.sha256(code_verifier.encode()).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        self.client.cookies.clear()
        response, _url = self._follow_redirects(f"{self.issuer_url}/authorize?" + urlencode({
            "response_type": "code", "client_id": self.client_id,
            "redirect_uri": self.redirect_uri, "state": "live-test",
            "code_challenge": code_challenge, "code_challenge_method": "S256",
            "resource": self.gateway_url}))
        match = re.search(r'action="([^"]+)"', response.text)
        assert match, "authorize does not lead to the Keycloak login form"
        # browsers send Secure cookies to http://localhost; http.cookiejar does not
        for cookie in self.client.cookies.jar:
            cookie.secure = False
        response = self.client.post(html.unescape(match.group(1)),
                                    data={"username": user, "password": password or user})
        _response, url = self._follow_redirects(response.headers["location"],
                                                stop_prefix=f"{self.issuer_url}/consent")
        request_id = parse_qs(urlsplit(url).query)["request"][0]

        api_url = f"{self.issuer_url}/consent/api/requests/{request_id}"
        detail_dict = self.client.get(api_url).json()
        # the server's name, as the issuer grants tools under it
        server_name = detail_dict["server"]
        policy_list = [{"server": server_name, "tool": policy, "constraints": []}
                       if isinstance(policy, str) else {"server": server_name, **policy}
                       for policy in policy_list]
        response = self.client.post(f"{api_url}/approve",
                                    json={"policies": policy_list,
                                          "lifetime_seconds": TOKEN_LIFETIME_SECONDS},
                                    headers={"Origin": self.issuer_url,
                                             "X-CSRF-Token": detail_dict["csrf_token"]})
        assert response.status_code == 200, f"approval refused: {response.text}"
        code = parse_qs(urlsplit(response.json()["redirect_uri"]).query)["code"][0]

        response = self.client.post(f"{self.issuer_url}/token", data={
            "grant_type": "authorization_code", "client_id": self.client_id, "code": code,
            "code_verifier": code_verifier, "redirect_uri": self.redirect_uri,
            "resource": self.gateway_url})
        assert response.status_code == 200, f"token refused: {response.text}"
        return response.json()

    def install_token(self, login, token_response):
        """Store `token_response` as the token of an agent's GatewayLogin."""
        from mcp.shared.auth import OAuthToken

        asyncio.run(login.storage.set_tokens(OAuthToken.model_validate(token_response)))

    def parse(self, token_text):
        """Return the token (either text form), verified with the issuer's keys."""
        return Biscuit.from_bytes(compression.decompress_token(token_text), self.key_provider)

    def call(self, token_b64, method, params_dict):
        """Send one MCP request to the gateway; return the JSON-RPC message."""
        body_dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {
            **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                     "io.modelcontextprotocol/clientCapabilities": {}}}}
        header_dict = {"Authorization": f"Bearer {token_b64}",
                       "Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
        if "name" in params_dict:
            header_dict["Mcp-Name"] = params_dict["name"]
        response = self.client.post(self.gateway_url, json=body_dict, headers=header_dict)
        text = response.text
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            text = [line[len("data:"):] for line in text.splitlines()
                    if line.startswith("data:")][-1]
        return json.loads(text)

    def call_tool(self, token_b64, tool_name, argument_dict):
        """Call a tool through the gateway; return the JSON-RPC message."""
        return self.call(token_b64, "tools/call",
                         {"name": tool_name, "arguments": argument_dict})

    def list_tool_names(self, token_b64):
        """Return the sorted names of the tools the gateway lists for a token."""
        message = self.call(token_b64, "tools/list", {})
        return sorted(tool_dict["name"] for tool_dict in message["result"]["tools"])

    def call_tool_result(self, token_b64, tool_name, argument_dict):
        """Call a tool through the gateway; return its result as JSON data."""
        result = self.call_tool(token_b64, tool_name, argument_dict)["result"]
        assert not result.get("isError"), f"{tool_name} failed: {result}"
        # lists come wrapped in structuredContent; dicts only as text
        if "structuredContent" in result:
            return result["structuredContent"]["result"]
        return json.loads(result["content"][0]["text"])

    def list_notes(self, token_b64):
        """Return the notes (id and title) through the gateway."""
        return self.call_tool_result(token_b64, "notes_list", {})

    def _follow_redirects(self, url, stop_prefix=None):
        for _ in range(_MAX_REDIRECT_COUNT):
            if stop_prefix is not None and url.startswith(stop_prefix):
                return None, url
            response = self.client.get(url)
            if response.status_code not in (301, 302, 303, 307, 308):
                return response, url
            url = response.headers["location"]
        raise AssertionError(f"too many redirects, last at {url}")


@pytest.fixture(scope="session")
def demo(tmp_path_factory):
    """The running demo; skips the test when it or the Gemini key is missing."""
    gateway_url = os.environ.get("AD_GATEWAY_URL")
    client_id = os.environ.get("AD_OAUTH_CLIENT_ID")
    if not (os.environ.get("GOOGLE_API_KEY") and gateway_url and client_id):
        pytest.skip("GOOGLE_API_KEY, AD_GATEWAY_URL and AD_OAUTH_CLIENT_ID must be set (.env)")
    try:
        httpx2.post(gateway_url, json={}, timeout=5)
    except httpx2.HTTPError as error:
        pytest.skip(f"the demo gateway does not answer at {gateway_url}: {error}")
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("cache")))
        yield Demo(gateway_url, client_id,
                   os.environ.get("AD_OAUTH_REDIRECT_URI", DEFAULT_REDIRECT_URI))
