"""
Intention:
    Shared pytest fixtures for the issuer tests: a valid configuration
    written to a temporary directory (signing key file, inline tools file),
    the tool schemas of that file, a fake identity provider (IdP), the
    issuer app wired to it, and helpers that play an MCP client through the
    authorization flow.

Implementation details:
    - the configuration has one active signing key (root key id 1) read from
      `issuer-1.key`, the gateway public base URL `GATEWAY_PUBLIC_BASE_URL`
      without an internal URL (tools come from the tools file only), a
      session secret in `AD_ISSUER_TEST_SESSION_SECRET`, an IdP whose client
      secret is in `AD_ISSUER_TEST_IDP_SECRET`, and one public client
      `inspector` with a loopback redirect URI.
    - `fake_idp` (see `tests/fake_idp.py`) runs once per session on a free
      local port; its behaviour attributes are reset before each test.
      `issuer` builds the app with the IdP pointed at it and runs it in a
      Starlette `TestClient` with base URL `ISSUER_URL` (https, so the
      `Secure` session cookie is sent back).
    - `start_authorization` sends `/authorize` like an MCP client (PKCE S256,
      `resource`, `state`); `log_in` follows the redirects through `/login`,
      the IdP and `/login/callback`, and returns the pending request id from
      the final `/consent?request=<id>` redirect.
    - the tools file describes server `orders` with `query_orders(customer,
      amount)` and `refund_order(order_id, amount)`.
    - `config_dict` returns paths relative to the config file, as an
      operator would write them; `write_config` writes it next to the key
      and tools files and returns its path.
    - `verify` returns a verified token with the root key id it named:
      biscuit-python 0.4.0 exposes the id only to the key provider.

Usage tips:
    def test_x(config_dict, write_config):
        config = load_config(write_config(config_dict))
"""

import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from biscuit_auth import Biscuit, KeyPair
from fake_idp import FakeIdp, ServerThread
from starlette.testclient import TestClient

from agentdiet_issuer.app import create_app
from agentdiet_issuer.config_loader import load_config

GATEWAY_PUBLIC_BASE_URL = "https://gateway.example"
ISSUER_URL = "https://issuer.example"
RESOURCE_URI = f"{GATEWAY_PUBLIC_BASE_URL}/orders/mcp"
REDIRECT_URI = "http://127.0.0.1:6274/oauth/callback"
IDP_CLIENT_ID = "ad-issuer"
IDP_SECRET = "idp-secret"
SESSION_SECRET = "s" * 32

QUERY_SCHEMA = {
    "type": "object",
    "properties": {"customer": {"type": "string"}, "amount": {"type": "number"}},
    "required": ["customer"],
}
REFUND_SCHEMA = {
    "type": "object",
    "properties": {"order_id": {"type": "string"}, "amount": {"type": "number"}},
    "required": ["order_id", "amount"],
}
TOOLS_FILE_DICT = {
    "orders": {"tools": [
        {"name": "query_orders", "description": "Query orders.", "inputSchema": QUERY_SCHEMA},
        {"name": "refund_order", "description": "Refund an order.",
         "inputSchema": REFUND_SCHEMA},
    ]},
}
SCHEMA_BY_TOOL_DICT = {("orders", "query_orders"): QUERY_SCHEMA,
                       ("orders", "refund_order"): REFUND_SCHEMA}


def verify(token_b64, key_pair):
    """Verify a base64 token; return it with the root key id it named."""
    root_key_id_list = []

    def get_public_key(root_key_id):
        root_key_id_list.append(root_key_id)
        return key_pair.public_key

    return Biscuit.from_base64(token_b64, get_public_key), root_key_id_list[-1]


@pytest.fixture(scope="session")
def signing_key_pair():
    return KeyPair()


@pytest.fixture
def config_dict(tmp_path, signing_key_pair, monkeypatch):
    monkeypatch.setenv("AD_ISSUER_TEST_IDP_SECRET", IDP_SECRET)
    monkeypatch.setenv("AD_ISSUER_TEST_SESSION_SECRET", SESSION_SECRET)
    (tmp_path / "issuer-1.key").write_text(repr(signing_key_pair.private_key) + "\n")
    (tmp_path / "tools.json").write_text(json.dumps(TOOLS_FILE_DICT))
    return {
        "public_url": ISSUER_URL,
        "signing_keys": [{"root_key_id": 1, "private_key_file": "issuer-1.key",
                          "active": True}],
        "gateway": {"public_base_url": GATEWAY_PUBLIC_BASE_URL},
        "tools_file": "tools.json",
        "max_lifetime_seconds": 3600,
        "session_secret_env": "AD_ISSUER_TEST_SESSION_SECRET",
        "idp": {"issuer": "https://idp.example/realms/test", "client_id": IDP_CLIENT_ID,
                "client_secret_env": "AD_ISSUER_TEST_IDP_SECRET"},
        "clients": [{"client_id": "inspector", "name": "MCP Inspector",
                     "redirect_uris": [REDIRECT_URI]}],
    }


@pytest.fixture
def write_config(tmp_path):
    """Return a writer of a config file, returning its path."""
    def write(data_dict):
        path = tmp_path / "issuer.json"
        path.write_text(json.dumps(data_dict))
        return path
    return write


@pytest.fixture(scope="session")
def fake_idp_server():
    idp = FakeIdp(IDP_CLIENT_ID, IDP_SECRET)
    server_thread = ServerThread(idp.app)
    server_thread.start()
    idp.issuer = server_thread.base_url
    yield idp
    server_thread.stop()


@pytest.fixture
def fake_idp(fake_idp_server):
    """The fake IdP, with its behaviour reset."""
    fake_idp_server.user = "alice"
    fake_idp_server.group_list = []
    fake_idp_server.deny = False
    fake_idp_server.nonce_override = None
    return fake_idp_server


@pytest.fixture
def issuer(config_dict, write_config, fake_idp):
    """The issuer app, pointed at the fake IdP, in a TestClient."""
    config_dict["idp"]["issuer"] = fake_idp.issuer
    with TestClient(create_app(load_config(write_config(config_dict))),
                    base_url=ISSUER_URL) as client:
        yield client


def make_pkce_pair():
    """Return (code_verifier, S256 code_challenge)."""
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return code_verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def start_authorization(client, pkce_challenge, **override_dict):
    """Send /authorize like an MCP client; None values drop a parameter."""
    param_dict = {"response_type": "code", "client_id": "inspector",
                  "redirect_uri": REDIRECT_URI, "state": "client-state",
                  "code_challenge": pkce_challenge, "code_challenge_method": "S256",
                  "resource": RESOURCE_URI}
    param_dict.update(override_dict)
    param_dict = {name: value for name, value in param_dict.items() if value is not None}
    return client.get("/authorize", params=param_dict, follow_redirects=False)


def log_in(client, authorize_response):
    """Follow /login, the fake IdP and the callback; return the request id."""
    response = client.get(authorize_response.headers["location"], follow_redirects=False)
    if not response.headers["location"].startswith(f"{ISSUER_URL}/consent"):
        idp_response = httpx.get(response.headers["location"], follow_redirects=False)
        response = client.get(idp_response.headers["location"], follow_redirects=False)
    location = response.headers["location"]
    assert location.startswith(f"{ISSUER_URL}/consent?request="), location
    return parse_qs(urlsplit(location).query)["request"][0]


def get_query_dict(location):
    """Return the single-valued query parameters of a redirect location."""
    return {name: value_list[0] for name, value_list in parse_qs(urlsplit(location).query).items()}
