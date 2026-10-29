"""
Intention:
    Shared pytest fixtures for the issuer tests: a valid configuration
    written to a temporary directory (signing key file, inline tools file),
    and the tool schemas of that file.

Implementation details:
    - the configuration has one active signing key (root key id 1) read from
      `issuer-1.key`, the gateway public base URL `GATEWAY_PUBLIC_BASE_URL`
      without an internal URL (tools come from the tools file only), an IdP
      whose client secret is in `AD_ISSUER_TEST_IDP_SECRET`, and one public
      client `inspector`.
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

import json

import pytest
from biscuit_auth import Biscuit, KeyPair

GATEWAY_PUBLIC_BASE_URL = "https://gateway.example"
IDP_SECRET = "idp-secret"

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
    (tmp_path / "issuer-1.key").write_text(repr(signing_key_pair.private_key) + "\n")
    (tmp_path / "tools.json").write_text(json.dumps(TOOLS_FILE_DICT))
    return {
        "public_url": "https://issuer.example",
        "signing_keys": [{"root_key_id": 1, "private_key_file": "issuer-1.key",
                          "active": True}],
        "gateway": {"public_base_url": GATEWAY_PUBLIC_BASE_URL},
        "tools_file": "tools.json",
        "max_lifetime_seconds": 3600,
        "idp": {"issuer": "https://idp.example/realms/test", "client_id": "ad-issuer",
                "client_secret_env": "AD_ISSUER_TEST_IDP_SECRET"},
        "clients": [{"client_id": "inspector", "name": "MCP Inspector",
                     "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"]}],
    }


@pytest.fixture
def write_config(tmp_path):
    """Return a writer of a config file, returning its path."""
    def write(data_dict):
        path = tmp_path / "issuer.json"
        path.write_text(json.dumps(data_dict))
        return path
    return write
