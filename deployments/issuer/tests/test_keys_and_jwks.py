"""
Intention:
    Tests for the published signing keys: `GET /jwks.json` lists every
    configured key as an Ed25519 OKP JWK (RFC 8037) with `kid` = root key id,
    the active key and the retired ones alike, and a verifier can rebuild
    the Biscuit public key from it.

Implementation details:
    - the app runs in a Starlette `TestClient`; the second key comes from an
      environment variable.

Usage tips:
    uv run pytest tests/test_keys_and_jwks.py -v
"""

import base64

from agentdiet.biscuit import Algorithm, KeyPair, PublicKey
from agentdiet_issuer.app import create_app
from agentdiet_issuer.config_loader import load_config
from starlette.testclient import TestClient


def test_jwks_lists_every_key(config_dict, write_config, signing_key_pair, monkeypatch):
    retired_key_pair = KeyPair()
    monkeypatch.setenv("AD_ISSUER_TEST_KEY_0", repr(retired_key_pair.private_key))
    config_dict["signing_keys"].append({"root_key_id": 0,
                                        "private_key_env": "AD_ISSUER_TEST_KEY_0"})
    with TestClient(create_app(load_config(write_config(config_dict)))) as client:
        response = client.get("/jwks.json")
    assert response.status_code == 200
    jwk_by_kid_dict = {jwk["kid"]: jwk for jwk in response.json()["keys"]}
    assert set(jwk_by_kid_dict) == {"1", "0"}
    for kid, key_pair in (("1", signing_key_pair), ("0", retired_key_pair)):
        jwk = jwk_by_kid_dict[kid]
        assert {key: jwk[key] for key in ("kty", "crv", "use")} == {
            "kty": "OKP", "crv": "Ed25519", "use": "sig"}
        assert "d" not in jwk
        raw_key = base64.urlsafe_b64decode(jwk["x"] + "=" * (-len(jwk["x"]) % 4))
        assert repr(PublicKey.from_bytes(raw_key, Algorithm.Ed25519)) == repr(
            key_pair.public_key)
