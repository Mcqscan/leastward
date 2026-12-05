"""Issuer signing keys and their JSON Web Key Set (JWKS).

Loads the issuer's Biscuit signing keys and publishes their public halves, so
the gateway operator and agent harnesses can fetch the key that verifies issued
tokens.

Implementation details:
    - each signing key has a `root_key_id` (u32, written in every token it
      signs, so verifiers pick the matching public key) and a private key
      read from a file or an environment variable, as `ed25519-private/<hex>`.
      Exactly one key is active: it signs new tokens. The others stay
      published, so tokens they signed keep verifying during a rotation.
    - only Ed25519 keys are accepted: the JWKS uses OKP keys (RFC 8037,
      `_get_jwk_dict`).
    - `SigningKey` keeps the private key out of `repr`.

Usage tips:
    signing_key = load_signing_key(1, path=Path("issuer-1.key"), env_name=None,
                                   is_active=True, where="issuer.json")
    get_jwks_dict([signing_key])   # {"keys": [{"kty": "OKP", ...}]}

    # create a key file (keep it out of git)
    uv run python -c "from leastward.biscuit import KeyPair; print(repr(KeyPair().private_key))" \\
        > issuer-1.key && chmod 600 issuer-1.key
"""

import base64
import os
from dataclasses import dataclass, field

from leastward.biscuit import KeyPair, PrivateKey, PublicKey

_ED25519_PRIVATE_PREFIX = "ed25519-private/"


class SigningKeyError(ValueError):
    """A signing key is configured but cannot be loaded.

    Its messages never include key material.
    """


@dataclass(frozen=True)
class SigningKey:
    """A Biscuit root key pair of the issuer, with its root key id."""

    root_key_id: int
    private_key: PrivateKey = field(repr=False)
    public_key: PublicKey
    is_active: bool


def load_signing_key(root_key_id, path, env_name, is_active, where):
    """Read one private key from a file or an environment variable.

    Args:
        root_key_id (int): Root key id of the key, already validated.
        path (Path | None): File holding `ed25519-private/<hex>`.
        env_name (str | None): Environment variable holding the same; used
            when `path` is None.
        is_active (bool): Whether the key signs new tokens.
        where (str): Location of the key's configuration, for messages.

    Returns:
        SigningKey: The loaded key pair.

    Raises:
        SigningKeyError: The file or variable cannot be read, or does not
            hold an Ed25519 private key.
    """
    if path is not None:
        try:
            text = path.read_text(encoding="utf-8")
        # OSError: unreadable file; ValueError: non-UTF-8 content
        except (OSError, ValueError) as error:
            raise SigningKeyError(f"{where}: cannot read private key from {path}: "
                                  f"{type(error).__name__}") from None
        source = str(path)
    else:
        text = os.environ.get(env_name)
        if not text:
            raise SigningKeyError(f"{where}: environment variable {env_name} is not set")
        source = env_name
    text = text.strip()
    if not text.startswith(_ED25519_PRIVATE_PREFIX):
        raise SigningKeyError(f"{where}: {source} must hold an Ed25519 private key "
                              f"({_ED25519_PRIVATE_PREFIX}<hex>)")
    try:
        private_key = PrivateKey(text)
    # the message never includes the key
    except ValueError:
        raise SigningKeyError(f"{where}: {source} holds an invalid private key") from None
    public_key = KeyPair.from_private_key(private_key).public_key
    return SigningKey(root_key_id, private_key, public_key, is_active)


def get_jwks_dict(signing_key_list):
    """Return the JWKS of the public halves of signing_key_list."""
    return {"keys": [_get_jwk_dict(signing_key) for signing_key in signing_key_list]}


def _get_jwk_dict(signing_key):
    """Return the OKP JWK (RFC 8037) of one signing key's public key.

    `{"kty": "OKP", "crv": "Ed25519", "x": <base64url public key>, "kid":
    "<root_key_id>", "use": "sig"}`. No `alg`: the keys sign Biscuit
    tokens, not JOSE objects.
    """
    x = base64.urlsafe_b64encode(signing_key.public_key.to_bytes()).rstrip(b"=").decode()
    return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": str(signing_key.root_key_id),
            "use": "sig"}
