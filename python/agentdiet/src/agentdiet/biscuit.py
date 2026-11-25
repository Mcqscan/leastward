"""Biscuit tokens, keys and Datalog statements, on the biscuit-auth crate.

Intention:
    The Biscuit types of the core library under biscuit-python's names, so
    callers build, attenuate, read and authorize tokens by hand the way
    they did with `biscuit_auth`: only the import changes.

Implementation details:
    - one class per biscuit-rust type, wrapped in the native module
      `agentdiet._core`, with biscuit-python's method names and
      signatures; only the methods this repository calls.
    - `Biscuit.from_bytes(data, root)` and `from_base64` take a `PublicKey`
      or a callable from the root key id (int or None) to a `PublicKey`.
    - `UnverifiedBiscuit` reads, attenuates and serializes a token without
      its root key; `verify(root)` checks the root signature.
    - `AuthorizationError` keeps biscuit-auth's error, so the profile's
      operations (`tool_schema.get_failed_check_list`,
      `resource_server.get_denial_reason`) read its failed checks as
      data. Its text is biscuit-auth's error text.
    - keys keep their text forms: `PublicKey("ed25519/<hex>")`,
      `PrivateKey("ed25519-private/<hex>")`; malformed text raises
      `ValueError`.

Usage tips:
    from agentdiet.biscuit import BiscuitBuilder, KeyPair

    key_pair = KeyPair()
    token = BiscuitBuilder('user({u});', {"u": "alice"}).build(key_pair.private_key)
    token = Biscuit.from_base64(token.to_base64(), key_pair.public_key)
"""

from agentdiet._core import (
    Algorithm,
    AuthorizationError,
    Authorizer,
    AuthorizerBuilder,
    AuthorizerLimits,
    Biscuit,
    BiscuitBlockError,
    BiscuitBuilder,
    BiscuitBuildError,
    BiscuitSerializationError,
    BiscuitValidationError,
    BlockBuilder,
    Check,
    DataLogError,
    Fact,
    KeyPair,
    Policy,
    PrivateKey,
    PublicKey,
    Rule,
    UnverifiedBiscuit,
)

__all__ = [
    "Algorithm",
    "AuthorizationError",
    "Authorizer",
    "AuthorizerBuilder",
    "AuthorizerLimits",
    "Biscuit",
    "BiscuitBlockError",
    "BiscuitBuildError",
    "BiscuitBuilder",
    "BiscuitSerializationError",
    "BiscuitValidationError",
    "BlockBuilder",
    "Check",
    "DataLogError",
    "Fact",
    "KeyPair",
    "Policy",
    "PrivateKey",
    "PublicKey",
    "Rule",
    "UnverifiedBiscuit",
]
