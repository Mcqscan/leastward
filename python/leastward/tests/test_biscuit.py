"""Tests of the Biscuit types of `leastward.biscuit` on biscuit-auth 7.

Keys of every algorithm biscuit-auth accepts read from bytes and from their
text forms and verify the tokens they sign, and a token's revocation ids
hold one id per block, without Biscuit's alternate ids of ECDSA signatures.

Usage tips:
    uv run pytest tests/test_biscuit.py -v
"""

import secrets

import pytest
from leastward.biscuit import (
    Algorithm,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
    PrivateKey,
    PublicKey,
)

# algorithm, prefix of the text forms, length of a private key in bytes
ALGORITHM_LIST = [
    (Algorithm.Ed25519, "ed25519", 32),
    (Algorithm.Secp256r1, "secp256r1", 32),
    (Algorithm.Secp384r1, "secp384r1", 48),
]


def get_private_key(algorithm, length):
    return PrivateKey.from_bytes(secrets.token_bytes(length), algorithm)


@pytest.mark.parametrize(("algorithm", "prefix", "length"), ALGORITHM_LIST)
def test_keys_from_bytes_and_text(algorithm, prefix, length):
    private_key = get_private_key(algorithm, length)
    assert str(private_key).startswith(f"{prefix}-private/")
    assert PrivateKey(str(private_key)).to_bytes() == private_key.to_bytes()

    public_key = KeyPair.from_private_key(private_key).public_key
    assert str(public_key).startswith(f"{prefix}/")
    assert PublicKey(str(public_key)).to_bytes() == public_key.to_bytes()
    from_bytes = PublicKey.from_bytes(public_key.to_bytes(), algorithm)
    assert str(from_bytes) == str(public_key)

    token = BiscuitBuilder("x(1);").build(private_key)
    Biscuit.from_base64(token.to_base64(), from_bytes)


@pytest.mark.parametrize(("algorithm", "prefix", "length"), ALGORITHM_LIST[1:])
def test_one_revocation_id_per_block(algorithm, prefix, length):
    token = BiscuitBuilder("x(1);").build(get_private_key(algorithm, length))
    token = token.append(BlockBuilder("check if x(1);"))
    assert token.block_count() == 2
    assert len(set(token.revocation_ids)) == 2
