"""
Intention:
    Tests for `leastward.sessions.sessions.get_session_key`: the same token
    (also decoded again) has the same key, an attenuated token and a token
    issued separately with the same rights have other keys.

Implementation details:
    - tokens are raw Datalog signed with a throwaway `KeyPair()`.

Usage tips:
    uv run pytest tests/test_sessions.py
"""

import pytest
from leastward.biscuit import Biscuit, BiscuitBuilder, BlockBuilder, KeyPair
from leastward.sessions import sessions


@pytest.fixture
def key_pair():
    return KeyPair()


@pytest.fixture
def token(key_pair):
    return BiscuitBuilder('right("orders", "query_orders"); user("alice");').build(
        key_pair.private_key)


def test_same_token_has_same_key(token, key_pair):
    decoded = Biscuit.from_base64(token.to_base64(), key_pair.public_key)
    assert sessions.get_session_key(decoded) == sessions.get_session_key(token)


def test_key_is_hashable(token):
    assert {sessions.get_session_key(token): "session"}


def test_attenuated_token_has_its_own_key(token):
    attenuated = token.append(BlockBuilder('check if mcp:tool("query_orders");'))
    key = sessions.get_session_key(attenuated)
    assert key != sessions.get_session_key(token)
    # one id per block, the parent's first
    assert key[0] == sessions.get_session_key(token)[0]
    assert len(key) == 2


def test_token_issued_again_has_its_own_key(token, key_pair):
    again = BiscuitBuilder('right("orders", "query_orders"); user("alice");').build(
        key_pair.private_key)
    assert sessions.get_session_key(again) != sessions.get_session_key(token)
