"""Unit tests for `leastward.resource_server.token_cache` and its use in verification.

Implementation details:
    - throwaway `KeyPair()`s sign the tokens: `issuer` (root key id 1,
      trusted for `orders` and `billing`) and `other` (root key id 2,
      trusted for `billing`).
    - a hit is told from a verification by counting the calls of the core's
      verification (`_core.rs_verify_token`, replaced by a counting
      wrapper).
    - `TokenCache` itself is also tested on plain values: it stores what it
      is given.

Usage tips:
    uv run pytest tests/test_token_cache.py
"""

import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from leastward import _core, compression
from leastward.biscuit import Biscuit, BlockBuilder, KeyPair
from leastward.caveats import caveats as cv
from leastward.resource_server import resource_server as rs
from leastward.resource_server.token_cache import DEFAULT_TOKEN_CACHE_SIZE, TokenCache

RESOURCE_URI = "https://mcp.example/orders/mcp"
QUERY_SCHEMA = {"type": "object", "properties": {"amount": {"type": "number"}}}
SCHEMA_BY_TOOL_DICT = {("orders", "query_orders"): QUERY_SCHEMA}
QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders",
                             constraints=[cv.AtMost(path=["amount"], max=100, required=False)])
NOW = datetime(2030, 1, 1, tzinfo=UTC)


@pytest.fixture(scope="module")
def issuer_key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def other_key_pair():
    return KeyPair()


@pytest.fixture
def issuer_by_key_id_dict(issuer_key_pair, other_key_pair):
    return {
        1: rs.TrustedIssuer("issuer", 1, issuer_key_pair.public_key,
                            frozenset({"orders", "billing"})),
        2: rs.TrustedIssuer("other", 2, other_key_pair.public_key, frozenset({"billing"})),
    }


@pytest.fixture
def make_token(issuer_key_pair):
    """Return a builder of base64 tokens granting `query_orders`."""
    def make(expires_at=None, key_pair=None, root_key_id=1, tool_policy_list=None):
        builder = cv.compile_grant_block(tool_policy_list or [QUERY_POLICY],
                                         SCHEMA_BY_TOOL_DICT, expires_at=expires_at)
        builder.set_root_key_id(root_key_id)
        return builder.build((key_pair or issuer_key_pair).private_key).to_base64()
    return make


@pytest.fixture
def verification_list(monkeypatch):
    """Record every call of the core's verification."""
    call_list = []
    verify = _core.rs_verify_token

    def counting(*argument_list):
        call_list.append(argument_list)
        return verify(*argument_list)

    monkeypatch.setattr(_core, "rs_verify_token", counting)
    return call_list


def test_second_verification_is_a_hit(make_token, issuer_by_key_id_dict, verification_list):
    cache = TokenCache()
    token_b64 = make_token()

    token, issuer = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
    found, found_issuer = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                                          cache=cache)

    assert len(verification_list) == 1
    assert found is token
    assert found_issuer is issuer
    assert len(cache) == 1
    assert cache.size == len(Biscuit.from_base64(token_b64, issuer.public_key).to_bytes())


def test_key_is_the_digest_of_the_text(make_token, issuer_by_key_id_dict):
    cache = TokenCache()
    token_b64 = make_token()

    rs.verify_token(f" {token_b64} ", issuer_by_key_id_dict, "orders", RESOURCE_URI,
                    cache=cache)

    key = (hashlib.sha256(token_b64.encode()).digest(), "orders", RESOURCE_URI, None)
    assert cache.get(key, issuer_by_key_id_dict, 0) is not None


def test_block_limit_is_part_of_the_key(make_token, issuer_by_key_id_dict, issuer_key_pair):
    # a token verified under one limit is not a hit under a lower one
    cache = TokenCache()
    token = Biscuit.from_base64(make_token(), issuer_key_pair.public_key)
    token_b64 = token.append(BlockBuilder("")).to_base64()
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)

    with pytest.raises(rs.TokenError, match="too costly"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache, max_blocks=1)


def test_hit_token_authorizes_calls(make_token, issuer_by_key_id_dict):
    cache = TokenCache()
    token_b64 = make_token()
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
    token, _ = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)

    allowed = rs.decide_call(token, "orders", "query_orders", {"amount": 5}, QUERY_SCHEMA,
                             RESOURCE_URI)
    denied = rs.decide_call(token, "orders", "query_orders", {"amount": 500}, QUERY_SCHEMA,
                            RESOURCE_URI)

    assert allowed.is_allowed
    assert denied.cause == rs.CHECKS


def test_verify_authorization_uses_the_cache(make_token, issuer_by_key_id_dict,
                                             verification_list):
    cache = TokenCache()
    token_b64 = make_token()

    rs.verify_authorization([f"Bearer {token_b64}"], issuer_by_key_id_dict, "orders",
                            cache=cache)
    rs.verify_authorization([f"bearer  {token_b64} "], issuer_by_key_id_dict, "orders",
                            cache=cache)
    rs.verify_token(f" {token_b64}\n", issuer_by_key_id_dict, "orders", cache=cache)

    assert len(verification_list) == 1


def test_header_errors_are_unchanged(issuer_by_key_id_dict):
    cache = TokenCache()

    with pytest.raises(rs.MissingTokenError):
        rs.verify_authorization([], issuer_by_key_id_dict, "orders", cache=cache)
    with pytest.raises(rs.TokenError, match="expected a Bearer token"):
        rs.verify_authorization(["Basic abc"], issuer_by_key_id_dict, "orders", cache=cache)


def test_other_server_or_resource_misses(make_token, issuer_by_key_id_dict,
                                         verification_list):
    cache = TokenCache()
    token_b64 = make_token()

    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
    rs.verify_token(token_b64, issuer_by_key_id_dict, "billing", cache=cache)
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", RESOURCE_URI, cache=cache)
    rs.verify_token(token_b64, issuer_by_key_id_dict, None, cache=cache)

    assert len(verification_list) == 4
    assert len(cache) == 4


def test_plain_and_compressed_forms_are_two_entries(make_token, issuer_key_pair,
                                                    issuer_by_key_id_dict, verification_list):
    cache = TokenCache()
    token_b64 = make_token()
    compressed = compression.compress_token(Biscuit.from_base64(token_b64,
                                                                issuer_key_pair.public_key))

    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
    rs.verify_token(compressed, issuer_by_key_id_dict, "orders", cache=cache)

    assert len(verification_list) == 2
    # both sizes are the decompressed one
    assert cache.size == 2 * len(Biscuit.from_base64(token_b64,
                                                     issuer_key_pair.public_key).to_bytes())


def test_expired_hit_raises_as_without_cache(make_token, issuer_by_key_id_dict,
                                             verification_list):
    cache = TokenCache()
    token_b64 = make_token(expires_at=NOW + timedelta(minutes=10))
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", now=NOW, cache=cache)

    # within the expiry: a hit, at its last second included
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                    now=NOW + timedelta(minutes=10), cache=cache)
    assert len(verification_list) == 1

    later = NOW + timedelta(minutes=10, seconds=1)
    with pytest.raises(rs.TokenError) as cached_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", now=later, cache=cache)
    with pytest.raises(rs.TokenError) as plain_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", now=later)

    assert len(cache) == 0
    assert cached_info.value.rejection_class == plain_info.value.rejection_class == rs.EXPIRED
    assert str(cached_info.value) == str(plain_info.value)
    assert cached_info.value.issuer.name == "issuer"
    assert cached_info.value.token is not None


def test_earliest_expiry_of_the_blocks_counts(make_token, issuer_key_pair,
                                              issuer_by_key_id_dict):
    cache = TokenCache()
    token = Biscuit.from_base64(make_token(expires_at=NOW + timedelta(hours=1)),
                                issuer_key_pair.public_key)
    token_b64 = token.append(cv.compile_caveat_block(
        [QUERY_POLICY], SCHEMA_BY_TOOL_DICT, expires_at=NOW + timedelta(minutes=1))).to_base64()
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", now=NOW, cache=cache)

    with pytest.raises(rs.TokenError) as error_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                        now=NOW + timedelta(minutes=2), cache=cache)

    assert error_info.value.rejection_class == rs.EXPIRED


def test_token_without_expiry_stays(make_token, issuer_by_key_id_dict, verification_list):
    cache = TokenCache()
    token_b64 = make_token()

    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", now=NOW, cache=cache)
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                    now=NOW + timedelta(days=3650), cache=cache)

    assert len(verification_list) == 1


def test_naive_now_is_refused(make_token, issuer_by_key_id_dict):
    with pytest.raises(ValueError, match="aware"):
        rs.verify_token(make_token(), issuer_by_key_id_dict, "orders",
                        now=datetime(2030, 1, 1), cache=TokenCache())  # noqa: DTZ001


def test_rejected_token_is_not_stored(make_token, other_key_pair, issuer_by_key_id_dict,
                                      verification_list):
    cache = TokenCache()
    # `other` is not trusted for `orders`
    token_b64 = make_token(key_pair=other_key_pair, root_key_id=2)

    for _ in range(2):
        with pytest.raises(rs.TokenError) as error_info:
            rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)
        assert error_info.value.rejection_class == rs.UNTRUSTED_ISSUER

    assert len(verification_list) == 2
    assert len(cache) == 0


def test_other_issuers_empty_the_cache(make_token, other_key_pair, issuer_by_key_id_dict,
                                       verification_list):
    cache = TokenCache()
    token_b64 = make_token()
    other_b64 = make_token(key_pair=other_key_pair, root_key_id=2)
    rs.verify_token(token_b64, issuer_by_key_id_dict, "billing", cache=cache)
    rs.verify_token(other_b64, issuer_by_key_id_dict, "billing", cache=cache)

    # `issuer` no longer trusted: its token is verified again and refused
    reduced_dict = {2: issuer_by_key_id_dict[2]}
    with pytest.raises(rs.TokenError):
        rs.verify_token(token_b64, reduced_dict, "billing", cache=cache)
    rs.verify_token(other_b64, reduced_dict, "billing", cache=cache)

    assert len(verification_list) == 4
    assert len(cache) == 1


def test_equal_but_new_issuers_empty_the_cache(make_token, issuer_by_key_id_dict,
                                               verification_list):
    cache = TokenCache()
    token_b64 = make_token()
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", cache=cache)

    rs.verify_token(token_b64, dict(issuer_by_key_id_dict), "orders", cache=cache)

    assert len(verification_list) == 2


def test_least_recently_used_is_dropped_past_the_size():
    issuer_by_key_id_dict = {}
    cache = TokenCache(max_size=100)
    cache.put("a", issuer_by_key_id_dict, "token a", "issuer", None, 40)
    cache.put("b", issuer_by_key_id_dict, "token b", "issuer", None, 40)
    # a hit makes "a" the most recently used
    assert cache.get("a", issuer_by_key_id_dict, 0) == ("token a", "issuer")

    cache.put("c", issuer_by_key_id_dict, "token c", "issuer", None, 40)

    assert cache.get("b", issuer_by_key_id_dict, 0) is None
    assert cache.get("a", issuer_by_key_id_dict, 0) == ("token a", "issuer")
    assert cache.get("c", issuer_by_key_id_dict, 0) == ("token c", "issuer")
    assert cache.size == 80
    assert len(cache) == 2


def test_storing_a_key_again_replaces_it():
    issuer_by_key_id_dict = {}
    cache = TokenCache(max_size=100)
    cache.put("a", issuer_by_key_id_dict, "old", "issuer", None, 40)
    cache.put("a", issuer_by_key_id_dict, "new", "issuer", None, 30)

    assert cache.get("a", issuer_by_key_id_dict, 0) == ("new", "issuer")
    assert cache.size == 30


def test_token_larger_than_the_size_is_not_stored():
    issuer_by_key_id_dict = {}
    cache = TokenCache(max_size=100)
    cache.put("a", issuer_by_key_id_dict, "token a", "issuer", None, 40)

    cache.put("big", issuer_by_key_id_dict, "token big", "issuer", None, 101)

    assert cache.get("big", issuer_by_key_id_dict, 0) is None
    assert cache.get("a", issuer_by_key_id_dict, 0) == ("token a", "issuer")


def test_clear_drops_every_entry():
    issuer_by_key_id_dict = {}
    cache = TokenCache()
    cache.put("a", issuer_by_key_id_dict, "token a", "issuer", None, 40)

    cache.clear()

    assert len(cache) == 0
    assert cache.size == 0
    assert cache.get("a", issuer_by_key_id_dict, 0) is None


def test_default_size():
    assert TokenCache().max_size == DEFAULT_TOKEN_CACHE_SIZE == 4 * 1024 * 1024


@pytest.mark.parametrize("max_size", [0, -1, True, 1.5, "100"])
def test_invalid_size_is_refused(max_size):
    with pytest.raises(ValueError, match="max_size"):
        TokenCache(max_size)


def test_concurrent_verifications(make_token, issuer_by_key_id_dict):
    token_list = [make_token(tool_policy_list=[cv.ToolPolicy(
        server="orders", tool="query_orders",
        constraints=[cv.AtMost(path=["amount"], max=index, required=False)])])
        for index in range(1, 9)]
    size = len(Biscuit.from_base64(token_list[0],
                                   issuer_by_key_id_dict[1].public_key).to_bytes())
    # room for about half of the tokens
    cache = TokenCache(max_size=size * 4 + size // 2)
    barrier = threading.Barrier(16)

    def verify(index):
        barrier.wait()
        name_list = []
        for round_index in range(50):
            token_b64 = token_list[(index + round_index) % len(token_list)]
            _, issuer = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                                        cache=cache)
            name_list.append(issuer.name)
            assert cache.size <= cache.max_size
        return name_list

    with ThreadPoolExecutor(max_workers=16) as executor:
        result_list = list(executor.map(verify, range(16)))

    assert all(name == "issuer" for name_list in result_list for name in name_list)
    assert cache.size <= cache.max_size
    assert len(cache) <= 4
