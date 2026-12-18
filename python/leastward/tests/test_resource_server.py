"""Unit tests for `leastward.resource_server.resource_server`.

The token side shared by the gateway and embedded MCP (Model Context
Protocol) servers. The gateway's own tests check the same behaviour end to
end, through HTTP.

Implementation details:
    - throwaway `KeyPair()`s sign the tokens: `issuer` (root key id 1,
      trusted for `orders`, catalog trust) and `other` (root key id 2,
      trusted for `billing`, no catalog trust).
    - tokens are built as the issuer builds them (`cv.compile_grant_block`,
      optional audience check, optional caveat block); raw Datalog blocks
      stand for what any holder can append.
    - schemas are written by hand, in the shape `tools/list` gives.

Usage tips:
    uv run pytest tests/test_resource_server.py
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from leastward.biscuit import Biscuit, BiscuitBuilder, BlockBuilder, Check, KeyPair
from leastward.caveats import caveats as cv
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

RESOURCE_URI = "https://mcp.example/orders/mcp"
QUERY_SCHEMA = {
    "type": "object",
    "properties": {"customer": {"type": "string"}, "amount": {"type": "number"}},
    "required": ["customer"],
}
DELETE_SCHEMA = {
    "type": "object",
    "properties": {"customer": {"type": "string"}},
    "required": ["customer"],
}
SCHEMA_BY_TOOL_DICT = {
    ("orders", "query_orders"): QUERY_SCHEMA,
    ("orders", "delete_orders"): DELETE_SCHEMA,
    ("billing", "query_orders"): QUERY_SCHEMA,
}
QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders",
                             constraints=[cv.AtMost(path=["amount"], max=100, required=False)])
DELETE_POLICY = cv.ToolPolicy(server="orders", tool="delete_orders", constraints=[])
# the server's tools and their schemas, as listings take them
ORDERS_TOOL_LIST = {"query_orders": QUERY_SCHEMA, "delete_orders": DELETE_SCHEMA,
                    "count_orders": {"type": "object"}}


@pytest.fixture(scope="module")
def issuer_key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def other_key_pair():
    return KeyPair()


@pytest.fixture(scope="module")
def issuer_by_key_id_dict(issuer_key_pair, other_key_pair):
    return {
        1: rs.TrustedIssuer("issuer", 1, issuer_key_pair.public_key, frozenset({"orders"}),
                            catalog=True),
        2: rs.TrustedIssuer("other", 2, other_key_pair.public_key, frozenset({"billing"})),
    }


@pytest.fixture
def make_token(issuer_key_pair):
    """Return a builder of base64 tokens granting tool policies."""
    def make(tool_policy_list, key_pair=None, root_key_id=1, expires_at=None, user=None,
             resource=None, caveat_policy_list=None, caveat_expires_at=None):
        builder = cv.compile_grant_block(tool_policy_list, SCHEMA_BY_TOOL_DICT,
                                         expires_at=expires_at, user=user)
        if resource is not None:
            builder.add_check(Check("check if mcp:resource({resource})",
                                    {"resource": resource}))
        builder.set_root_key_id(root_key_id)
        token = builder.build((key_pair or issuer_key_pair).private_key)
        if caveat_policy_list is not None:
            token = token.append(cv.compile_caveat_block(caveat_policy_list,
                                                         SCHEMA_BY_TOOL_DICT,
                                                         expires_at=caveat_expires_at))
        return token.to_base64()
    return make


def _make_raw_token(key_pair, source, root_key_id=1):
    """Return a base64 token whose authority block is raw Datalog."""
    builder = BiscuitBuilder(source)
    builder.set_root_key_id(root_key_id)
    return builder.build(key_pair.private_key).to_base64()


def _append_raw_block(token_b64, public_key, block_source):
    """Append a raw Datalog block to a token, as any holder can."""
    token = Biscuit.from_base64(token_b64, public_key)
    return token.append(BlockBuilder(block_source)).to_base64()


def _read_token(token_b64, key_pair):
    """Read a token without verifying it: authorization stays defined on blocks
    verification refuses as not compiler output."""
    return Biscuit.from_base64(token_b64, key_pair.public_key)


def _past():
    return datetime.now(tz=UTC) - timedelta(minutes=1)


def _future():
    return datetime.now(tz=UTC) + timedelta(hours=1)


def test_verify_authorization_returns_token_and_issuer(make_token, issuer_by_key_id_dict):
    token, issuer = rs.verify_authorization([f"Bearer {make_token([QUERY_POLICY])}"],
                                            issuer_by_key_id_dict, "orders")

    assert isinstance(token, Biscuit)
    assert issuer.name == "issuer"


def test_compiler_versions():
    # tokens compiled before the binding check with byte-array hashes
    # (compilers 1 and 2) are retired
    assert cv.COMPILER_VERSION == ts.MIN_COMPILER_VERSION == 3


def test_token_of_an_outdated_compiler_is_rejected(issuer_key_pair, issuer_by_key_id_dict):
    token_b64 = _make_raw_token(issuer_key_pair, 'right("orders", "query_orders"); '
                                                 "lw:compiler(1);")
    with pytest.raises(rs.TokenError, match="^token compiled by an outdated issuer; "
                                            "get a new token$"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")

    # a holder cannot renew it by appending a newer version
    renewed_b64 = _append_raw_block(token_b64, issuer_key_pair.public_key, "lw:compiler(2);")
    with pytest.raises(rs.TokenError, match="outdated issuer"):
        rs.verify_token(renewed_b64, issuer_by_key_id_dict, "orders")


def test_token_without_compiler_version_passes_verification(issuer_key_pair,
                                                            issuer_by_key_id_dict):
    # e.g. a catalog token: it grants no call, listings and calls check the version
    token, _ = rs.verify_token(_make_raw_token(issuer_key_pair, 'catalog("orders");'),
                               issuer_by_key_id_dict, "orders")
    assert rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI) == set()


def test_verify_authorization_accepts_lowercase_scheme(make_token, issuer_by_key_id_dict):
    rs.verify_authorization([f"bearer  {make_token([QUERY_POLICY])} "],
                            issuer_by_key_id_dict, "orders")


def test_verify_authorization_without_header_is_missing_token(issuer_by_key_id_dict):
    with pytest.raises(rs.MissingTokenError):
        rs.verify_authorization([], issuer_by_key_id_dict, "orders")


@pytest.mark.parametrize("header_list", [
    ["Bearer a", "Bearer b"],
    ["Basic dXNlcjpwYXNz"],
    ["Bearer "],
    ["Bearer"],
])
def test_verify_authorization_rejects_malformed_headers(header_list, issuer_by_key_id_dict):
    with pytest.raises(rs.TokenError) as error_info:
        rs.verify_authorization(header_list, issuer_by_key_id_dict, "orders")

    assert not isinstance(error_info.value, rs.MissingTokenError)


def test_verify_token_rejects_garbage(issuer_by_key_id_dict):
    with pytest.raises(rs.TokenError, match="malformed"):
        rs.verify_token("not-a-token", issuer_by_key_id_dict, "orders")


def test_verify_token_rejects_unknown_root_key_id(make_token, issuer_by_key_id_dict):
    with pytest.raises(rs.TokenError, match="malformed or not signed"):
        rs.verify_token(make_token([QUERY_POLICY], root_key_id=7), issuer_by_key_id_dict,
                        "orders")


def test_verify_token_rejects_wrong_key(make_token, issuer_by_key_id_dict, other_key_pair):
    # signed by `other`, but claims the root key id of `issuer`
    token_b64 = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=1)

    with pytest.raises(rs.TokenError, match="malformed or not signed"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")


def test_verify_token_rejects_issuer_not_trusted_for_server(make_token, issuer_by_key_id_dict,
                                                            other_key_pair):
    token_b64 = make_token([cv.ToolPolicy(server="billing", tool="query_orders", constraints=[])],
                           key_pair=other_key_pair, root_key_id=2)

    with pytest.raises(rs.TokenError, match="not trusted for this server"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")
    # no server: no trust check
    _, issuer = rs.verify_token(token_b64, issuer_by_key_id_dict)
    assert issuer.name == "other"


def test_verify_token_rejects_expired_token(make_token, issuer_by_key_id_dict):
    with pytest.raises(rs.TokenError, match="expired"):
        rs.verify_token(make_token([QUERY_POLICY], expires_at=_past()), issuer_by_key_id_dict,
                        "orders")


def test_verify_token_rejects_expired_caveat_block(make_token, issuer_by_key_id_dict):
    token_b64 = make_token([QUERY_POLICY], expires_at=_future(),
                           caveat_policy_list=[QUERY_POLICY], caveat_expires_at=_past())

    with pytest.raises(rs.TokenError, match="expired"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")


def _append_empty_blocks(token_b64, public_key, block_count):
    """Append empty blocks to a token up to block_count blocks, as any holder can."""
    token = Biscuit.from_base64(token_b64, public_key)
    while token.block_count() < block_count:
        token = token.append(BlockBuilder(""))
    return token.to_base64()


def test_verify_token_rejects_token_past_block_limit(make_token, issuer_by_key_id_dict,
                                                     issuer_key_pair):
    token_b64 = make_token([QUERY_POLICY], caveat_policy_list=[QUERY_POLICY])
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", max_blocks=2)

    with pytest.raises(rs.TokenError, match="too costly") as error_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", max_blocks=1)
    # no signature is verified: nothing about the token is known
    assert error_info.value.rejection_class == rs.TOO_COSTLY
    assert error_info.value.token is None
    assert error_info.value.issuer is None


def test_verify_token_block_limit_defaults_to_32(make_token, issuer_by_key_id_dict,
                                                 issuer_key_pair):
    assert rs.DEFAULT_MAX_TOKEN_BLOCKS == 32
    token_b64 = _append_empty_blocks(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                     rs.DEFAULT_MAX_TOKEN_BLOCKS)
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")

    token_b64 = _append_empty_blocks(token_b64, issuer_key_pair.public_key,
                                     rs.DEFAULT_MAX_TOKEN_BLOCKS + 1)
    with pytest.raises(rs.TokenError, match="too costly"):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")


def test_block_limit_is_read_before_the_signature(make_token, issuer_by_key_id_dict,
                                                  other_key_pair):
    # signed by `other`, but claims the root key id of `issuer`
    token_b64 = make_token([QUERY_POLICY], key_pair=other_key_pair, root_key_id=1,
                           caveat_policy_list=[QUERY_POLICY])

    with pytest.raises(rs.TokenError) as error_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", max_blocks=1)
    assert error_info.value.rejection_class == rs.TOO_COSTLY
    with pytest.raises(rs.TokenError) as error_info:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", max_blocks=2)
    assert error_info.value.rejection_class == rs.MALFORMED_OR_UNTRUSTED


def test_verify_authorization_passes_the_block_limit(make_token, issuer_by_key_id_dict):
    token_b64 = make_token([QUERY_POLICY], caveat_policy_list=[QUERY_POLICY])

    with pytest.raises(rs.TokenError, match="too costly"):
        rs.verify_authorization([f"Bearer {token_b64}"], issuer_by_key_id_dict, "orders",
                                max_blocks=1)


@pytest.mark.parametrize("max_blocks", [0, -1, True, 2.0, "2"])
def test_invalid_block_limit_is_refused(make_token, issuer_by_key_id_dict, max_blocks):
    with pytest.raises(ValueError, match="max_blocks"):
        rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders",
                        max_blocks=max_blocks)


def test_is_expired(make_token, issuer_by_key_id_dict, issuer_key_pair):
    token, _ = rs.verify_token(make_token([QUERY_POLICY], expires_at=_future()),
                               issuer_by_key_id_dict, "orders")
    assert not rs.is_expired(token)

    expired_token = Biscuit.from_base64(make_token([QUERY_POLICY], expires_at=_past()),
                                        issuer_key_pair.public_key)
    assert rs.is_expired(expired_token)


def test_granted_tools_come_from_authority_block_only(make_token, issuer_key_pair,
                                                      issuer_by_key_id_dict):
    token_b64 = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                  'right("orders", "delete_orders");')
    token = _read_token(token_b64, issuer_key_pair)

    assert rs.get_granted_tool_set(token, "orders") == {"query_orders"}
    assert rs.get_granted_tool_set(token, "billing") == set()


def test_listed_tools_drop_tools_removed_by_caveat_block(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY, DELETE_POLICY],
                                          caveat_policy_list=[QUERY_POLICY]),
                               issuer_by_key_id_dict, "orders")

    assert rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST,
                                  RESOURCE_URI) == {"query_orders"}
    assert rs.may_use_passthrough(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI)


def test_listed_tools_respect_audience(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY], resource=RESOURCE_URI),
                               issuer_by_key_id_dict, "orders")

    assert rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST,
                                  RESOURCE_URI) == {"query_orders"}
    other_uri = "https://mcp.example/other/mcp"
    with pytest.raises(rs.TokenError, match=rs.OTHER_AUDIENCE_TEXT):
        rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, other_uri)
    with pytest.raises(rs.TokenError, match=rs.OTHER_AUDIENCE_TEXT):
        rs.may_use_passthrough(token, "orders", ORDERS_TOOL_LIST, other_uri)


def test_verification_rejects_a_token_for_another_endpoint(make_token, issuer_by_key_id_dict):
    token_b64 = make_token([QUERY_POLICY], resource=RESOURCE_URI)

    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders", RESOURCE_URI)
    # without the endpoint's URI, no audience check
    rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")
    with pytest.raises(rs.TokenError, match=rs.OTHER_AUDIENCE_TEXT):
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders",
                        "https://mcp.example/other/mcp")


def test_catalog_access_needs_fact_and_issuer_trust(issuer_key_pair, other_key_pair,
                                                    issuer_by_key_id_dict):
    source = 'catalog("orders"); catalog("billing"); catalog_index(true);'
    token, issuer = rs.verify_token(_make_raw_token(issuer_key_pair, source),
                                    issuer_by_key_id_dict)
    assert rs.has_catalog_access(token, issuer, "orders")
    assert not rs.has_catalog_access(token, issuer, "inventory")
    assert rs.has_catalog_index_access(token, issuer)
    # catalog facts grant no call
    assert rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI) == set()

    token, issuer = rs.verify_token(_make_raw_token(other_key_pair, source, root_key_id=2),
                                    issuer_by_key_id_dict)
    assert not rs.has_catalog_access(token, issuer, "billing")
    assert not rs.has_catalog_index_access(token, issuer)


def test_catalog_facts_of_appended_blocks_do_not_count(make_token, issuer_key_pair,
                                                       issuer_by_key_id_dict):
    token_b64 = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                  'catalog("orders"); catalog_index(true);')
    with pytest.raises(rs.TokenError) as raised:
        rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")
    assert raised.value.rejection_class == rs.UNRECOGNIZED_LW_BLOCK

    token, issuer = _read_token(token_b64, issuer_key_pair), issuer_by_key_id_dict[1]
    assert not rs.has_catalog_access(token, issuer, "orders")
    assert not rs.has_catalog_index_access(token, issuer)


def test_get_user_reads_authority_block_only(make_token, issuer_key_pair,
                                             issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY], user="alice"),
                               issuer_by_key_id_dict, "orders")
    assert rs.get_user(token) == "alice"

    token_b64 = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                  'user("mallory");')
    token = _read_token(token_b64, issuer_key_pair)
    assert rs.get_user(token) is None


def test_get_user_with_two_users_is_none(issuer_key_pair, issuer_by_key_id_dict):
    token, _ = rs.verify_token(_make_raw_token(issuer_key_pair, 'user("a"); user("b");'),
                               issuer_by_key_id_dict)

    assert rs.get_user(token) is None


def test_authorize_call_allows_and_denies(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")

    rs.authorize_call(token, "orders", "query_orders", {"customer": "alice", "amount": 50},
                      QUERY_SCHEMA, RESOURCE_URI)
    with pytest.raises(rs.CallDeniedError):
        rs.authorize_call(token, "orders", "query_orders",
                          {"customer": "alice", "amount": 500}, QUERY_SCHEMA, RESOURCE_URI)
    with pytest.raises(rs.CallDeniedError):
        rs.authorize_call(token, "orders", "delete_orders", {"customer": "alice"},
                          DELETE_SCHEMA, RESOURCE_URI)


def test_authorize_call_respects_caveat_block(make_token, issuer_by_key_id_dict):
    caveat_policy = cv.ToolPolicy(server="orders", tool="query_orders",
                                  constraints=[cv.AtMost(path=["amount"], max=20, required=False)])
    token, _ = rs.verify_token(make_token([QUERY_POLICY], caveat_policy_list=[caveat_policy]),
                               issuer_by_key_id_dict, "orders")

    rs.authorize_call(token, "orders", "query_orders", {"customer": "alice", "amount": 20},
                      QUERY_SCHEMA, RESOURCE_URI)
    with pytest.raises(rs.CallDeniedError):
        rs.authorize_call(token, "orders", "query_orders",
                          {"customer": "alice", "amount": 50}, QUERY_SCHEMA, RESOURCE_URI)


def test_authorize_call_respects_audience(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY], resource=RESOURCE_URI),
                               issuer_by_key_id_dict, "orders")

    with pytest.raises(rs.TokenError, match=rs.OTHER_AUDIENCE_TEXT):
        rs.authorize_call(token, "orders", "query_orders", {"customer": "alice"},
                          QUERY_SCHEMA, "https://mcp.example/other/mcp")


def test_authorize_call_rejects_unprojectable_argument(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")

    # 1e-9 cannot be scaled exactly to an integer
    with pytest.raises(rs.CallDeniedError, match="argument rejected"):
        rs.authorize_call(token, "orders", "query_orders",
                          {"customer": "alice", "amount": 1e-9}, QUERY_SCHEMA, RESOURCE_URI)


def test_call_past_the_cost_bound_is_denied(make_token, issuer_by_key_id_dict,
                                            issuer_key_pair):
    policy = cv.ToolPolicy(server="orders", tool="delete_orders",
                           constraints=[cv.NamePrefix(path=["customer"], prefix="c-")])
    token_b64 = make_token([policy])
    verified, _ = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")

    # 2 per byte of the pattern's input: 1.1 MB is past the bound alone
    for token in [verified, _read_token(token_b64, issuer_key_pair)]:
        decision = rs.decide_call(token, "orders", "delete_orders",
                                  {"customer": "c-" + "a" * 1_100_000}, DELETE_SCHEMA,
                                  RESOURCE_URI)
        assert decision.cause == rs.COST
        assert decision.reason == rs.COST_REASON
        decision = rs.decide_call(token, "orders", "delete_orders",
                                  {"customer": "c-" + "a" * 100_000}, DELETE_SCHEMA,
                                  RESOURCE_URI)
        assert decision.is_allowed


def test_authorize_call_on_expired_token_is_token_error(make_token, issuer_key_pair):
    token = Biscuit.from_base64(make_token([QUERY_POLICY], expires_at=_past()),
                                issuer_key_pair.public_key)

    with pytest.raises(rs.TokenError, match="expired"):
        rs.authorize_call(token, "orders", "query_orders", {"customer": "alice"},
                          QUERY_SCHEMA, RESOURCE_URI)
    with pytest.raises(rs.TokenError, match="expired"):
        rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI)


def _get_denial_reason(token, tool_name, arguments_dict, schema_dict=QUERY_SCHEMA,
                       max_time=None):
    with pytest.raises(rs.CallDeniedError) as error_info:
        rs.authorize_call(token, "orders", tool_name, arguments_dict, schema_dict,
                          RESOURCE_URI, max_time=max_time)
    return str(error_info.value)


def test_reason_names_the_block_and_explains(make_token, issuer_by_key_id_dict):
    caveat_policy = cv.ToolPolicy(server="orders", tool="query_orders",
                                  constraints=[cv.EmailInDomain(path=["customer"],
                                                                domains=["foo.com"])])
    token, _ = rs.verify_token(make_token([QUERY_POLICY], caveat_policy_list=[caveat_policy]),
                               issuer_by_key_id_dict, "orders")

    reason = _get_denial_reason(token, "query_orders",
                                {"customer": "alice@evil.com", "amount": 500})
    assert reason.split("\n") == [
        "issuer grant: `amount` = 500 is not at most 100",
        ('attenuation block 1: `customer` = "alice@evil.com" is not one bare email address '
         "in foo.com; send one bare address per item or argument, e.g. name@foo.com"),
    ]


def test_reason_quotes_unrecognized_checks(make_token, issuer_by_key_id_dict,
                                           issuer_key_pair):
    token_b64 = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                  'check if mcp:arg(["customer"], "bob")')
    token = _read_token(token_b64, issuer_key_pair)

    assert _get_denial_reason(token, "query_orders", {"customer": "alice"}) == (
        'attenuation block 1: this check failed: "check if mcp:arg([\\"customer\\"], '
        '\\"bob\\")"')


def test_reason_quotes_a_check_holding_a_date_naming_no_instant(make_token,
                                                              issuer_by_key_id_dict,
                                                              issuer_key_pair):
    # Biscuit does not escape strings: the one string of the set renders as
    # three items, one of them a date naming no instant
    token_b64 = _append_raw_block(
        make_token([QUERY_POLICY]), issuer_key_pair.public_key,
        'check if mcp:server($s), mcp:tool($t), ($s != "orders" || $t != "query_orders") '
        'or mcp:arg(["customer"], $v), {"a\\", 2026-13-01T00:00:00Z, \\"b"}.contains($v) '
        "or mcp:listing(true)")
    token = _read_token(token_b64, issuer_key_pair)

    reason = _get_denial_reason(token, "query_orders", {"customer": "alice"})
    assert reason.startswith('attenuation block 1: this check failed: "check if mcp:server(')


def test_reason_of_removed_and_ungranted_tools(make_token, issuer_by_key_id_dict):
    # granted, removed by the caveat block: its binding check does not name it
    token, _ = rs.verify_token(make_token([QUERY_POLICY, DELETE_POLICY],
                                          caveat_policy_list=[QUERY_POLICY]),
                               issuer_by_key_id_dict, "orders")
    assert _get_denial_reason(token, "delete_orders", {"customer": "alice"},
                              DELETE_SCHEMA) == (
        'attenuation block 1: only the tools ["query_orders"] are allowed')

    # not granted: the grant's binding check fails too, without a message
    for caveat_policy_list in [None, [QUERY_POLICY]]:
        token, _ = rs.verify_token(make_token([QUERY_POLICY],
                                              caveat_policy_list=caveat_policy_list),
                                   issuer_by_key_id_dict, "orders")
        assert _get_denial_reason(token, "delete_orders", {"customer": "alice"},
                                  DELETE_SCHEMA) == (
            'the token does not grant the tool "delete_orders"')


def test_reason_of_server_check(issuer_key_pair, issuer_by_key_id_dict):
    token_b64 = _make_raw_token(issuer_key_pair, 'right("orders", "query_orders");')
    token = _read_token(token_b64, issuer_key_pair)
    assert _get_denial_reason(token, "query_orders", {"customer": "alice"}) == (
        "server: the token was compiled by an outdated issuer; get a new token")


def test_reason_is_deduplicated_and_capped(make_token, issuer_by_key_id_dict):
    schema_dict = {"type": "object", "properties": {
        f"to_{index}": {"type": "array", "items": {"type": "string"}} for index in range(4)}}
    schema_by_tool_dict = {**SCHEMA_BY_TOOL_DICT, ("orders", "send"): schema_dict}
    policy = cv.ToolPolicy(server="orders", tool="send",
                           constraints=[cv.EmailInDomain(path=[f"to_{index}"], domains=["foo.com"])
                                        for index in range(4)])
    builder = cv.compile_grant_block([policy], schema_by_tool_dict)
    builder.set_root_key_id(1)
    token = builder.build(KeyPair().private_key)

    # MaxItems fails twice per array (leaf and container): one message each
    arguments_dict = {f"to_{index}": [f"user{item}@evil.com" for item in range(21)]
                      for index in range(4)}
    reason = _get_denial_reason(token, "send", arguments_dict, schema_dict)
    assert len(reason) <= rs.REASON_LENGTH
    line_list = reason.split("\n")
    assert len(line_list) == len(set(line_list))
    assert line_list[-1].startswith("(and ") and line_list[-1].endswith(" more)")


def test_long_single_reason_is_cut(make_token, issuer_by_key_id_dict):
    caveat_policy = cv.ToolPolicy(server="orders", tool="query_orders", constraints=[
        cv.EmailInDomain(path=["customer"],
                         domains=[f"domain{index}.example.com" for index in range(20)])])
    token, _ = rs.verify_token(make_token([QUERY_POLICY], caveat_policy_list=[caveat_policy]),
                               issuer_by_key_id_dict, "orders")
    reason = _get_denial_reason(token, "query_orders", {"customer": "x@evil.com"})
    assert len(reason) == rs.REASON_LENGTH
    assert reason.endswith("...")


def test_reason_at_the_time_limit(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")
    reason = _get_denial_reason(token, "query_orders", {"customer": "alice"},
                                max_time=timedelta(microseconds=1))
    assert reason == "the server is too busy to authorize this call; try again later"


def test_listing_stopped_at_the_time_limit_is_no_unknown_tool(make_token,
                                                              issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")
    decision = rs.decide_call(token, "orders", "query_orders", {"customer": "alice"},
                              QUERY_SCHEMA, RESOURCE_URI, max_time=timedelta(microseconds=1))
    assert decision.cause == rs.LIMIT
    assert decision.reason == rs.LIMIT_REASON


@pytest.mark.parametrize("text", [ts.LIMIT_ERROR_TEXT, ts.TYPE_ERROR_TEXT,
                                  "execution failure: Invalid type"])
def test_reason_of_a_check_holding_an_error_text(make_token, issuer_by_key_id_dict,
                                                issuer_key_pair, text):
    # the error quotes the failed check: its text holds the string, which
    # is no limit and no evaluation error
    token_b64 = _append_raw_block(make_token([QUERY_POLICY]), issuer_key_pair.public_key,
                                  f'check if mcp:tool("{text}") or mcp:listing(true)')
    token = _read_token(token_b64, issuer_key_pair)
    with pytest.raises(rs.CallDeniedError) as error_info:
        rs.authorize_call(token, "orders", "query_orders", {"customer": "alice"},
                          QUERY_SCHEMA, RESOURCE_URI)

    assert error_info.value.cause == rs.CHECKS
    assert str(error_info.value).startswith(
        'attenuation block 1: this check failed: "check if mcp:tool(\\"')


def test_listing_uses_the_time_limit(make_token, issuer_by_key_id_dict):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")
    # stopped at the limit: the host is busy, no listing is answered
    with pytest.raises(rs.ServerBusyError, match="too busy"):
        rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI,
                               max_time=timedelta(microseconds=1))
    assert rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST, RESOURCE_URI) == {
        "query_orders"}


def test_denial_logs_the_raw_error(make_token, issuer_by_key_id_dict, caplog):
    token, _ = rs.verify_token(make_token([QUERY_POLICY]), issuer_by_key_id_dict, "orders")
    with caplog.at_level("DEBUG", logger=rs.__name__):
        _get_denial_reason(token, "query_orders", {"customer": "alice", "amount": 500})
    (record,) = [record for record in caplog.records if record.name == rs.__name__]
    assert "call denied: server='orders' tool='query_orders'" in record.getMessage()
    assert "$v <= 100000000" in record.getMessage()


def test_parallel_decisions_on_one_token_match_serial_ones(make_token, issuer_by_key_id_dict):
    caveat_policy = cv.ToolPolicy(server="orders", tool="query_orders",
                                  constraints=[cv.Forbid(path=["customer"], value="bob")])
    token_b64 = make_token([QUERY_POLICY], caveat_policy_list=[caveat_policy])
    token, _ = rs.verify_token(token_b64, issuer_by_key_id_dict, "orders")
    call_list = [
        ("query_orders", {"customer": "alice", "amount": 50}, QUERY_SCHEMA),
        ("query_orders", {"customer": "alice", "amount": 500}, QUERY_SCHEMA),
        ("query_orders", {"customer": "bob"}, QUERY_SCHEMA),
        ("query_orders", {"customer": 3}, QUERY_SCHEMA),
        ("delete_orders", {"customer": "alice"}, DELETE_SCHEMA),
    ]

    def decide(index):
        tool_name, arguments_dict, schema_dict = call_list[index % len(call_list)]
        decision = rs.decide_call(token, "orders", tool_name, arguments_dict, schema_dict,
                                  RESOURCE_URI)
        listed_tool_set = rs.get_listed_tool_set(token, "orders", ORDERS_TOOL_LIST,
                                                 RESOURCE_URI)
        return decision.cause, decision.reason, decision.code, sorted(listed_tool_set)

    serial_list = [decide(index) for index in range(len(call_list))]
    assert len({result[:2] for result in serial_list}) == len(call_list)

    # the core runs without the GIL: the threads authorize on one token at
    # once; the 200 ms time limit is far above these checks' cost
    with ThreadPoolExecutor(max_workers=8) as executor:
        parallel_list = list(executor.map(decide, range(40 * len(call_list))))
    assert parallel_list == serial_list * 40
