"""
Intention:
    Tests for the caveat model `agentdiet.caveats.caveats`: every constraint
    type compiles into Datalog that allows a conforming call and denies a
    violating one, both as an attenuation block (`compile_caveat_block`) and
    as an authority block (`compile_grant_block`). Also covers tool guards
    (a constraint only applies to its tool), the tool allow-list, optional
    constraints (`required=False`), unit scaling taken from the schema,
    optional arguments rendered as nullable unions (`anyOf` with `null`,
    including an explicit `null`, which denies), real unions staying
    untyped, nested models behind `$ref` (plain, optional, recursive: only
    the first level is typed), date-times with a non-UTC offset (call
    arguments and `DateRange` bounds compare as instants), expiry and its
    recognition in failed checks
    (`is_expiry_check`,
    `ts.get_failed_check_list`), listings (`ts.authorize_listing`: argument
    constraints pass, removed tools and expired tokens do not), the `user`
    fact, containers sent where a scalar (or an array of scalars) is
    expected (non-empty and empty arrays and objects are refused by the
    projection's type check, a deny; nested objects on the way to a
    constrained leaf still pass), and compile-time
    validation errors (including numeric values on arguments without an
    `integer` / `number` type, untyped or "one or many" paths,
    sub-second date-time bounds and values, a lower bound above the upper
    one, path indexes the projection never emits, a `datetime` value on an
    argument without `date-time`), each with its code. A naive or
    sub-second `datetime`, or one given beside a string of the same text in
    one constraint, is refused at construction; a string beside a date of
    the same text in another constraint stays a string.

Implementation details:
    - one throwaway `KeyPair()`; the base token grants both tools with no
      caveats, so any deny comes from the compiled block under test.
    - `is_allowed()` maps `AuthorizationError` to False and lets other
      exceptions propagate.
    - Datalog-level patterns the compiler relies on are tested separately
      in `tests/test_caveats.py`.

Usage tips:
    uv run pytest tests/test_caveat_model.py -v
"""

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from agentdiet.biscuit import (
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    KeyPair,
    Rule,
)
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import errors
from agentdiet.tool_schema import tool_schema as ts

SERVER_NAME = "orders.b.com"
QUERY_TOOL_NAME = "query_orders"
DELETE_TOOL_NAME = "delete_orders"
UNLISTED_TOOL_NAME = "export_orders"

QUERY_SCHEMA = {
    "type": "object",
    "properties": {
        "customer":    {"type": "string"},
        "status":      {"type": "string"},
        "limit":       {"type": "integer"},
        "amount":      {"type": "number"},
        "since":       {"type": "string", "format": "date-time"},
        "status_list": {"type": "array", "items": {"type": "string"}},
        "filter":      {"type": "object", "properties": {"region": {"type": "string"}}},
        "untyped":     {},
        "untyped_list": {"type": "array", "items": {}},
        # "one or many": a scalar or an array of them
        "one_or_many": {"type": ["string", "array"], "items": {"type": "string"}},
        "nested_list": {"type": "array", "items": {"type": "array",
                                                   "items": {"type": "string"}}},
        # optional arguments as Pydantic renders them (`int | None = None`)
        "opt_limit":   {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None},
        "opt_amount":  {"anyOf": [{"type": "number"}, {"type": "null"}], "default": None},
        "opt_since":   {"anyOf": [{"type": "string", "format": "date-time"},
                                  {"type": "null"}]},
        "int_or_str":  {"anyOf": [{"type": "integer"}, {"type": "string"}]},
        # nested models as Pydantic renders them (`$ref` into `$defs`)
        "model":       {"$ref": "#/$defs/Filter"},
        "opt_model":   {"anyOf": [{"$ref": "#/$defs/Filter"}, {"type": "null"}]},
        "tree":        {"$ref": "#/$defs/Node"},
    },
    "$defs": {
        "Filter": {"type": "object", "properties": {"region": {"type": "string"},
                                                    "max_price": {"type": "number"}}},
        "Node": {"type": "object", "properties": {
            "label": {"type": "string"},
            "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}},
        }},
    },
}
DELETE_SCHEMA = {
    "type": "object",
    "properties": {"customer": {"type": "string"}},
}
SCHEMA_BY_TOOL_DICT = {
    (SERVER_NAME, QUERY_TOOL_NAME): QUERY_SCHEMA,
    (SERVER_NAME, DELETE_TOOL_NAME): DELETE_SCHEMA,
    (SERVER_NAME, UNLISTED_TOOL_NAME): {"type": "object", "properties": {}},
}


@pytest.fixture(scope="module")
def root_key_pair():
    return KeyPair()


def verify(builder, root_key_pair):
    """Sign an authority block and return the verified token."""
    token_b64 = builder.build(root_key_pair.private_key).to_base64()
    return Biscuit.from_base64(token_b64, root_key_pair.public_key)


@pytest.fixture(scope="module")
def token(root_key_pair):
    """Verified token granting all three tools, no caveats."""
    builder = BiscuitBuilder(
        "right({s}, {q}); right({s}, {d}); right({s}, {u}); ad:compiler({v});",
        {"s": SERVER_NAME, "q": QUERY_TOOL_NAME, "d": DELETE_TOOL_NAME,
         "u": UNLISTED_TOOL_NAME, "v": cv.COMPILER_VERSION},
    )
    return verify(builder, root_key_pair)


def is_allowed(token, arguments_dict, tool_name=QUERY_TOOL_NAME):
    """Authorize one call; False on AuthorizationError or ProjectionError only.

    The projection refuses a value of another JSON type than its argument's
    (a container where a scalar is typed): a deny, as in `rs.authorize_call`.
    """
    schema_dict = SCHEMA_BY_TOOL_DICT[(SERVER_NAME, tool_name)]
    try:
        ts.authorize_call(token, SERVER_NAME, tool_name, arguments_dict, schema_dict)
    except (AuthorizationError, ts.ProjectionError):
        return False
    return True


def is_listed(token, tool_name=QUERY_TOOL_NAME):
    """Authorize a listing of one tool; False on AuthorizationError only."""
    try:
        ts.authorize_listing(token, SERVER_NAME, tool_name,
                             SCHEMA_BY_TOOL_DICT.get((SERVER_NAME, tool_name), {}))
    except AuthorizationError:
        return False
    return True


def get_call_error(token, arguments_dict, tool_name=QUERY_TOOL_NAME):
    """Authorize one call that must be denied; return the error."""
    schema_dict = SCHEMA_BY_TOOL_DICT[(SERVER_NAME, tool_name)]
    with pytest.raises(AuthorizationError) as error_info:
        ts.authorize_call(token, SERVER_NAME, tool_name, arguments_dict, schema_dict)
    return error_info.value


def get_failed_check_list(token, arguments_dict):
    """Authorize one call that must be denied; return its failed checks."""
    return ts.get_failed_check_list(get_call_error(token, arguments_dict), token,
                                    ts.get_authorizer_check_list())


def restrict(token, constraint_list, expires_at=None):
    """Append a caveat block: query tool with constraint_list, delete tool free."""
    policy_list = [
        cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME, constraints=constraint_list),
        cv.ToolPolicy(server=SERVER_NAME, tool=DELETE_TOOL_NAME),
    ]
    return token.append(
        cv.compile_caveat_block(policy_list, SCHEMA_BY_TOOL_DICT, expires_at=expires_at)
    )


START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 6, 30, tzinfo=UTC)
# START written with a +02:00 offset
START_PLUS_TWO = datetime(2026, 1, 1, 2, 0, tzinfo=timezone(timedelta(hours=2)))

# (constraint, call arguments, expected allow)
CONSTRAINT_CASE_LIST = [
    pytest.param(cv.Equals(path=["customer"], value="alice"), {"customer": "alice"}, True,
                 id="equals-allow"),
    pytest.param(cv.Equals(path=["customer"], value="alice"), {"customer": "bob"}, False,
                 id="equals-deny"),
    pytest.param(cv.Equals(path=["customer"], value="alice"), {}, False, id="equals-missing-deny"),
    pytest.param(cv.Equals(path=["filter", "region"], value="eu"), {"filter": {"region": "eu"}},
                 True, id="equals-nested-allow"),
    pytest.param(cv.Equals(path=["filter", "region"], value="eu"), {"filter": {"region": "us"}},
                 False, id="equals-nested-deny"),
    pytest.param(cv.OneOf(path=["status"], values=["open", "shipped"]), {"status": "open"}, True,
                 id="one-of-allow"),
    pytest.param(cv.OneOf(path=["status"], values=["open", "shipped"]), {"status": "lost"}, False,
                 id="one-of-deny"),
    # integer argument: bound used as is
    pytest.param(cv.AtMost(path=["limit"], max=100), {"limit": 100}, True,
                 id="at-most-int-boundary"),
    pytest.param(cv.AtMost(path=["limit"], max=100), {"limit": 101}, False, id="at-most-int-deny"),
    pytest.param(cv.AtMost(path=["limit"], max=100), {}, False, id="at-most-missing-deny"),
    # number argument: bound scaled by the schema type
    pytest.param(cv.AtMost(path=["amount"], max=Decimal(100)), {"amount": 99.99}, True,
                 id="at-most-number-allow"),
    pytest.param(cv.AtMost(path=["amount"], max=Decimal(100)), {"amount": 100.000001}, False,
                 id="at-most-number-deny"),
    pytest.param(cv.AtMost(path=["amount"], max=100), {"amount": 100}, True,
                 id="at-most-number-int-bound"),
    pytest.param(cv.AtLeast(path=["limit"], min=10), {"limit": 10}, True, id="at-least-allow"),
    pytest.param(cv.AtLeast(path=["limit"], min=10), {"limit": 9}, False, id="at-least-deny"),
    pytest.param(cv.Between(path=["amount"], min=Decimal("1.5"), max=Decimal("2.5")),
                 {"amount": 2}, True, id="between-allow"),
    pytest.param(cv.Between(path=["amount"], min=Decimal("1.5"), max=Decimal("2.5")),
                 {"amount": 1.4}, False, id="between-deny"),
    # non-UTC call arguments compare as instants: 02:00+02:00 is START
    pytest.param(cv.DateRange(path=["since"], after=START, before=END),
                 {"since": "2026-01-01T02:00:00+02:00"}, True, id="date-range-non-utc-arg-allow"),
    pytest.param(cv.DateRange(path=["since"], after=START, before=END),
                 {"since": "2026-01-01T01:59:59+02:00"}, False, id="date-range-non-utc-arg-deny"),
    # non-UTC bounds, as datetime or string, compare as instants too
    pytest.param(cv.DateRange(path=["since"], after=START_PLUS_TWO),
                 {"since": "2026-01-01T00:00:00Z"}, True, id="date-range-non-utc-bound-allow"),
    pytest.param(cv.DateRange(path=["since"], after=START_PLUS_TWO),
                 {"since": "2025-12-31T23:59:59Z"}, False, id="date-range-non-utc-bound-deny"),
    pytest.param(cv.DateRange(path=["since"], after="2026-01-01T02:00:00+02:00"),
                 {"since": "2026-01-01T00:00:00Z"}, True,
                 id="date-range-non-utc-string-bound-allow"),
    pytest.param(cv.DateRange(path=["since"], after=START, before=END),
                 {"since": "2026-03-01T00:00:00Z"}, True, id="date-range-allow"),
    pytest.param(cv.DateRange(path=["since"], after=START, before=END),
                 {"since": "2026-07-01T00:00:00Z"}, False, id="date-range-deny"),
    pytest.param(cv.DateRange(path=["since"], after="2026-01-01T00:00:00Z"),
                 {"since": "2025-12-31T00:00:00Z"}, False, id="date-range-string-bound"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open", "shipped"]),
                 {"status_list": ["open", "shipped"], "customer": "alice"}, True,
                 id="all-items-allow"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open", "shipped"]),
                 {"status_list": ["open", "lost"]}, False, id="all-items-deny"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]), {}, True,
                 id="all-items-absent-allow"),
    pytest.param(cv.Forbid(path=["customer"], value="bob"), {"customer": "alice"}, True,
                 id="forbid-allow"),
    pytest.param(cv.Forbid(path=["customer"], value="bob"), {"customer": "bob"}, False,
                 id="forbid-deny"),
    pytest.param(cv.Forbid(path=["customer"], value="bob"), {}, True, id="forbid-absent-allow"),
    # a container where a scalar is typed: no leaf at the path, so the
    # `reject if` on its value could not fire; the projection refuses it
    pytest.param(cv.AtMost(path=["amount"], max=10, required=False), {"amount": [20]}, False,
                 id="optional-at-most-array-deny"),
    pytest.param(cv.AtMost(path=["amount"], max=10, required=False), {"amount": {"x": 20}}, False,
                 id="optional-at-most-object-deny"),
    pytest.param(cv.AtMost(path=["amount"], max=10, required=False), {"amount": [5]}, False,
                 id="optional-at-most-conforming-array-deny"),
    # empty containers project no leaf at all; a lenient tool may read 0
    pytest.param(cv.AtLeast(path=["limit"], min=5, required=False), {"limit": []}, False,
                 id="optional-at-least-empty-array-deny"),
    pytest.param(cv.AtLeast(path=["limit"], min=5, required=False), {"limit": {}}, False,
                 id="optional-at-least-empty-object-deny"),
    pytest.param(cv.Equals(path=["customer"], value="alice", required=False), {"customer": ["bob"]},
                 False, id="optional-equals-array-deny"),
    pytest.param(cv.OneOf(path=["status"], values=["open"], required=False), {"status": ["lost"]},
                 False, id="optional-one-of-array-deny"),
    pytest.param(cv.DateRange(path=["since"], before=END, required=False),
                 {"since": ["2026-07-01T00:00:00Z"]}, False, id="optional-date-range-array-deny"),
    pytest.param(cv.Forbid(path=["status"], value="closed"), {"status": ["closed"]}, False,
                 id="forbid-array-deny"),
    pytest.param(cv.Forbid(path=["status"], value="closed"), {"status": []}, False,
                 id="forbid-empty-array-deny"),
    # required constraints already deny: no leaf at the path
    pytest.param(cv.AtMost(path=["amount"], max=10), {"amount": [5]}, False,
                 id="required-at-most-array-deny"),
    # containers elsewhere, or on the way to the constrained leaf, pass
    pytest.param(cv.Forbid(path=["customer"], value="bob"),
                 {"customer": "alice", "status_list": [], "filter": {}}, True,
                 id="forbid-unrelated-containers-allow"),
    pytest.param(cv.Equals(path=["filter", "region"], value="eu", required=False),
                 {"filter": {"region": "eu"}}, True, id="optional-nested-leaf-allow"),
    pytest.param(cv.Equals(path=["filter", "region"], value="eu", required=False),
                 {"filter": {"region": ["us"]}}, False, id="optional-nested-array-deny"),
    # AllItemsIn: only the array itself may be a container (type check)
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]), {"status_list": []}, True,
                 id="all-items-empty-allow"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]),
                 {"status_list": {"lost": "open"}}, False, id="all-items-object-deny"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]), {"status_list": {}}, False,
                 id="all-items-empty-object-deny"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]), {"status_list": [["open"]]},
                 False, id="all-items-nested-array-deny"),
    pytest.param(cv.AllItemsIn(path=["status_list"], values=["open"]),
                 {"status_list": [{"x": "open"}]}, False, id="all-items-object-item-deny"),
    # nullable unions are typed like their non-null branch
    pytest.param(cv.AtMost(path=["opt_limit"], max=10), {"opt_limit": 10}, True,
                 id="nullable-int-allow"),
    pytest.param(cv.AtMost(path=["opt_limit"], max=10), {"opt_limit": 11}, False,
                 id="nullable-int-deny"),
    pytest.param(cv.AtMost(path=["opt_limit"], max=10, required=False), {}, True,
                 id="nullable-int-absent-allow"),
    # explicit null: comparing null is a type error, which fails closed
    pytest.param(cv.AtMost(path=["opt_limit"], max=10), {"opt_limit": None}, False,
                 id="nullable-int-null-deny"),
    pytest.param(cv.AtMost(path=["opt_limit"], max=10, required=False), {"opt_limit": None}, False,
                 id="nullable-int-optional-null-deny"),
    pytest.param(cv.AtMost(path=["opt_amount"], max=Decimal("1.5")), {"opt_amount": 1.5}, True,
                 id="nullable-number-allow"),
    pytest.param(cv.AtMost(path=["opt_amount"], max=Decimal("1.5")), {"opt_amount": 1.6}, False,
                 id="nullable-number-deny"),
    pytest.param(cv.DateRange(path=["opt_since"], before=END),
                 {"opt_since": "2026-03-01T00:00:00Z"}, True, id="nullable-date-allow"),
    pytest.param(cv.DateRange(path=["opt_since"], before=END),
                 {"opt_since": "2026-07-01T00:00:00Z"}, False, id="nullable-date-deny"),
    # nested models are typed through their reference
    pytest.param(cv.AtMost(path=["model", "max_price"], max=Decimal("12.5")),
                 {"model": {"region": "eu", "max_price": 12}}, True, id="model-number-allow"),
    pytest.param(cv.AtMost(path=["model", "max_price"], max=Decimal("12.5")),
                 {"model": {"region": "eu", "max_price": 13}}, False, id="model-number-deny"),
    pytest.param(cv.Equals(path=["model", "region"], value="eu"), {"model": {"region": "us"}},
                 False, id="model-string-deny"),
    pytest.param(cv.AtMost(path=["opt_model", "max_price"], max=10, required=False), {}, True,
                 id="optional-model-absent-allow"),
    pytest.param(cv.AtMost(path=["opt_model", "max_price"], max=10, required=False),
                 {"opt_model": {"max_price": 11}}, False, id="optional-model-deny"),
    pytest.param(cv.Equals(path=["tree", "label"], value="root"), {"tree": {"label": "root"}}, True,
                 id="recursive-model-first-level-allow"),
]


@pytest.mark.parametrize(("constraint", "arguments_dict", "expected"), CONSTRAINT_CASE_LIST)
def test_caveat_constraint(token, constraint, arguments_dict, expected):
    assert is_allowed(restrict(token, [constraint]), arguments_dict) is expected


@pytest.mark.parametrize(("constraint", "arguments_dict", "expected"), CONSTRAINT_CASE_LIST)
def test_grant_constraint(root_key_pair, constraint, arguments_dict, expected):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                                 constraints=[constraint])]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT),
                         root_key_pair)
    assert is_allowed(grant_token, arguments_dict) is expected


@pytest.mark.parametrize(
    ("arguments_dict", "expected"),
    [({}, True), ({"limit": 100}, True), ({"limit": 101}, False)],
)
def test_optional_constraint(token, arguments_dict, expected):
    # required=False: "if present, then at most 100"
    caveat_token = restrict(token, [cv.AtMost(path=["limit"], max=100, required=False)])
    assert is_allowed(caveat_token, arguments_dict) is expected


def test_constraint_only_applies_to_its_tool(token):
    caveat_token = restrict(token, [cv.Equals(path=["customer"], value="alice")])
    assert not is_allowed(caveat_token, {"customer": "bob"})
    assert is_allowed(caveat_token, {"customer": "bob"}, tool_name=DELETE_TOOL_NAME)


def test_unlisted_tool_is_denied_by_caveat_block(token):
    assert is_allowed(token, {}, tool_name=UNLISTED_TOOL_NAME)
    assert not is_allowed(restrict(token, []), {}, tool_name=UNLISTED_TOOL_NAME)


def test_grant_block_grants_only_listed_tools(root_key_pair):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT),
                         root_key_pair)
    assert is_allowed(grant_token, {})
    assert not is_allowed(grant_token, {}, tool_name=DELETE_TOOL_NAME)


def test_constraints_combine_with_and(token):
    caveat_token = restrict(token, [cv.Equals(path=["customer"], value="alice"),
                                    cv.AtMost(path=["limit"], max=100)])
    assert is_allowed(caveat_token, {"customer": "alice", "limit": 50})
    assert not is_allowed(caveat_token, {"customer": "bob", "limit": 50})
    assert not is_allowed(caveat_token, {"customer": "alice", "limit": 150})


@pytest.mark.parametrize(("offset", "expected"), [(timedelta(hours=1), True),
                                                  (timedelta(hours=-1), False)])
def test_expiry(token, offset, expected):
    caveat_token = restrict(token, [], expires_at=datetime.now(tz=UTC) + offset)
    assert is_allowed(caveat_token, {}) is expected


def test_expiry_with_an_offset_is_written_in_utc():
    expires_at = datetime(2026, 6, 30, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    source = str(cv.compile_caveat_block(policy_list, SCHEMA_BY_TOOL_DICT,
                                         expires_at=expires_at))
    assert "check if time($t), $t <= 2026-06-30T12:00:00Z;" in source


def test_expired_token_failure_is_expiry_check(token, root_key_pair):
    expired_at = datetime.now(tz=UTC) - timedelta(hours=1)
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT,
                                                expires_at=expired_at), root_key_pair)
    for expired_token in (restrict(token, [], expires_at=expired_at), grant_token):
        failed_check_list = get_failed_check_list(expired_token, {})
        assert any(cv.is_expiry_check(check) for check in failed_check_list)


def test_constraint_failure_is_not_expiry_check(token):
    caveat_token = restrict(token, [cv.Equals(path=["customer"], value="alice")],
                            expires_at=datetime.now(tz=UTC) + timedelta(hours=1))
    failed_check_list = get_failed_check_list(caveat_token, {"customer": "bob"})
    assert len(failed_check_list) == 1
    assert not cv.is_expiry_check(failed_check_list[0])


def test_failed_check_list_splits_checks(token):
    # sources containing ", " must not be split
    caveat_token = token.append(BlockBuilder(
        'check if mcp:arg(["customer"], $v), ["a, b"].contains($v); check if false;'))
    failed_check_list = get_failed_check_list(caveat_token, {"customer": "bob"})
    assert failed_check_list == ['check if mcp:arg(["customer"], $v), ["a, b"].contains($v)',
                                 "check if false"]


@pytest.mark.parametrize("check_source", [
    "check if time($t), $t <= 2026-01-01T00:00:00Z",
])
def test_is_expiry_check_accepts_compiled_shape(check_source):
    assert cv.is_expiry_check(check_source)


@pytest.mark.parametrize("check_source", [
    "check if time($x), $x <= 2026-01-01T00:00:00Z",
    "check if time($t), $t < 2026-01-01T00:00:00Z",
    "check if time($t), $t <= 2026-01-01T00:00:00Z, false",
    "check if false or time($t), $t <= 2026-01-01T00:00:00Z",
])
def test_is_expiry_check_rejects_other_shapes(check_source):
    assert not cv.is_expiry_check(check_source)


LISTING_CONSTRAINT_LIST = [
    cv.Equals(path=["customer"], value="alice"),
    cv.OneOf(path=["status"], values=["open"]),
    cv.AtMost(path=["limit"], max=100),
    cv.AtMost(path=["limit"], max=100, required=False),
    cv.DateRange(path=["since"], after=START),
    cv.AllItemsIn(path=["status_list"], values=["open"]),
    cv.Forbid(path=["customer"], value="bob"),
]


@pytest.mark.parametrize("constraint", LISTING_CONSTRAINT_LIST)
def test_listing_passes_argument_constraints(token, root_key_pair, constraint):
    assert is_listed(restrict(token, [constraint]))
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                                 constraints=[constraint])]
    assert is_listed(verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT),
                            root_key_pair))


def test_listing_hides_tool_removed_by_caveat_block(token):
    caveat_token = restrict(token, [cv.Equals(path=["customer"], value="alice")])
    assert is_listed(caveat_token, tool_name=DELETE_TOOL_NAME)
    assert not is_listed(caveat_token, tool_name=UNLISTED_TOOL_NAME)


def test_listing_hides_ungranted_tool(root_key_pair):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT),
                         root_key_pair)
    assert not is_listed(grant_token, tool_name=DELETE_TOOL_NAME)


def test_listing_hides_tools_of_expired_token(token):
    caveat_token = restrict(token, [], expires_at=datetime.now(tz=UTC) - timedelta(hours=1))
    assert not is_listed(caveat_token)


def test_listing_hides_tool_with_raw_argument_check(token):
    # raw Datalog without the listing alternative fails closed
    caveat_token = token.append(BlockBuilder('check if mcp:arg(["customer"], "alice");'))
    assert not is_listed(caveat_token)
    assert is_allowed(caveat_token, {"customer": "alice"})


def test_listing_fact_in_appended_block_does_not_pass_grant_checks(root_key_pair):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                                 constraints=[cv.Equals(path=["customer"], value="alice")])]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT),
                         root_key_pair)
    forged_token = grant_token.append(BlockBuilder("mcp:listing(true);"))
    assert not is_allowed(forged_token, {"customer": "bob"})


def test_grant_block_user_fact(root_key_pair):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    grant_token = verify(cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT,
                                                user="alice"), root_key_pair)
    authorizer = ts.authorize_call(grant_token, SERVER_NAME, QUERY_TOOL_NAME, {},
                                   QUERY_SCHEMA)
    fact_list = authorizer.query(Rule("subject($u) <- user($u)"))
    assert [fact.terms[0] for fact in fact_list] == ["alice"]


@pytest.mark.parametrize("user", ["", 5])
def test_invalid_user_is_rejected(user):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME)]
    with pytest.raises(ValueError):
        cv.compile_grant_block(policy_list, SCHEMA_BY_TOOL_DICT, user=user)


@pytest.mark.parametrize(
    "constraint",
    [
        pytest.param(cv.Equals(path=["no_such_argument"], value="x"), id="unknown-path"),
        pytest.param(cv.Equals(path=["filter"], value="x"), id="equals-on-object"),
        pytest.param(cv.AtMost(path=["customer"], max=10), id="at-most-on-string"),
        pytest.param(cv.AtMost(path=["limit"], max=Decimal("1.5")), id="non-integral-int-bound"),
        pytest.param(cv.AtMost(path=["amount"], max=Decimal("0.0000001")), id="unscalable-bound"),
        pytest.param(cv.DateRange(path=["customer"], after=START), id="date-range-on-string"),
        pytest.param(cv.DateRange(path=["since"]), id="date-range-without-bounds"),
        pytest.param(cv.DateRange(path=["since"], after="2026-01-01T00:00:00.9Z"),
                     id="sub-second-bound"),
        pytest.param(cv.AllItemsIn(path=["customer"], values=["x"]), id="all-items-on-string"),
        # numbers on non-numeric arguments: `5` and `5.0` project differently
        pytest.param(cv.Equals(path=["untyped"], value=5), id="equals-number-on-untyped"),
        pytest.param(cv.OneOf(path=["untyped"], values=[5, 6]), id="one-of-number-on-untyped"),
        pytest.param(cv.Forbid(path=["untyped"], value=Decimal(5)), id="forbid-number-on-untyped"),
        pytest.param(cv.Forbid(path=["customer"], value=5), id="forbid-number-on-string"),
        pytest.param(cv.AllItemsIn(path=["untyped_list"], values=[5]),
                     id="all-items-number-on-untyped"),
        # untyped or "one or many" paths: a scalar constraint has no meaning
        # for a container there
        pytest.param(cv.Forbid(path=["untyped"], value="x"), id="forbid-string-on-untyped"),
        pytest.param(cv.Equals(path=["untyped"], value=True), id="equals-bool-on-untyped"),
        pytest.param(cv.AllItemsIn(path=["untyped_list"], values=["x"]),
                     id="all-items-on-untyped-items"),
        pytest.param(cv.Forbid(path=["one_or_many"], value="x"), id="forbid-on-one-or-many"),
        pytest.param(cv.Equals(path=["one_or_many"], value="x", required=False),
                     id="optional-equals-on-one-or-many"),
        pytest.param(cv.AllItemsIn(path=["nested_list"], values=["x"]),
                     id="all-items-on-nested-list"),
        # a real union stays untyped
        pytest.param(cv.AtMost(path=["int_or_str"], max=5), id="at-most-on-int-or-str"),
        pytest.param(cv.Equals(path=["int_or_str"], value=5), id="equals-number-on-int-or-str"),
        # deeper levels of a recursive model stay unresolved
        pytest.param(cv.Equals(path=["tree", "children", 0, "label"], value="leaf"),
                     id="recursive-model-second-level"),
    ],
)
def test_invalid_constraint_is_rejected_at_compile_time(constraint):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                                 constraints=[constraint])]
    with pytest.raises(ValueError):
        cv.compile_caveat_block(policy_list, SCHEMA_BY_TOOL_DICT)


def test_missing_schema_is_rejected():
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool="unknown_tool",
                                 constraints=[cv.Equals(path=["x"], value=1)])]
    with pytest.raises(ValueError):
        cv.compile_caveat_block(policy_list, SCHEMA_BY_TOOL_DICT)


def test_empty_caveat_block_is_rejected():
    with pytest.raises(ValueError):
        cv.compile_caveat_block([], SCHEMA_BY_TOOL_DICT)


def compile_one(constraint):
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                                 constraints=[constraint])]
    return cv.compile_caveat_block(policy_list, SCHEMA_BY_TOOL_DICT)


@pytest.mark.parametrize(("build", "code"), [
    (lambda: cv.ToolPolicy(server="", tool=QUERY_TOOL_NAME), errors.INVALID_PARAMETER),
    (lambda: cv.MaxItems(path=["x"], max=-1), errors.INVALID_PARAMETER),
    (lambda: cv.EmailInDomain(path=["x"], domains=["example.com"], include_subdomains=1),
     errors.INVALID_PARAMETER),
    (lambda: cv.EmailInDomain(path=["x"], domains=["ex\u00e4mple.com"]), errors.PARAMETER_GRAMMAR),
    (lambda: cv.Equals(path=["x"], value='a"b'), errors.PARAMETER_RULE),
    (lambda: cv.compile_caveat_block([], SCHEMA_BY_TOOL_DICT), errors.EMPTY_BLOCK),
    (lambda: cv.compile_grant_block([], SCHEMA_BY_TOOL_DICT), errors.EMPTY_BLOCK),
    # the projection emits indexes from 0 to 2^53 - 1 only
    (lambda: cv.AtMost(path=["status_list", -1], max=5), errors.INVALID_PARAMETER),
    (lambda: cv.AtMost(path=["status_list", 2**53], max=5), errors.INVALID_PARAMETER),
    (lambda: cv.AtMost(path=["status_list", True], max=5), errors.INVALID_PARAMETER),
    # a Python set merges True with 1: a mix would lose a value
    (lambda: cv.OneOf(path=["limit"], values=[True, 2]), errors.INVALID_PARAMETER),
    (lambda: cv.AllItemsIn(path=["status_list"], values=[False, Decimal("0.5")]),
     errors.INVALID_PARAMETER),
    (lambda: compile_one(cv.Between(path=["limit"], min=10, max=1)), errors.EMPTY_RANGE),
    (lambda: compile_one(cv.Between(path=["amount"], min=Decimal("1.5"), max=Decimal("1.25"))),
     errors.EMPTY_RANGE),
    (lambda: compile_one(cv.DateRange(path=["since"], after=END, before=START)),
     errors.EMPTY_RANGE),
    # whole seconds only: a truncated value would pass later calls too
    (lambda: compile_one(cv.DateRange(path=["since"], after="2026-01-01T00:00:00.9Z")),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: compile_one(cv.Equals(path=["since"], value="2026-01-01T12:00:00.5Z")),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: compile_one(cv.OneOf(path=["since"], values=[START, "2026-01-01T12:00:00.5Z"])),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: compile_one(cv.Forbid(path=["since"], value="2026-01-01T12:00:00.5Z")),
     errors.SUB_SECOND_DATE_TIME),
    # a datetime is a date only when it names an instant in whole seconds:
    # naive and sub-second ones are refused, not kept as their text
    (lambda: cv.DateRange(path=["since"], after=datetime(2026, 1, 1)),  # noqa: DTZ001
     errors.UNPROJECTABLE_VALUE),
    (lambda: cv.Equals(path=["since"], value=datetime(2026, 1, 1)),  # noqa: DTZ001
     errors.UNPROJECTABLE_VALUE),
    (lambda: cv.OneOf(path=["since"], values=[START, datetime(2026, 1, 2)]),  # noqa: DTZ001
     errors.UNPROJECTABLE_VALUE),
    (lambda: cv.Forbid(path=["since"], value=datetime(1969, 12, 31, tzinfo=UTC)),
     errors.UNPROJECTABLE_VALUE),
    (lambda: cv.Equals(path=["since"], value=START.replace(microsecond=5)),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: cv.DateRange(path=["since"], before=START.replace(microsecond=5)),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: cv.AllItemsIn(path=["status_list"], values=[START.replace(microsecond=5)]),
     errors.SUB_SECOND_DATE_TIME),
    # one text both as a string and as a date: the core would read one string
    (lambda: cv.OneOf(path=["since"], values=["2026-01-01T00:00:00Z", START]),
     errors.INVALID_PARAMETER),
    # a date never equals the string term of an argument without `date-time`
    (lambda: compile_one(cv.Equals(path=["customer"], value=START)), errors.WRONG_TYPE),
    (lambda: compile_one(cv.Forbid(path=["customer"], value=START)), errors.WRONG_TYPE),
    (lambda: compile_one(cv.OneOf(path=["customer"], values=["a", START])), errors.WRONG_TYPE),
    # past the microsecond, which `datetime` drops
    (lambda: compile_one(cv.DateRange(path=["since"], after="2026-01-01T12:00:00.0000001Z")),
     errors.SUB_SECOND_DATE_TIME),
    (lambda: compile_one(cv.Equals(path=["since"], value="2026-01-01T12:00:00.0000001+02:00")),
     errors.SUB_SECOND_DATE_TIME),
    # more digits than the 28 of the default decimal context: not rounded
    (lambda: compile_one(cv.AtMost(path=["amount"],
                                   max=Decimal("0.99999999999999999999999999999"))),
     errors.UNPROJECTABLE_VALUE),
    (lambda: compile_one(cv.AtMost(path=["amount"],
                                   max=Decimal("12345678901234567890123.0000001"))),
     errors.UNPROJECTABLE_VALUE),
])
def test_refusal_has_a_code(build, code):
    with pytest.raises(errors.PolicyError) as error_info:
        build()
    assert error_info.value.code == code


def test_string_stays_a_string_beside_a_date_of_the_same_text(token):
    # the dates of a policy are read constraint by constraint: a string
    # elsewhere with a date's text is no date (a date would never equal the
    # argument's string, and the forbidden string would pass)
    caveat_token = restrict(token, [
        cv.Forbid(path=["customer"], value="2026-01-01T00:00:00Z"),
        cv.Equals(path=["since"], value=START, required=False),
    ])

    assert not is_allowed(caveat_token, {"customer": "2026-01-01T00:00:00Z"})
    assert is_allowed(caveat_token, {"customer": "alice", "since": "2026-01-01T00:00:00Z"})


def test_date_time_with_a_fraction_of_zeros_compiles():
    for text in ("2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.0000000Z"):
        assert compile_one(cv.DateRange(path=["since"], after=text)) is not None


def test_long_decimal_is_quoted_exactly():
    value = Decimal("0.1000000000000000000000000000000001")
    assert cv.quote_value(value) == "0.1000000000000000000000000000000001"
    assert cv.quote_value(Decimal("1.50")) == "1.5"


def test_between_accepts_equal_bounds():
    compile_one(cv.Between(path=["limit"], min=5, max=5))
    compile_one(cv.DateRange(path=["since"], after=START, before=START))


def test_all_items_in_needs_an_array_only_argument():
    # on `string | string[]`, a string would be no item: nothing would check it
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=QUERY_TOOL_NAME,
                           constraints=[cv.AllItemsIn(path=["to"], values=["a"])])
    schema = {"type": "object", "properties": {"to": {"type": ["string", "array"],
                                                      "items": {"type": "string"}}}}
    with pytest.raises(errors.PolicyError) as error_info:
        cv.compile_caveat_block([policy], {(SERVER_NAME, QUERY_TOOL_NAME): schema})
    assert error_info.value.code == errors.WRONG_TYPE
