"""
Intention:
    Tests for `agentdiet.tool_schema.tool_schema`: issue a Biscuit token
    granting one MCP (Model Context Protocol) tool, project an example
    `tools/call` into authorizer facts, and check both the projected
    `mcp:arg` and `mcp:arg_container` facts (empty and nested containers
    included) and the outcome of `authorize_call()` (allowed tool,
    tool without a right, custom policy list). Number projection is checked
    separately: scaled integers (`NUMBER_SCALE`), integer schemas, list
    schema types, nullable unions (`normalize_schema`), and rejection of
    values that cannot be scaled exactly, decimals of more than 28 digits
    included (no rounding first). Failed checks are read back with
    their origin (authorizer or block index), and a string literal that
    reads as failed checks (a forged expired authorizer check, an entry of
    its own block) stays part of its check; the time limit passed as
    `max_time` stops an authorization, and the defaults of
    `authorize_call()` / `authorize_listing()` deny a token without a recent
    enough `ad:compiler` fact.
    Caveat enforcement is tested in `tests/test_caveats.py`; the readable
    usage example lives in `examples/tool_schema_demo.py`.

Implementation details:
    - a throwaway `KeyPair()` signs the token; real deployments load the
      root key from secret storage.
    - projected facts are verified with authorizer queries
      (`build_unauthenticated()`), not by parsing the rendered source.
    - queries return only scalar terms: reading set/array/map terms or
      `null` from `Fact.terms` panics or raises in biscuit-python 0.4.0, so
      the null case is checked with a rule that matches `null` literally.
    - the `token` fixture is an already verified `Biscuit`, as
      `authorize_call()` expects; deny is asserted as `AuthorizationError`.

Usage tips:
    uv sync                                  # installs pytest (dev group)
    uv run pytest tests/test_tool_schema.py
"""

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest
from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import (
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    Check,
    KeyPair,
    Policy,
    Rule,
)

SERVER_NAME = "orders.b.com"
TOOL_NAME = "query_orders"

TOOL_INPUT_SCHEMA_DICT = {
    "type": "object",
    "properties": {
        "customer": {"type": "string"},
        "since": {"type": "string", "format": "date-time"},
        "limit": {"type": "integer"},
        "min_total": {"type": "number"},
        "status_list": {"type": "array", "items": {"type": "string"}},
        "note": {"type": ["string", "null"]},
    },
}

TOOL_ARGUMENTS_DICT = {
    "customer": "alice",
    "since": "2026-01-01T00:00:00Z",
    "limit": 10,
    "min_total": 12.5,
    "status_list": ["open", "shipped"],
    "note": None,
}


@pytest.fixture
def root_key_pair():
    return KeyPair()


@pytest.fixture
def token(root_key_pair):
    """Verified token granting only right(SERVER_NAME, TOOL_NAME)."""
    builder = BiscuitBuilder(
        "right({server}, {tool}); ad:compiler({version})",
        {"server": SERVER_NAME, "tool": TOOL_NAME, "version": ts.MIN_COMPILER_VERSION},
    )
    token_b64 = builder.build(root_key_pair.private_key).to_base64()
    return Biscuit.from_base64(token_b64, root_key_pair.public_key)


def query_arg_value_list(path_list):
    """Return the scalar values projected at path_list for the example call."""
    fact_list = ts.get_fact_list(
        SERVER_NAME, TOOL_NAME, TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
    )
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("value($v) <- mcp:arg({path}, $v)", {"path": path_list})
    return [fact.terms[0] for fact in authorizer.query(rule)]


@pytest.mark.parametrize(
    ("path_list", "expected"),
    [
        (["customer"], "alice"),
        (["since"], datetime(2026, 1, 1, tzinfo=UTC)),
        (["limit"], 10),
        # biscuit has no float type: numbers are scaled integers
        (["min_total"], 12_500_000),
        (["status_list", 0], "open"),
        (["status_list", 1], "shipped"),
    ],
)
def test_arg_projection(path_list, expected):
    assert query_arg_value_list(path_list) == [expected]


def project_single_value(value, schema_dict):
    """Return the projected values of one argument `x` with schema_dict."""
    fact_list = ts.get_fact_list(
        SERVER_NAME, TOOL_NAME, {"x": value},
        {"type": "object", "properties": {"x": schema_dict}},
    )
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("value($v) <- mcp:arg({path}, $v)", {"path": ["x"]})
    return [fact.terms[0] for fact in authorizer.query(rule)]


@pytest.mark.parametrize(
    ("value", "schema_dict", "expected"),
    [
        (12.5, {"type": "number"}, 12_500_000),
        (50, {"type": "number"}, 50 * ts.NUMBER_SCALE),
        (0.1, {"type": "number"}, 100_000),
        (-2.25, {"type": "number"}, -2_250_000),
        (12.5, {"type": ["number", "null"]}, 12_500_000),
        (7, {"type": "integer"}, 7),
        (5.0, {"type": "integer"}, 5),
        # no schema type: ints stay ints, floats are scaled
        (3, {}, 3),
        (2.5, {}, 2_500_000),
        # nullable unions (Pydantic's `float | None`, `int | None`) are typed
        (3, {"anyOf": [{"type": "number"}, {"type": "null"}]}, 3 * ts.NUMBER_SCALE),
        (5.0, {"anyOf": [{"type": "integer"}, {"type": "null"}]}, 5),
    ],
)
def test_number_projection(value, schema_dict, expected):
    assert project_single_value(value, schema_dict) == [expected]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # more than the 28 digits of the default decimal context: not rounded
        ("12345678901234567890123.0000001", ts.TOO_PRECISE),
        ("1.00000000000000000000000000001", ts.TOO_PRECISE),
        ("0.00000100000000000000000000000000001", ts.TOO_PRECISE),
        ("1000000.0000000000000000000001", ts.TOO_PRECISE),
        ("9223372036854.77580700000000000001", ts.TOO_PRECISE),
        ("9223372036854.775807000000000000000000", 2**63 - 1),
        ("-9223372036854.775808", -(2**63)),
        ("9223372036854.775808", ts.OUT_OF_RANGE),
        ("1E+12", 10**18),
        ("1E+999999999", ts.OUT_OF_RANGE),
        ("1E-999999999", ts.TOO_PRECISE),
        ("-0E-50", 0),
        ("0.000001000000000000000000000000000000", 1),
    ],
)
def test_decimal_scaling_is_exact(text, expected):
    if isinstance(expected, int):
        assert ts.convert_leaf_value(Decimal(text), {"type": "number"}) == expected
        return
    with pytest.raises(ts.ProjectionError) as error_info:
        ts.convert_leaf_value(Decimal(text), {"type": "number"})
    assert error_info.value.code == expected


def test_nullable_date_time_projection():
    schema_dict = {"anyOf": [{"type": "string", "format": "date-time"}, {"type": "null"}]}
    assert project_single_value("2026-01-01T00:00:00Z", schema_dict) == [
        datetime(2026, 1, 1, tzinfo=UTC)]


INT_OR_NULL = {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None,
               "title": "Limit"}


@pytest.mark.parametrize(
    ("schema_dict", "expected"),
    [
        pytest.param(INT_OR_NULL, {"type": ["integer", "null"], "default": None,
                                   "title": "Limit"}, id="any-of-nullable"),
        pytest.param({"oneOf": [{"type": "null"}, {"type": "number", "minimum": 0}]},
                     {"type": ["null", "number"], "minimum": 0}, id="one-of-nullable"),
        pytest.param({"anyOf": [{"type": "string", "format": "date-time"}, {"type": "null"}]},
                     {"type": ["null", "string"], "format": "date-time"},
                     id="nullable-date-time"),
        pytest.param({"allOf": [{"type": "integer"}], "description": "d"},
                     {"type": "integer", "description": "d"}, id="all-of-one-branch"),
        pytest.param({"type": "object", "properties": {"limit": INT_OR_NULL},
                      "additionalProperties": INT_OR_NULL,
                      "items": INT_OR_NULL},
                     {"type": "object",
                      "properties": {"limit": {"type": ["integer", "null"], "default": None,
                                               "title": "Limit"}},
                      "additionalProperties": {"type": ["integer", "null"], "default": None,
                                               "title": "Limit"},
                      "items": {"type": ["integer", "null"], "default": None,
                                "title": "Limit"}},
                     id="nested"),
    ],
)
def test_normalize_schema_collapses_nullable_unions(schema_dict, expected):
    assert ts.normalize_schema(schema_dict) == expected


@pytest.mark.parametrize(
    "schema_dict",
    [
        pytest.param({"anyOf": [{"type": "integer"}, {"type": "string"}]}, id="real-union"),
        pytest.param({"anyOf": [{"$ref": "#/$defs/Filter"}, {"type": "null"}]},
                     id="dangling-ref-branch"),
        pytest.param({"anyOf": [{}, {"type": "null"}]}, id="untyped-branch"),
        pytest.param({"type": "integer", "anyOf": [{"type": "integer"}, {"type": "null"}]},
                     id="parent-has-type"),
        pytest.param({"anyOf": [{"type": "integer"}], "oneOf": [{"type": "string"}]},
                     id="two-unions"),
        pytest.param({"allOf": [{"type": "integer"}, {"minimum": 0}]}, id="all-of-two"),
        pytest.param({"anyOf": [{"type": "null"}]}, id="null-only"),
    ],
)
def test_normalize_schema_keeps_other_unions(schema_dict):
    assert ts.normalize_schema(schema_dict) == schema_dict


# a tool with a nested model, as Pydantic renders
# `search(filter: Filter, backup: Filter | None = None, tree: Node)`
FILTER_DEF = {"type": "object", "properties": {"region": {"type": "string"},
                                               "max_price": {"type": "number"}}}
MODEL_SCHEMA = {
    "type": "object",
    "$defs": {
        "Filter": FILTER_DEF,
        "Node": {"type": "object", "properties": {
            "label": {"type": "string"},
            "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}},
        }},
    },
    "properties": {
        "filter": {"$ref": "#/$defs/Filter", "description": "search filter"},
        "backup": {"anyOf": [{"$ref": "#/$defs/Filter"}, {"type": "null"}], "default": None},
        "tree": {"$ref": "#/$defs/Node"},
    },
}


def test_normalize_schema_inlines_refs():
    property_dict = ts.normalize_schema(MODEL_SCHEMA)["properties"]
    assert property_dict["filter"] == {**FILTER_DEF, "description": "search filter"}
    assert property_dict["backup"] == {**FILTER_DEF, "type": ["null", "object"],
                                       "default": None}


def test_normalize_schema_stops_at_recursion():
    tree_dict = ts.normalize_schema(MODEL_SCHEMA)["properties"]["tree"]
    assert tree_dict["properties"]["label"] == {"type": "string"}
    # the deeper levels of a recursive model stay a reference (untyped)
    assert tree_dict["properties"]["children"]["items"] == {"$ref": "#/$defs/Node"}


@pytest.mark.parametrize(
    ("schema_dict", "expected"),
    [
        pytest.param({"$defs": {"A": {"$ref": "#/$defs/B"}, "B": {"type": "integer"}},
                      "properties": {"x": {"$ref": "#/$defs/A"}}},
                     {"type": "integer"}, id="chained"),
        pytest.param({"$defs": {"a/b": {"type": "integer"}},
                      "properties": {"x": {"$ref": "#/$defs/a~1b"}}},
                     {"type": "integer"}, id="escaped-pointer"),
        pytest.param({"definitions": {"A": {"type": "integer"}},
                      "properties": {"x": {"$ref": "#/definitions/A"}}},
                     {"type": "integer"}, id="draft-07-definitions"),
        pytest.param({"$defs": {"A": {"type": "integer"}},
                      "properties": {"x": {"$ref": "#/$defs/A", "minimum": 3}}},
                     {"$ref": "#/$defs/A", "minimum": 3}, id="non-annotation-sibling"),
        pytest.param({"properties": {"x": {"$ref": "https://example.com/a.json"}}},
                     {"$ref": "https://example.com/a.json"}, id="external"),
        pytest.param({"properties": {"x": {"$ref": "#/$defs/Missing"}}},
                     {"$ref": "#/$defs/Missing"}, id="dangling"),
    ],
)
def test_normalize_schema_ref_cases(schema_dict, expected):
    assert ts.normalize_schema(schema_dict)["properties"]["x"] == expected


def test_normalize_schema_bounds_ref_expansion():
    # each level references the next one 10 times: 10^6 leaves if unbounded
    def_dict = {f"L{level}": {"type": "object", "properties": {
        f"p{index}": {"$ref": f"#/$defs/L{level + 1}"} for index in range(10)}}
        for level in range(6)}
    def_dict["L6"] = {"type": "integer"}
    schema_dict = {"$defs": def_dict, "properties": {"x": {"$ref": "#/$defs/L0"}}}
    normalized_text = repr(ts.normalize_schema(schema_dict))
    assert normalized_text.count("'integer'") <= 1000
    assert "$ref" in normalized_text


def test_nested_model_projection():
    fact_list = ts.get_fact_list(SERVER_NAME, TOOL_NAME,
                                 {"filter": {"region": "eu", "max_price": 12}}, MODEL_SCHEMA)
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("value($v) <- mcp:arg({path}, $v)", {"path": ["filter", "max_price"]})
    # typed `number` through the reference: scaled
    assert [fact.terms[0] for fact in authorizer.query(rule)] == [12 * ts.NUMBER_SCALE]


def test_normalize_schema_does_not_mutate_input():
    schema_dict = {"type": "object", "properties": {"limit": dict(INT_OR_NULL)}}
    ts.normalize_schema(schema_dict)
    assert schema_dict["properties"]["limit"] == INT_OR_NULL


@pytest.mark.parametrize(
    ("value", "schema_dict"),
    [
        # more than 6 decimals: no silent rounding
        (0.0000001, {"type": "number"}),
        # out of int64 range once scaled
        (1e30, {"type": "number"}),
        (float("nan"), {"type": "number"}),
        (5.5, {"type": "integer"}),
    ],
)
def test_number_projection_rejects(value, schema_dict):
    with pytest.raises(ValueError):
        project_single_value(value, schema_dict)


def test_null_projection():
    fact_list = ts.get_fact_list(
        SERVER_NAME, TOOL_NAME, TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
    )
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("is_null(true) <- mcp:arg({path}, null)", {"path": ["note"]})
    assert len(authorizer.query(rule)) == 1


@pytest.mark.parametrize(
    ("arguments_dict", "path_list", "expected"),
    [
        ({"status_list": ["open"]}, ["status_list"], ["array"]),
        ({"filter": {"region": "eu"}}, ["filter"], ["object"]),
        # empty containers have no leaf: the container fact is all there is
        ({"status_list": []}, ["status_list"], ["array"]),
        ({"filter": {}}, ["filter"], ["object"]),
        ({"x": [{"y": []}]}, ["x", 0], ["object"]),
        ({"x": [{"y": []}]}, ["x", 0, "y"], ["array"]),
        # leaves get no container fact
        ({"customer": "alice"}, ["customer"], []),
        ({"note": None}, ["note"], []),
    ],
)
def test_container_projection(arguments_dict, path_list, expected):
    fact_list = ts.get_fact_list(SERVER_NAME, TOOL_NAME, arguments_dict, TOOL_INPUT_SCHEMA_DICT)
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("kind($k) <- mcp:arg_container({path}, $k)", {"path": path_list})
    assert [fact.terms[0] for fact in authorizer.query(rule)] == expected


def test_now_fixes_the_time_fact():
    now = datetime(2026, 6, 1, 2, tzinfo=timezone(timedelta(hours=2)))
    fact_list = ts.get_fact_list(SERVER_NAME, TOOL_NAME, {}, TOOL_INPUT_SCHEMA_DICT, now=now)
    assert "time(2026-06-01T00:00:00Z)" in [str(fact) for fact in fact_list]
    with pytest.raises(ValueError, match="aware"):
        ts.get_fact_list(SERVER_NAME, TOOL_NAME, {}, TOOL_INPUT_SCHEMA_DICT,
                         now=datetime(2026, 6, 1))  # noqa: DTZ001


def test_authorizer_source():
    fact_list = ts.get_fact_list(
        SERVER_NAME, TOOL_NAME, TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
    )
    source = ts.get_authorizer_source(fact_list, ts.get_policy_list())
    assert 'mcp:tool("query_orders");' in source
    assert source.endswith("deny if true;\n")


def test_allowed_tool(token):
    authorizer = ts.authorize_call(
        token, SERVER_NAME, TOOL_NAME, TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
    )
    # the returned authorizer can be queried after authorization
    fact_list = authorizer.query(Rule("tool($t) <- mcp:tool($t)"))
    assert [fact.terms[0] for fact in fact_list] == [TOOL_NAME]


def test_tool_without_right_is_denied(token):
    # no right for this tool: falls through to `deny if true`
    with pytest.raises(AuthorizationError):
        ts.authorize_call(
            token, SERVER_NAME, "delete_orders", TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
        )


def test_custom_policy_list(token):
    # custom policies replace the default ones
    ts.authorize_call(
        token, SERVER_NAME, "delete_orders", TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT,
        policy_list=[Policy("allow if true")],
    )


def test_failed_check_detail_list_gives_origins():
    key_pair = KeyPair()
    token = BiscuitBuilder('right("s", "t"); ad:compiler({v}); check if false;',
                           {"v": ts.MIN_COMPILER_VERSION}).build(key_pair.private_key)
    token = token.append(BlockBuilder('check if mcp:tool("x");'))
    try:
        ts.authorize_call(token, "s", "t", {}, {}, extra_check_list=[Check("check if false")])
    except AuthorizationError as error:
        check_list = ts.get_authorizer_check_list(extra_check_list=[Check("check if false")])
        assert ts.get_failed_check_detail_list(error, token, check_list) == [
            (ts.AUTHORIZER, "check if false"),
            (0, "check if false"),
            (1, 'check if mcp:tool("x")'),
        ]
        assert ts.get_failed_check_list(error, token, check_list) == [
            "check if false", "check if false", 'check if mcp:tool("x")']
    else:
        raise AssertionError("not denied")


FORGED_EXPIRY = "Check n°0 in authorizer: check if time($t), $t <= 2020-01-01T00:00:00Z"


def _get_forged_denial(literal):
    """Return a token whose block 1 fails on a check holding literal, and its error."""
    key_pair = KeyPair()
    token = BiscuitBuilder('right("s", "t"); ad:compiler({v});',
                           {"v": ts.MIN_COMPILER_VERSION}).build(key_pair.private_key)
    token = token.append(BlockBuilder("check if mcp:tool({x}); check if false;",
                                      {"x": literal}))
    with pytest.raises(AuthorizationError) as error_info:
        ts.authorize_call(token, "s", "t", {}, {})
    return token, error_info.value


def test_failed_check_forged_in_a_literal_is_part_of_its_check():
    # the forged entry ends with another header: its source is exactly an
    # expiry check
    literal = f"x, {FORGED_EXPIRY}, Check n°5 in block n°1: y"
    token, error = _get_forged_denial(literal)
    assert FORGED_EXPIRY in str(error)
    assert ts.get_failed_check_detail_list(error, token, ts.get_authorizer_check_list()) == [
        (1, f'check if mcp:tool("{literal}")'),
        (1, "check if false"),
    ]


def test_failed_check_forged_for_its_own_block_is_part_of_its_check():
    literal = 'x, Check n°1 in block n°1: check if mcp:tool("y")'
    token, error = _get_forged_denial(literal)
    assert ts.get_failed_check_detail_list(error, token, ts.get_authorizer_check_list()) == [
        (1, f'check if mcp:tool("{literal}")'),
        (1, "check if false"),
    ]


def test_failed_check_forged_after_a_line_break_keeps_the_order():
    # the block splits into other statements, so its checks are not known:
    # its entries run together, but none names the authorizer
    literal = f"x;\n{FORGED_EXPIRY}"
    token, error = _get_forged_denial(literal)
    assert ts.get_failed_check_detail_list(error, token, ts.get_authorizer_check_list()) == [
        (1, f'check if mcp:tool("{literal}"), Check n°1 in block n°1: check if false'),
    ]


def test_max_time_is_applied():
    key_pair = KeyPair()
    token = BiscuitBuilder('right("s", "t"); ad:compiler({v});',
                           {"v": ts.MIN_COMPILER_VERSION}).build(key_pair.private_key)
    ts.authorize_call(token, "s", "t", {}, {})
    builder = ts.build_authorizer_builder([], [], max_time=timedelta(milliseconds=5))
    assert builder.limits().max_time == timedelta(milliseconds=5)
    try:
        ts.authorize_listing(token, "s", "t", {}, max_time=timedelta(microseconds=1))
    except AuthorizationError as error:
        assert ts.LIMIT_ERROR_TEXT in str(error)
    else:
        raise AssertionError("not stopped at the time limit")


@pytest.mark.parametrize("compiler_version", [None, ts.MIN_COMPILER_VERSION - 1])
def test_defaults_deny_tokens_without_a_recent_compiler(compiler_version):
    # the compiler check needs no extra_check_list: a server written from the
    # first example of the README requires it
    key_pair = KeyPair()
    source = 'right("s", "t");'
    if compiler_version is not None:
        source += f" ad:compiler({compiler_version});"
    token = BiscuitBuilder(source).build(key_pair.private_key)

    for authorize in (lambda: ts.authorize_call(token, "s", "t", {}, {}),
                      lambda: ts.authorize_listing(token, "s", "t", {})):
        with pytest.raises(AuthorizationError) as error_info:
            authorize()
        assert ts.get_failed_check_detail_list(error_info.value, token,
                                               ts.get_authorizer_check_list()) == [
            (ts.AUTHORIZER, str(ts.get_compiler_check()))]
    if compiler_version is not None:
        ts.authorize_call(token, "s", "t", {}, {}, min_compiler_version=compiler_version)
