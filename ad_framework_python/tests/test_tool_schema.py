"""
Intention:
    Tests for `agentdiet.tool_schema.tool_schema`: issue a Biscuit token
    granting one MCP (Model Context Protocol) tool, project an example
    `tools/call` into authorizer facts, and check both the projected
    `mcp:arg` facts and the outcome of `authorize_call()` (allowed tool,
    tool without a right, custom policy list). The readable usage example
    lives in `examples/tool_schema_demo.py`.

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

from datetime import datetime, timezone

import pytest
from biscuit_auth import AuthorizationError, Biscuit, BiscuitBuilder, KeyPair, Policy, Rule

from agentdiet.tool_schema import tool_schema as ts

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
    """verified token granting only right(SERVER_NAME, TOOL_NAME)."""
    builder = BiscuitBuilder(
        "right({server}, {tool})", {"server": SERVER_NAME, "tool": TOOL_NAME}
    )
    token_b64 = builder.build(root_key_pair.private_key).to_base64()
    return Biscuit.from_base64(token_b64, root_key_pair.public_key)


def query_arg_value_list(path_list):
    """return the scalar values projected at path_list for the example call."""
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
        (["since"], datetime(2026, 1, 1, tzinfo=timezone.utc)),
        (["limit"], 10),
        # biscuit has no float type: numbers are projected as strings
        (["min_total"], "12.5"),
        (["status_list", 0], "open"),
        (["status_list", 1], "shipped"),
    ],
)
def test_arg_projection(path_list, expected):
    assert query_arg_value_list(path_list) == [expected]


def test_null_projection():
    fact_list = ts.get_fact_list(
        SERVER_NAME, TOOL_NAME, TOOL_ARGUMENTS_DICT, TOOL_INPUT_SCHEMA_DICT
    )
    authorizer = ts.build_authorizer_builder(fact_list, []).build_unauthenticated()
    rule = Rule("is_null(true) <- mcp:arg({path}, null)", {"path": ["note"]})
    assert len(authorizer.query(rule)) == 1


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
