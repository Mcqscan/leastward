"""Tests for the JSON form of the caveat model (`agentdiet.caveats.json_form`).

Intention:
    Check that every constraint type parses from JSON into the matching
    caveat object, that malformed JSON raises `ValueError`, that numeric
    bounds stay exact, and that `get_argument_list()` flattens an
    `inputSchema` into constraint targets with the right kinds.

Usage tips:
    uv run pytest tests/test_json_form.py -v
"""

from decimal import Decimal

import pytest

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form

SCHEMA = {
    "type": "object",
    "properties": {
        "customer": {"type": "string", "description": "customer id"},
        "limit": {"type": "integer"},
        "amount": {"type": ["number", "null"]},
        "urgent": {"type": "boolean"},
        "since": {"type": "string", "format": "date-time"},
        "status_list": {"type": "array", "items": {"type": "string"}},
        "line_list": {"type": "array", "items": {"type": "object"}},
        "filter": {"type": "object", "properties": {"region": {"type": "string"}}},
        "untyped": {},
        "opt_limit": {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None,
                      "description": "page size"},
        "int_or_str": {"anyOf": [{"type": "integer"}, {"type": "string"}]},
        "model": {"anyOf": [{"$ref": "#/$defs/Filter"}, {"type": "null"}]},
    },
    "$defs": {
        "Filter": {"type": "object", "properties": {"max_price": {"type": "number"}}},
    },
}


@pytest.mark.parametrize(
    ("json_dict", "expected"),
    [
        ({"type": "equals", "path": ["customer"], "value": "alice"},
         cv.Equals(["customer"], "alice")),
        ({"type": "one_of", "path": ["customer"], "values": ["a", "b"], "required": False},
         cv.OneOf(["customer"], {"a", "b"}, False)),
        ({"type": "at_most", "path": ["amount"], "max": "0.1"},
         cv.AtMost(["amount"], Decimal("0.1"))),
        ({"type": "at_most", "path": ["amount"], "max": 0.1},
         cv.AtMost(["amount"], Decimal("0.1"))),
        ({"type": "at_least", "path": ["limit"], "min": 10},
         cv.AtLeast(["limit"], Decimal(10))),
        ({"type": "between", "path": ["limit"], "min": 1, "max": 5},
         cv.Between(["limit"], Decimal(1), Decimal(5))),
        ({"type": "date_range", "path": ["since"], "after": "2026-01-01T00:00:00Z"},
         cv.DateRange(["since"], "2026-01-01T00:00:00Z", None)),
        ({"type": "all_items_in", "path": ["status_list"], "values": ["open"]},
         cv.AllItemsIn(["status_list"], {"open"})),
        ({"type": "forbid", "path": ["customer"], "value": "bob"},
         cv.Forbid(["customer"], "bob")),
    ],
)
def test_constraint_from_json(json_dict, expected):
    assert json_form.constraint_from_json(json_dict) == expected


@pytest.mark.parametrize(
    "json_dict",
    [
        pytest.param("equals", id="not-an-object"),
        pytest.param({"type": "nope", "path": ["x"]}, id="unknown-type"),
        pytest.param({"type": "equals", "value": 1}, id="missing-path"),
        pytest.param({"type": "equals", "path": [], "value": 1}, id="empty-path"),
        pytest.param({"type": "equals", "path": [True], "value": 1}, id="bool-path-step"),
        pytest.param({"type": "equals", "path": ["x"]}, id="missing-value"),
        pytest.param({"type": "equals", "path": ["x"], "value": None}, id="null-value"),
        pytest.param({"type": "one_of", "path": ["x"], "values": []}, id="empty-values"),
        pytest.param({"type": "at_most", "path": ["x"], "max": "ten"}, id="bad-decimal"),
        pytest.param({"type": "at_most", "path": ["x"], "max": True}, id="bool-bound"),
        pytest.param({"type": "at_most", "path": ["x"], "max": 1, "required": "yes"},
                     id="bad-required"),
        pytest.param({"type": "date_range", "path": ["x"], "after": 5}, id="bad-date"),
    ],
)
def test_constraint_from_json_rejects(json_dict):
    with pytest.raises(ValueError):
        json_form.constraint_from_json(json_dict)


def test_tool_policy_list_from_json():
    policy_list = json_form.tool_policy_list_from_json([
        {"server": "s", "tool": "t",
         "constraints": [{"type": "equals", "path": ["customer"], "value": "alice"}]},
        {"server": "s", "tool": "u"},
    ])
    assert policy_list == [
        cv.ToolPolicy("s", "t", [cv.Equals(["customer"], "alice")]),
        cv.ToolPolicy("s", "u", []),
    ]


@pytest.mark.parametrize(
    "json_value",
    [
        pytest.param({}, id="not-a-list"),
        pytest.param([{"tool": "t"}], id="missing-server"),
        pytest.param([{"server": "s", "tool": "t", "constraints": {}}], id="bad-constraints"),
    ],
)
def test_tool_policy_list_from_json_rejects(json_value):
    with pytest.raises(ValueError):
        json_form.tool_policy_list_from_json(json_value)


def test_get_argument_list():
    argument_by_path = {
        tuple(argument["path"]): argument for argument in json_form.get_argument_list(SCHEMA)
    }
    assert {path: argument["kind"] for path, argument in argument_by_path.items()} == {
        ("customer",): "string",
        ("limit",): "integer",
        ("amount",): "number",
        ("urgent",): "boolean",
        ("since",): "date-time",
        ("status_list",): "array",
        ("filter", "region"): "string",
        # nullable union: offered; real union (int_or_str): skipped
        ("opt_limit",): "integer",
        # optional nested model, through its reference
        ("model", "max_price"): "number",
    }
    assert argument_by_path[("status_list",)]["item_kind"] == "string"
    assert argument_by_path[("customer",)]["description"] == "customer id"
    assert argument_by_path[("opt_limit",)]["description"] == "page size"
    assert argument_by_path[("since",)]["constraint_types"] == ["date_range"]


def test_parsed_policy_compiles():
    policy_list = json_form.tool_policy_list_from_json([
        {"server": "s", "tool": "t", "constraints": [
            {"type": "at_most", "path": ["limit"], "max": "100"},
            {"type": "at_most", "path": ["amount"], "max": "12.5"},
        ]},
    ])
    source = str(cv.compile_caveat_block(policy_list, {("s", "t"): SCHEMA}))
    assert "$v <= 100" in source
    assert "$v <= 12500000" in source
