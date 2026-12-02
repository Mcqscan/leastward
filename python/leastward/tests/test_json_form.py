"""Tests for the JSON form of the caveat model (`leastward.caveats.json_form`).

Intention:
    Check that every constraint type parses from JSON into the matching
    caveat object, that malformed JSON raises `ValueError` (parameters the
    typed string constraints refuse as `PolicyFormatError`), that numeric
    bounds stay exact, that `get_argument_list()` flattens an `inputSchema`
    into constraint targets with the right kinds, offered types (per kind,
    item types for arrays of strings, no `forbid` on strings), `format` and
    suggested types (by format, then name, then kind), and that
    `get_unconstrained_argument_list()` reports the arguments with a format
    or name suggestion and no constraint. `constraint_to_json()` gives back
    the JSON form, with every key of the type. Refusal messages quote values,
    keys and paths as Python's `repr` writes them.

Usage tips:
    uv run pytest tests/test_json_form.py -v
"""

from datetime import UTC, datetime
from decimal import Decimal

import pytest
from leastward.caveats import caveats as cv
from leastward.caveats import json_form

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
         cv.Equals(path=["customer"], value="alice")),
        ({"type": "one_of", "path": ["customer"], "values": ["a", "b"], "required": False},
         cv.OneOf(path=["customer"], values=["a", "b"], required=False)),
        ({"type": "at_most", "path": ["amount"], "max": "0.1"},
         cv.AtMost(path=["amount"], max=Decimal("0.1"))),
        ({"type": "at_most", "path": ["amount"], "max": 0.1},
         cv.AtMost(path=["amount"], max=Decimal("0.1"))),
        ({"type": "at_least", "path": ["limit"], "min": 10},
         cv.AtLeast(path=["limit"], min=Decimal(10))),
        ({"type": "between", "path": ["limit"], "min": 1, "max": 5},
         cv.Between(path=["limit"], min=Decimal(1), max=Decimal(5))),
        ({"type": "date_range", "path": ["since"], "after": "2026-01-01T00:00:00Z"},
         cv.DateRange(path=["since"], after="2026-01-01T00:00:00Z", before=None)),
        ({"type": "all_items_in", "path": ["status_list"], "values": ["open"]},
         cv.AllItemsIn(path=["status_list"], values=["open"])),
        ({"type": "forbid", "path": ["customer"], "value": "bob"},
         cv.Forbid(path=["customer"], value="bob")),
        ({"type": "email_in_domain", "path": ["to"], "domains": ["Foo.com"]},
         cv.EmailInDomain(path=["to"], domains=["foo.com"])),
        ({"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"],
          "include_subdomains": True, "required": False},
         cv.EmailInDomain(path=["to"], domains=["foo.com"], include_subdomains=True,
                          required=False)),
        ({"type": "email_list_in_domain", "path": ["to"], "domains": ["foo.com"]},
         cv.EmailListInDomain(path=["to"], domains=["foo.com"])),
        ({"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"]},
         cv.UrlHostIn(path=["url"], hosts=["foo.com"])),
        ({"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "schemes": ["https", "http"], "ports": [8443]},
         cv.UrlHostIn(path=["url"], hosts=["foo.com"], schemes=["https", "http"], ports=[8443])),
        ({"type": "path_beneath", "path": ["file"], "root": "/data/"},
         cv.PathBeneath(path=["file"], root="/data")),
        ({"type": "name_prefix", "path": ["branch"], "prefix": "agent/"},
         cv.NamePrefix(path=["branch"], prefix="agent/")),
        ({"type": "max_length", "path": ["body"], "max": 100, "required": False},
         cv.MaxLength(path=["body"], max=100, required=False)),
        ({"type": "max_items", "path": ["to"], "max": 5},
         cv.MaxItems(path=["to"], max=5)),
        ({"type": "absent", "path": ["cc"]}, cv.Absent(path=["cc"])),
        ({"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "schemes": ["https", "http"], "default_scheme": "HTTP"},
         cv.UrlHostIn(path=["url"], hosts=["foo.com"], schemes=["http", "https"],
                      default_scheme="http")),
        ({"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "default_scheme": None},
         cv.UrlHostIn(path=["url"], hosts=["foo.com"])),
    ],
)
def test_constraint_from_json(json_dict, expected):
    assert json_form.constraint_from_json(json_dict) == expected


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        (cv.Equals(path=["limit"], value=Decimal(100), required=False),
         {"type": "equals", "path": ["limit"], "value": 100, "required": False}),
        (cv.OneOf(path=["status"], values=["b", "c", "a"]),
         {"type": "one_of", "path": ["status"], "values": ["a", "b", "c"], "required": True}),
        (cv.AtMost(path=["amount"], max=Decimal("12.5")),
         {"type": "at_most", "path": ["amount"], "max": "12.5", "required": True}),
        (cv.AtLeast(path=["amount"], min=Decimal("007.50")),
         {"type": "at_least", "path": ["amount"], "min": "7.5", "required": True}),
        (cv.AtLeast(path=["amount"], min=Decimal("1E-6")),
         {"type": "at_least", "path": ["amount"], "min": "0.000001", "required": True}),
        (cv.Between(path=["limit"], min=1, max=5),
         {"type": "between", "path": ["limit"], "min": 1, "max": 5, "required": True}),
        (cv.DateRange(path=["since"], after=datetime(2026, 1, 1, tzinfo=UTC)),
         {"type": "date_range", "path": ["since"], "after": "2026-01-01T00:00:00Z",
          "required": True}),
        (cv.UrlHostIn(path=["url"], hosts=["Foo.com"]),
         {"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "include_subdomains": False, "schemes": ["https"], "required": True}),
        (cv.UrlHostIn(path=["url"], hosts=["foo.com"], schemes=["http"], ports=[8080]),
         {"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "include_subdomains": False, "schemes": ["http"], "ports": [8080], "required": True}),
        (cv.MaxItems(path=["to"], max=5), {"type": "max_items", "path": ["to"], "max": 5}),
        (cv.Absent(path=["cc"]), {"type": "absent", "path": ["cc"]}),
        (cv.UrlHostIn(path=["url"], hosts=["foo.com"], schemes=["https", "http"],
                      default_scheme="http"),
         {"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"],
          "include_subdomains": False, "schemes": ["http", "https"],
          "default_scheme": "http", "required": True}),
    ],
)
def test_constraint_to_json(constraint, expected):
    assert json_form.constraint_to_json(constraint) == expected


@pytest.mark.parametrize(
    "json_dict",
    [
        {"type": "equals", "path": ["x"], "value": "a", "required": False},
        {"type": "all_items_in", "path": ["x"], "values": [1, 2]},
        {"type": "forbid", "path": ["x"], "value": True},
        {"type": "at_least", "path": ["x"], "min": "0.25", "required": True},
        {"type": "at_most", "path": ["x"], "max": "9223372036854.775807", "required": True},
        {"type": "date_range", "path": ["x"], "before": "2026-01-01T00:00:00Z",
         "required": True},
        {"type": "email_in_domain", "path": ["x"], "domains": ["foo.com"],
         "include_subdomains": True, "required": True},
        {"type": "email_list_in_domain", "path": ["x"], "domains": ["foo.com"],
         "include_subdomains": False, "required": False},
        {"type": "path_beneath", "path": ["x"], "root": "/data", "required": True},
        {"type": "name_prefix", "path": ["x"], "prefix": "agent/", "required": True},
        {"type": "max_length", "path": ["x"], "max": 10, "required": True},
    ],
)
def test_constraint_to_json_is_the_inverse_of_from_json(json_dict):
    assert json_form.constraint_to_json(json_form.constraint_from_json(json_dict)) == json_dict


@pytest.mark.parametrize("text", [" 5 ", "1_0", "\u0665", "1e3", "NaN", "Infinity", "+5",
                                  "5.", ".5", "0x10"])
def test_decimal_string_outside_the_grammar_is_refused(text):
    with pytest.raises(json_form.PolicyFormatError, match="not a decimal") as error_info:
        json_form.constraint_from_json({"type": "at_most", "path": ["x"], "max": text})
    assert error_info.value.code == "json_form"


@pytest.mark.parametrize(("text", "expected"), [("5", Decimal(5)), ("-0.5", Decimal("-0.5")),
                                                ("007.10", Decimal("7.1"))])
def test_decimal_string_in_the_grammar_is_read_exactly(text, expected):
    constraint = json_form.constraint_from_json({"type": "at_most", "path": ["x"], "max": text})
    assert constraint.max == expected


def test_long_decimal_bound_is_written_exactly():
    text = "0.1000000000000000000000000000000001"
    constraint = json_form.constraint_from_json({"type": "at_most", "path": ["x"], "max": text})
    assert json_form.constraint_to_json(constraint)["max"] == text


def test_constraint_to_json_rejects_other_objects():
    with pytest.raises(TypeError):
        json_form.constraint_to_json(cv.ToolPolicy(server="s", tool="t"))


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
        pytest.param({"type": "email_in_domain", "path": ["x"]}, id="missing-domains"),
        pytest.param({"type": "email_in_domain", "path": ["x"], "domains": "foo.com"},
                     id="domains-not-a-list"),
        pytest.param({"type": "email_in_domain", "path": ["x"], "domains": [""]},
                     id="empty-domain"),
        pytest.param({"type": "email_in_domain", "path": ["x"], "domains": ["foo.com"],
                      "include_subdomains": 1}, id="bad-include-subdomains"),
        pytest.param({"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"],
                      "ports": ["443"]}, id="port-as-string"),
        pytest.param({"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"],
                      "schemes": []}, id="empty-schemes"),
        pytest.param({"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"],
                      "default_scheme": ""}, id="empty-default-scheme"),
        pytest.param({"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"],
                      "default_scheme": "http"}, id="default-scheme-not-a-scheme"),
        pytest.param({"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"],
                      "default_scheme": ["https"]}, id="default-scheme-not-a-string"),
        pytest.param({"type": "absent", "path": ["x"], "required": False},
                     id="absent-with-required"),
        pytest.param({"type": "absent"}, id="absent-without-path"),
        pytest.param({"type": "path_beneath", "path": ["x"]}, id="missing-root"),
        pytest.param({"type": "max_length", "path": ["x"], "max": "10"}, id="max-as-string"),
        pytest.param({"type": "max_items", "path": ["x"], "max": -1}, id="negative-max"),
        pytest.param({"type": "at_most", "path": ["x", -1], "max": 1}, id="negative-index"),
        pytest.param({"type": "at_most", "path": ["x", 2**53], "max": 1},
                     id="index-out-of-range"),
    ],
)
def test_constraint_from_json_rejects(json_dict):
    with pytest.raises(ValueError):
        json_form.constraint_from_json(json_dict)


@pytest.mark.parametrize(
    "json_dict",
    [
        {"type": "email_in_domain", "path": ["x"], "domains": ["bücher.de"]},
        {"type": "email_in_domain", "path": ["x"], "domains": ["127.0.0.1"]},
        {"type": "url_host_in", "path": ["x"], "hosts": ["foo.com"], "ports": [70000]},
        {"type": "path_beneath", "path": ["x"], "root": "relative/dir"},
        {"type": "name_prefix", "path": ["x"], "prefix": "a..b"},
    ],
)
def test_refused_parameter_is_a_policy_format_error(json_dict):
    with pytest.raises(json_form.PolicyFormatError, match=json_dict["type"]):
        json_form.constraint_from_json(json_dict)


def test_tool_policy_list_from_json():
    policy_list = json_form.tool_policy_list_from_json([
        {"server": "s", "tool": "t",
         "constraints": [{"type": "equals", "path": ["customer"], "value": "alice"}]},
        {"server": "s", "tool": "u"},
    ])
    assert policy_list == [
        cv.ToolPolicy(server="s", tool="t",
                      constraints=[cv.Equals(path=["customer"], value="alice")]),
        cv.ToolPolicy(server="s", tool="u", constraints=[]),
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


MAIL_SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "array", "items": {"type": "string", "format": "email"}},
        "cc": {"type": "array", "items": {"type": "string"}},
        "replyTo": {"type": "string", "format": "email"},
        "recipientList": {"type": "string"},
        "callback_url": {"type": "string"},
        "webhookTarget": {"type": "string"},
        "file_path": {"type": "string"},
        "dir": {"type": "string"},
        "branch": {"type": "string"},
        "subject": {"type": "string"},
        "direction": {"type": "string"},
        "base_price": {"type": "number"},
        "ids": {"type": "array", "items": {"type": "integer"}},
    },
}


def get_argument_by_path(schema_dict):
    return {tuple(argument["path"]): argument
            for argument in json_form.get_argument_list(schema_dict)}


def get_suggestion_list(argument):
    return [(suggestion["type"], suggestion["reason"])
            for suggestion in argument["suggested_types"]]


def test_offered_types_by_kind():
    argument_by_path = get_argument_by_path(MAIL_SCHEMA)
    assert argument_by_path[("subject",)]["constraint_types"] == [
        "equals", "one_of", "email_in_domain", "email_list_in_domain", "url_host_in",
        "path_beneath", "name_prefix", "max_length"]
    assert "forbid" not in argument_by_path[("subject",)]["constraint_types"]
    assert argument_by_path[("cc",)]["constraint_types"] == [
        "all_items_in", "max_items", "email_in_domain", "url_host_in", "path_beneath",
        "name_prefix"]
    assert argument_by_path[("ids",)]["constraint_types"] == ["all_items_in", "max_items"]
    assert argument_by_path[("base_price",)]["constraint_types"] == [
        "equals", "one_of", "at_most", "at_least", "between", "forbid", "total_at_most"]


def test_format_is_reported():
    argument_by_path = get_argument_by_path(MAIL_SCHEMA)
    assert argument_by_path[("replyTo",)]["format"] == "email"
    assert argument_by_path[("to",)]["item_format"] == "email"
    assert "format" not in argument_by_path[("subject",)]


@pytest.mark.parametrize(("path", "expected"), [
    (("to",), [("email_in_domain", "format"), ("all_items_in", "kind"),
               ("max_items", "kind")]),
    (("cc",), [("email_in_domain", "name"), ("all_items_in", "kind"), ("max_items", "kind")]),
    (("replyTo",), [("email_in_domain", "format"), ("email_list_in_domain", "format"),
                    ("one_of", "kind")]),
    (("recipientList",), [("email_in_domain", "name"), ("email_list_in_domain", "name"),
                          ("one_of", "kind")]),
    (("callback_url",), [("url_host_in", "name"), ("one_of", "kind")]),
    (("webhookTarget",), [("url_host_in", "name"), ("one_of", "kind")]),
    (("file_path",), [("path_beneath", "name"), ("one_of", "kind")]),
    (("dir",), [("path_beneath", "name"), ("one_of", "kind")]),
    (("branch",), [("name_prefix", "name"), ("one_of", "kind")]),
    (("subject",), [("one_of", "kind")]),
    (("direction",), [("one_of", "kind")]),
    (("base_price",), [("at_most", "kind")]),
    (("ids",), [("all_items_in", "kind"), ("max_items", "kind")]),
])
def test_suggested_types(path, expected):
    assert get_suggestion_list(get_argument_by_path(MAIL_SCHEMA)[path]) == expected


def test_unconstrained_argument_list():
    policy_list = [cv.ToolPolicy(server="mail", tool="send",
                                 constraints=[cv.EmailInDomain(path=["to"], domains=["foo.com"]),
                                              cv.MaxItems(path=["cc"], max=3)])]
    result_list = json_form.get_unconstrained_argument_list(
        policy_list, {("mail", "send"): MAIL_SCHEMA})
    assert [tuple(result["path"]) for result in result_list] == [
        ("cc",), ("replyTo",), ("recipientList",), ("callback_url",), ("webhookTarget",),
        ("file_path",), ("dir",), ("branch",)]
    assert result_list[0] == {"server": "mail", "tool": "send", "path": ["cc"],
                              "suggested_types": [{"type": "email_in_domain",
                                                   "reason": "name"}]}


def test_unconstrained_argument_list_skips_tools_without_schema():
    policy_list = [cv.ToolPolicy(server="mail", tool="other")]
    assert json_form.get_unconstrained_argument_list(policy_list, {}) == []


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


@pytest.mark.parametrize(
    ("constraint_json", "message"),
    [
        ({"type": None, "path": ["customer"]}, "unknown constraint type: None"),
        ({"path": ["customer"]}, "unknown constraint type: None"),
        ({"type": ["x", 1, True], "path": ["customer"]},
         "unknown constraint type: ['x', 1, True]"),
        ({"type": "equals", "path": ["customer"], "value": "a", "zz": 1, "aa": 2},
         "equals: unknown keys ['aa', 'zz']"),
        ({"type": "at_most", "path": ["limit"], "max": "it's"},
         "'max' is not a decimal number: \"it's\""),
        ({"type": "path_beneath", "path": ["customer"], "root": "data"},
         "path_beneath: root must be an absolute POSIX path: 'data'"),
        ({"type": "equals", "path": ["filter", "nope"], "value": "a"},
         "unknown argument path: ['filter', 'nope']"),
        ({"type": "at_most", "path": ["customer"], "max": 1},
         "numeric bound needs an argument typed integer or number only: ['customer']"),
        ({"type": "date_range", "path": ["since"], "after": "yesterday"},
         "not an RFC 3339 date-time: 'yesterday'"),
    ],
)
def test_messages_quote_values_as_python_does(constraint_json, message):
    # the consent page and agents show these messages: values as Python's
    # repr writes them, not Rust's debug form
    with pytest.raises(ValueError) as raised:
        policy_list = json_form.tool_policy_list_from_json(
            [{"server": "s", "tool": "t", "constraints": [constraint_json]}])
        cv.compile_caveat_block(policy_list, {("s", "t"): SCHEMA})
    assert str(raised.value) == message


def test_missing_schema_message_quotes_names_as_python_does():
    policy_list = [cv.ToolPolicy(server="s", tool="t")]
    with pytest.raises(ValueError, match=r"^no inputSchema for tool: \('s', 't'\)$"):
        cv.compile_caveat_block(policy_list, {})
