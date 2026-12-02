"""
Intention:
    Tests for the parameter rule of the caveat compiler: every string it
    writes into a block (server and tool names, argument path steps, string
    values of `Equals`, `OneOf`, `AllItemsIn` and `Forbid`, the grant's
    `user`, the audience URI) is refused when created if it holds `"`, `\\`
    or a line break, also through the JSON form; with the rule, every
    statement of a compiled block renders as one line and the block's text
    splits exactly into its statements; and a hand-written check whose
    string holds such a character is not recognized by the decompiler.

Implementation details:
    - one schema with a string, an integer and an array of strings; the
      unsafe characters are taken from `cv.UNSAFE_CHARACTERS` one by one.
    - blocks are read back from `block_source` of real tokens, as listings
      and refusals do.

Usage tips:
    uv run pytest tests/test_compiled_text.py -v
"""

import pytest
from agentdiet.biscuit import BlockBuilder, Check, KeyPair
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import decompiler as dc
from agentdiet.caveats import json_form
from agentdiet.tool_schema import tool_schema as ts

SERVER_NAME = "mail"
TOOL_NAME = "send"
SCHEMA = {
    "type": "object",
    "properties": {
        "to": {"type": "array", "items": {"type": "string"}},
        "status": {"type": "string"},
        "limit": {"type": "integer"},
    },
}
SCHEMA_BY_TOOL_DICT = {(SERVER_NAME, TOOL_NAME): SCHEMA}
KEY_PAIR = KeyPair()


def _get_unsafe_text_list():
    return [f"a{character}b" for character in cv.UNSAFE_CHARACTERS]


def _get_bad_constraint_factory_list():
    """Return functions building a constraint around one string parameter."""
    return [
        lambda text: cv.Equals(path=["status"], value=text),
        lambda text: cv.OneOf(path=["status"], values=["open", text]),
        lambda text: cv.AllItemsIn(path=["to"], values=[text]),
        lambda text: cv.Forbid(path=["status"], value=text),
        lambda text: cv.Equals(path=[text], value="x"),
        lambda text: cv.AtMost(path=["filters", text], max=1),
        lambda text: cv.MaxItems(path=[text], max=1),
        lambda text: cv.EmailInDomain(path=[text], domains=["foo.com"]),
        lambda text: cv.NamePrefix(path=[text], prefix="agent/"),
    ]


@pytest.mark.parametrize("text", _get_unsafe_text_list(), ids=repr)
@pytest.mark.parametrize("factory", _get_bad_constraint_factory_list())
def test_unsafe_string_parameter_is_refused(factory, text):
    with pytest.raises(ValueError, match="must not contain"):
        factory(text)


@pytest.mark.parametrize("text", _get_unsafe_text_list(), ids=repr)
def test_unsafe_server_or_tool_name_is_refused(text):
    with pytest.raises(ValueError, match="server name"):
        cv.ToolPolicy(server=text, tool=TOOL_NAME)
    with pytest.raises(ValueError, match="tool name"):
        cv.ToolPolicy(server=SERVER_NAME, tool=text)


@pytest.mark.parametrize("name", ["", None, 1])
def test_empty_or_non_string_name_is_refused(name):
    with pytest.raises(ValueError, match="non-empty string"):
        cv.ToolPolicy(server=name, tool=TOOL_NAME)


def test_unsafe_user_and_resource_uri_are_refused():
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME)
    with pytest.raises(ValueError, match="user"):
        cv.compile_grant_block([policy], SCHEMA_BY_TOOL_DICT, user='alice"')
    with pytest.raises(ValueError, match="resource URI"):
        cv.get_resource_check("https://mcp.example/a\nb")


def test_safe_strings_are_kept():
    # quotes and backslashes are refused, other punctuation and Unicode are not
    for text in ["", "it's", "a;b", "été", "a\tb", "{x}"]:
        assert cv.Equals(path=["status"], value=text).value == text


def test_json_form_reports_unsafe_strings_as_format_errors():
    with pytest.raises(json_form.PolicyFormatError, match="must not contain"):
        json_form.tool_policy_from_json({"server": SERVER_NAME, "tool": TOOL_NAME,
                                         "constraints": [{"type": "equals", "path": ["status"],
                                                          "value": 'a"b'}]})
    with pytest.raises(json_form.PolicyFormatError, match="tool name"):
        json_form.tool_policy_from_json({"server": SERVER_NAME, "tool": "a\\b"})


def test_compiled_statements_render_one_per_line():
    policy = cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=[
        cv.Equals(path=["status"], value="it's; done"),
        cv.OneOf(path=["status"], values=["open", "a;b"], required=False),
        cv.AtMost(path=["limit"], max=5),
        cv.EmailInDomain(path=["to"], domains=["foo.com"]),
        cv.AllItemsIn(path=["to"], values=["x@foo.com"]),
    ])
    token = cv.compile_grant_block([policy], SCHEMA_BY_TOOL_DICT, user="alice;\tbob").build(
        KEY_PAIR.private_key)
    token = token.append(cv.compile_caveat_block([policy], SCHEMA_BY_TOOL_DICT))

    for index, statement_list in enumerate(ts.get_block_statement_list(token)):
        source = token.block_source(index)
        assert source.splitlines() == [statement + ";" for statement in statement_list]
        for statement in statement_list:
            if statement.startswith(("check if ", "reject if ")):
                assert dc.recognize_check(statement, SCHEMA_BY_TOOL_DICT) is not None, statement


@pytest.mark.parametrize("value", ["a\\b", 'a"b', "a\nb", "a\u2028b"])
def test_hand_written_check_with_unsafe_string_is_not_recognized(value):
    block = BlockBuilder()
    block.add_check(Check(
        "check if mcp:server($s), mcp:tool($t), ($s != {s} || $t != {t}) "
        'or mcp:arg(["status"], $v), $v == {value} or mcp:listing(true)',
        {"s": SERVER_NAME, "t": TOOL_NAME, "value": value}))
    (source,) = str(block).rstrip().removesuffix(";").split(";\n")

    assert dc.recognize_check(source, SCHEMA_BY_TOOL_DICT) is None
    assert dc.recognize_check(source.replace(value, "ab"), SCHEMA_BY_TOOL_DICT) is not None
