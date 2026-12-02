"""
Intention:
    Tests for the schema binding: the argument summary of a tool's
    `inputSchema` (`ts.get_argument_summary`: every path through
    `properties`, `additionalProperties` and `items` of the normalized
    schema, with its type set and `format`), its hash (`ts.get_schema_hash`:
    changed by any change of a path, a type set or a format, not by
    descriptions, `enum`, `required`, bounds or property order), the
    `mcp:schema` fact of calls and listings, the binding check of grant
    and caveat blocks (one alternative per `ToolPolicy`) and its
    recognition; and drift:
    a token compiled against one schema denies calls and listings of the
    tool once the schema changes (other tools unaffected), the refusal
    names the cause, `rs.is_tool_listed` raises it only when the binding
    alone hides the tool; the argument list for planners is derived from
    the summary.

Implementation details:
    - drift is simulated by compiling against one schema and authorizing
      with another, as the issuer and the server would after an upstream
      change.

Usage tips:
    uv run pytest tests/test_schema_binding.py -v
"""

import copy

import pytest
from leastward.biscuit import AuthorizationError, Fact, KeyPair, Rule
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import json_form
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

SERVER_NAME = "orders"
TOOL_NAME = "query"
OTHER_TOOL_NAME = "other"
RESOURCE_URI = "https://mcp.example/orders/mcp"
SCHEMA = {
    "type": "object",
    "description": "Query orders.",
    "properties": {
        "amount": {"type": "number", "description": "Upper bound.", "maximum": 1000},
        "status": {"type": "string", "enum": ["open", "shipped"]},
        "since": {"anyOf": [{"type": "string", "format": "date-time"}, {"type": "null"}]},
        "tags": {"type": "array", "items": {"type": "string"}},
        "filters": {"$ref": "#/$defs/Filters"},
        "extra": {},
    },
    "required": ["amount"],
    "$defs": {"Filters": {"type": "object", "additionalProperties": {"type": "integer"}}},
}
OTHER_SCHEMA = {"type": "object", "properties": {"x": {"type": "integer"}}}
SCHEMA_BY_TOOL_DICT = {(SERVER_NAME, TOOL_NAME): SCHEMA,
                       (SERVER_NAME, OTHER_TOOL_NAME): OTHER_SCHEMA}
KEY_PAIR = KeyPair()


def _changed(change):
    """Return a copy of SCHEMA changed in place by change(schema_dict)."""
    schema_dict = copy.deepcopy(SCHEMA)
    change(schema_dict)
    return schema_dict


def _make_token(grant_schema_dict=SCHEMA, caveat=False, caveat_tool_name=TOOL_NAME):
    schema_by_tool_dict = {**SCHEMA_BY_TOOL_DICT, (SERVER_NAME, TOOL_NAME): grant_schema_dict}
    policy_list = [cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME,
                                 constraints=[cv.AtMost(path=["amount"], max=10)]),
                   cv.ToolPolicy(server=SERVER_NAME, tool=OTHER_TOOL_NAME)]
    token = cv.compile_grant_block(policy_list, schema_by_tool_dict).build(KEY_PAIR.private_key)
    if caveat:
        token = token.append(cv.compile_caveat_block(
            [cv.ToolPolicy(server=SERVER_NAME, tool=caveat_tool_name)], schema_by_tool_dict))
    return token


def _is_allowed(token, schema_dict, tool_name=TOOL_NAME, arguments_dict=None):
    try:
        ts.authorize_call(token, SERVER_NAME, tool_name, arguments_dict or {"amount": 5},
                          schema_dict)
    except AuthorizationError:
        return False
    return True


def _is_listed(token, schema_dict, tool_name=TOOL_NAME):
    try:
        ts.authorize_listing(token, SERVER_NAME, tool_name, schema_dict)
    except AuthorizationError:
        return False
    return True


# --- summary and hash


def test_summary_lists_every_path_with_types_and_format():
    assert ts.get_argument_summary(SCHEMA) == [
        {"path": ["amount"], "type": ["number"]},
        {"path": ["status"], "type": ["string"]},
        {"path": ["since"], "type": ["null", "string"], "format": "date-time"},
        {"path": ["tags"], "type": ["array"]},
        {"path": ["tags", 0], "type": ["string"]},
        {"path": ["filters"], "type": ["object"]},
        {"path": ["filters", None], "type": ["integer"]},
        {"path": ["extra"], "type": []},
    ]


@pytest.mark.parametrize("schema_dict", [None, "x", {}, {"type": "object"}])
def test_summary_of_a_schema_without_arguments_is_empty(schema_dict):
    assert ts.get_argument_summary(schema_dict) == []


def test_hash_is_16_bytes():
    schema_hash = ts.get_schema_hash(SCHEMA)

    assert isinstance(schema_hash, bytes)
    assert len(schema_hash) == ts.SCHEMA_HASH_LENGTH == 16


@pytest.mark.parametrize("change", [
    lambda s: s["properties"]["amount"].update(description="Another text."),
    lambda s: s["properties"]["amount"].update(maximum=5),
    lambda s: s["properties"]["status"].update(enum=["open"]),
    lambda s: s.update(required=[]),
    lambda s: s.update(description="Other."),
    lambda s: s.update(properties=dict(reversed(list(s["properties"].items())))),
    lambda s: s["properties"]["status"].update(type=["string"]),
], ids=["description", "bound", "enum", "required", "tool-description", "order", "type-list"])
def test_hash_ignores_what_the_compiler_does_not_read(change):
    assert ts.get_schema_hash(_changed(change)) == ts.get_schema_hash(SCHEMA)


@pytest.mark.parametrize("change", [
    lambda s: s["properties"]["amount"].update(type="integer"),
    lambda s: s["properties"]["status"].update(type=["string", "null"]),
    lambda s: s["properties"]["since"]["anyOf"][0].pop("format"),
    lambda s: s["properties"]["tags"]["items"].update(type="integer"),
    lambda s: s["$defs"]["Filters"]["additionalProperties"].update(type="number"),
    lambda s: s["properties"].update(new={"type": "string"}),
    lambda s: s["properties"].pop("extra"),
    lambda s: s["properties"].update(status={"type": "string", "format": "email"}),
], ids=["number-to-integer", "nullable", "format-removed", "items", "additional", "added",
        "removed", "format-added"])
def test_hash_changes_with_paths_types_and_formats(change):
    assert ts.get_schema_hash(_changed(change)) != ts.get_schema_hash(SCHEMA)


def test_schema_fact_is_in_calls_and_listings():
    fact_source = (f'mcp:schema("{SERVER_NAME}", "{TOOL_NAME}", '
                   f'hex:{ts.get_schema_hash(SCHEMA).hex()})')

    assert fact_source in map(str, ts.get_fact_list(SERVER_NAME, TOOL_NAME, {}, SCHEMA))
    authorizer = ts.authorize_listing(_make_token(), SERVER_NAME, TOOL_NAME, SCHEMA)
    fact_list = authorizer.query(Rule("hash($h) <- mcp:schema($s, $t, $h)"))
    assert [fact.terms[0] for fact in fact_list] == [ts.get_schema_hash(SCHEMA)]


# --- compiled check


def test_every_block_has_one_binding_check_after_its_projection_check():
    token = _make_token(caveat=True)
    expected_list = [(SERVER_NAME, TOOL_NAME, ts.get_schema_hash(SCHEMA)),
                     (SERVER_NAME, OTHER_TOOL_NAME, ts.get_schema_hash(OTHER_SCHEMA))]

    for index, statement_list in enumerate(ts.get_block_statement_list(token)):
        check_list = [statement for statement in statement_list
                      if statement.startswith(("check ", "reject "))]
        recognized_list = [dc.recognize_check(statement) for statement in check_list]
        binding_list = [recognized for recognized in recognized_list
                        if recognized is not None and recognized.kind == dc.SCHEMA_BINDING]
        assert len(binding_list) == 1
        assert recognized_list[1] is binding_list[0]
        # the caveat block holds the policy of TOOL_NAME only
        assert binding_list[0].binding_list == (expected_list if index == 0
                                                else expected_list[:1])


def test_binding_check_with_a_foreign_hash_is_not_recognized():
    source = f'check if mcp:schema("{SERVER_NAME}", "{TOOL_NAME}", hex:abc0)'

    assert dc.recognize_check(source) is None
    assert dc.recognize_check(source.replace("hex:abc0", f"hex:{'0' * 32}")).kind == \
        dc.SCHEMA_BINDING


def test_hash_as_a_string_does_not_pass_the_binding_check():
    token = _make_token()
    authorizer = ts.build_authorizer_builder(
        [Fact("mcp:server({s})", {"s": SERVER_NAME}), Fact("mcp:tool({t})", {"t": TOOL_NAME}),
         Fact("mcp:projection(2)"),
         Fact("mcp:schema({s}, {t}, {h})", {"s": SERVER_NAME, "t": TOOL_NAME,
                                           "h": ts.get_schema_hash(SCHEMA).hex()}),
         Fact("mcp:listing(true)")],
        ts.get_policy_list())

    with pytest.raises(AuthorizationError) as error_info:
        authorizer.build(token).authorize()
    assert [dc.recognize_check(source).kind
            for source in ts.get_failed_check_list(error_info.value, token, [])] == \
        [dc.SCHEMA_BINDING]


# --- drift


@pytest.mark.parametrize("caveat", [False, True])
def test_drift_denies_calls_and_listings(caveat):
    token = _make_token(caveat=caveat)
    drifted_dict = _changed(lambda s: s["properties"]["amount"].update(type="integer"))

    assert _is_allowed(token, SCHEMA)
    assert _is_listed(token, SCHEMA)
    assert not _is_allowed(token, drifted_dict)
    assert not _is_listed(token, drifted_dict)


def test_edits_outside_the_summary_keep_the_token():
    edited_dict = _changed(lambda s: s["properties"]["status"].update(
        enum=["open", "shipped", "lost"], description="New text."))

    assert _is_allowed(_make_token(), edited_dict)
    assert _is_listed(_make_token(), edited_dict)


def test_token_compiled_before_the_change_denies_the_new_schema():
    old_dict = _changed(lambda s: s["properties"].pop("tags"))
    token = _make_token(grant_schema_dict=old_dict)

    assert _is_allowed(token, old_dict)
    assert not _is_allowed(token, SCHEMA)


def test_binding_is_per_tool():
    token = _make_token(grant_schema_dict=_changed(lambda s: s["properties"].pop("extra")))

    assert not _is_allowed(token, SCHEMA)
    assert _is_allowed(token, OTHER_SCHEMA, OTHER_TOOL_NAME, {"x": 1})
    assert _is_listed(token, OTHER_SCHEMA, OTHER_TOOL_NAME)


@pytest.mark.parametrize(("caveat", "where_list"), [
    (False, ["issuer grant"]),
    (True, ["issuer grant", "attenuation block 1"]),
])
def test_drift_refusal_names_the_cause(caveat, where_list):
    token = _make_token(caveat=caveat)
    drifted_dict = _changed(lambda s: s["properties"]["amount"].update(type="integer"))
    try:
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {"amount": 5}, drifted_dict)
    except AuthorizationError as error:
        reason = rs.get_denial_reason(error, token, SERVER_NAME, TOOL_NAME, {"amount": 5},
                                      drifted_dict)
    else:
        pytest.fail("a drifted schema must deny")

    assert reason.splitlines() == [
        f'{where}: the schema of the tool "{TOOL_NAME}" changed since the token was issued; '
        f"get a new token" for where in where_list]


def test_drift_refusal_leaves_out_checks_read_in_the_wrong_units():
    # compiled on an integer: the bound 10 reads 0.00001 on a number
    token = _make_token(grant_schema_dict=_changed(
        lambda s: s["properties"]["amount"].update(type="integer")))
    try:
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, {"amount": 5}, SCHEMA)
    except AuthorizationError as error:
        assert len(ts.get_failed_check_list(error, token, ts.get_authorizer_check_list())) == 2
        reason = rs.get_denial_reason(error, token, SERVER_NAME, TOOL_NAME, {"amount": 5},
                                      SCHEMA)
    else:
        pytest.fail("a drifted schema must deny")

    assert reason == (f'issuer grant: the schema of the tool "{TOOL_NAME}" changed since the '
                      f"token was issued; get a new token")


def test_is_tool_listed_names_drift_only_when_it_alone_hides_the_tool():
    drifted_dict = _changed(lambda s: s["properties"]["amount"].update(type="integer"))
    token = _make_token(caveat=True)

    assert rs.is_tool_listed(token, SERVER_NAME, TOOL_NAME, SCHEMA, RESOURCE_URI)
    with pytest.raises(rs.CallDeniedError, match="changed since the token was issued"):
        rs.is_tool_listed(token, SERVER_NAME, TOOL_NAME, drifted_dict, RESOURCE_URI)
    assert rs.get_listed_tool_set(token, SERVER_NAME, {TOOL_NAME: drifted_dict},
                                  RESOURCE_URI) == set()

    # removed by the caveat block: still unknown, whatever its schema
    removed = _make_token(caveat=True, caveat_tool_name=OTHER_TOOL_NAME)
    assert not rs.is_tool_listed(removed, SERVER_NAME, TOOL_NAME, drifted_dict, RESOURCE_URI)
    assert not rs.is_tool_listed(removed, SERVER_NAME, "ungranted", {}, RESOURCE_URI)


# --- argument list for planners


def test_argument_list_is_derived_from_the_summary():
    summary_path_set = {tuple(entry["path"]) for entry in ts.get_argument_summary(SCHEMA)}
    argument_list = json_form.get_argument_list(SCHEMA)

    assert [argument["path"] for argument in argument_list] == [
        ["amount"], ["status"], ["since"], ["tags"]]
    assert all(tuple(argument["path"]) in summary_path_set for argument in argument_list)
