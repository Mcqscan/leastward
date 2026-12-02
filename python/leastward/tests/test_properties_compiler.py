"""
Intention:
    Property tests of the JSON form of policies and of the compiler
    (chapters 5, 6 and 11 of the profile): generated policies, compiled
    into blocks, authorized by Biscuit against generated calls.

Implementation details:
    - one tool with a schema holding every kind of argument (strings,
      integers, numbers, booleans, date-times, nullable ones, arrays,
      objects); constraints drawn in their JSON form with parameters from
      small pools, so that calls often hit a value or a bound exactly.
    - budgets (`total_at_most`, `max_calls`) are drawn only where asked
      (`constraints(budgets=True)`): the JSON form, compiling and reading
      back. The decision tests leave them out: they authorize without a
      ledger, where a budgeted tool is always refused; budget decisions
      are `test_properties_budgets.py`'s.
    - properties:
      - reading the JSON form is total: policies, or `PolicyError` with a
        code of `errors.CODE_LIST`, on any JSON;
      - messages quote values as Python's `repr` does (the reader's
        `unknown constraint type: ...` on any JSON value), but for
        characters assigned since Python's Unicode version;
      - JSON form round trip: written then read, a policy is unchanged;
      - compiling is total: a block, or `PolicyError` with a listed code;
      - every statement of a compiled block is one line, every string
        literal in it satisfies the parameter rule, and every statement
        reads back as what was compiled (section 8.3): a budget from its
        declaration, not required (the fact does not say), and a required
        `total_at_most` also as a `required_argument` check;
      - **Biscuit's decision equals the reference evaluator's**
        (`reference_evaluator.py`, written from chapter 5): the call is
        allowed exactly when it is projectable and passes every
        constraint, through a grant block and through a caveat block;
      - attenuation never widens: a token with a caveat block allows only
        calls both its blocks' policies allow;
      - the decision tests draw policies with at least one constraint; a
        policy without any is one explicit example each;
      - the binding check of each block lists exactly the tools of its
        policies with their schemas: over a few servers, tools and two
        schemas, a tool is listed exactly when every block names it with
        its current schema (and the grant gives it a right), and the
        reader calls it a schema change (`rs.is_tool_listed` raising)
        exactly when it is granted, every block names it, and one names
        it with another schema.

Usage tips:
    uv run pytest tests/test_properties_compiler.py
"""

import re
import unicodedata
from datetime import UTC, datetime

from hypothesis import event, example, given
from hypothesis import strategies as st
from leastward.biscuit import AuthorizationError, KeyPair
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import errors, json_form
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts
from reference_evaluator import passes
from strategies import json_values

SERVER_NAME = "s"
TOOL_NAME = "t"
NOW = datetime(2026, 11, 17, tzinfo=UTC)

_STRING_ITEMS = {"type": "string"}
SCHEMA = {"type": "object", "properties": {
    "s": {"type": "string"},
    "ns": {"type": ["string", "null"]},
    "i": {"type": "integer"},
    "ni": {"type": ["integer", "null"]},
    "n": {"type": "number"},
    "nn": {"type": ["number", "null"]},
    "b": {"type": "boolean"},
    "d": {"type": "string", "format": "date-time"},
    "strs": {"type": "array", "items": _STRING_ITEMS},
    "nstrs": {"type": ["array", "null"], "items": _STRING_ITEMS},
    "ints": {"type": "array", "items": {"type": "integer"}},
    "nums": {"type": "array", "items": {"type": "number"}},
    "objs": {"type": "array", "items": {"type": "object",
                                        "properties": {"k": {"type": "integer"}}}},
    "o": {"type": "object", "properties": {"k": {"type": "integer"}, "s": {"type": "string"}},
          "additionalProperties": {"type": "integer"}},
}}
SCHEMA_BY_TOOL = {(SERVER_NAME, TOOL_NAME): SCHEMA}

_key_pair = KeyPair()

# pools, so that calls hit values and bounds
INTEGER_POOL = [-3, -1, 0, 1, 2, 5, 9, 10, 2**53 - 1]
NUMBER_POOL = [-2.5, 0, 0.5, 1, 1.25, 7.5, 10, 0.000001, 1e-7, 12.000001]
DECIMAL_POOL = ["-2.5", "0", "0.5", "1.25", "7.50", "10.000000", "0.000001"]
STRING_POOL = ["a", "b", "ab", "", "é", "a;b", "x@foo.com", "x@bar.com", "x@sub.foo.com",
               "x@foo.com, y@foo.com", "x@foo.com,", "https://foo.com/a", "http://foo.com",
               "https://foo.com:8443/", "https://sub.foo.com", "/data", "/data/a", "/data/../x",
               "/data//a", "agent/x", "agent/x.lock", "agent/../x", "Agent/x", "foo.com/a",
               "sub.foo.com", "foo.com:8443", "ftp://foo.com"]
DATE_POOL = ["2026-01-01T00:00:00Z", "2026-06-01T12:00:00Z", "2026-06-01T12:00:00.9Z",
             "2026-06-01T14:00:00+02:00", "2027-01-01T00:00:00Z", "1999-12-31T23:59:59Z"]
DATE_BOUND_POOL = [date for date in DATE_POOL if "." not in date]

STRING_PATHS = [["s"], ["ns"], ["o", "s"]]
INTEGER_PATHS = [["i"], ["ni"], ["o", "k"], ["o", "x"], ["objs", 0, "k"], ["ints", 1]]
NUMBER_PATHS = [["n"], ["nn"], ["nums", 0]]
ARRAY_PATHS = [["strs"], ["nstrs"], ["ints"], ["nums"], ["objs"]]
STRING_ARRAY_PATHS = [["strs"], ["nstrs"]]
ABSENT_PATHS = [["s"], ["ns"], ["ni"], ["b"], ["d"], ["strs"], ["nstrs"], ["objs"], ["o"],
                ["o", "x"], ["objs", 1], ["ints", 0]]


@st.composite
def constraints(draw, budgets=False):
    """Draw one constraint in its JSON form; budgets only when `budgets`."""
    required = draw(st.booleans())
    kind = draw(st.sampled_from(["string", "integer", "number", "boolean", "date", "array",
                                 "typed_string", "absent"] + (["budget"] if budgets else [])))
    if kind == "budget":
        # index paths, strings and arrays are refused: budget_path, the type
        path = draw(st.sampled_from(INTEGER_PATHS + NUMBER_PATHS + [["s"], ["ints"]]))
        bound = st.one_of(st.sampled_from(INTEGER_POOL), st.sampled_from(NUMBER_POOL),
                          st.sampled_from(DECIMAL_POOL))
        return draw(st.one_of(
            st.fixed_dictionaries({"type": st.just("total_at_most"), "path": st.just(path),
                                   "max": bound, "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("max_calls"),
                                   "max": st.integers(-1, 3)})))
    if kind == "absent":
        return {"type": "absent", "path": draw(st.sampled_from(ABSENT_PATHS))}
    if kind == "string":
        path = draw(st.sampled_from(STRING_PATHS))
        value = st.sampled_from(STRING_POOL[:6])
        return draw(st.one_of(
            st.fixed_dictionaries({"type": st.just("equals"), "path": st.just(path),
                                   "value": value, "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("one_of"), "path": st.just(path),
                                   "values": st.lists(value, min_size=1, max_size=3,
                                                      unique=True),
                                   "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("forbid"), "path": st.just(path),
                                   "value": value}),
            st.fixed_dictionaries({"type": st.just("max_length"), "path": st.just(path),
                                   "max": st.integers(0, 4), "required": st.just(required)})))
    if kind in ("integer", "number"):
        path = draw(st.sampled_from(INTEGER_PATHS if kind == "integer" else NUMBER_PATHS))
        value = st.sampled_from(INTEGER_POOL if kind == "integer" else NUMBER_POOL)
        bound = (value if kind == "integer"
                 else st.one_of(value, st.sampled_from(DECIMAL_POOL)))
        low, high = sorted(draw(st.lists(st.sampled_from(INTEGER_POOL if kind == "integer"
                                                         else NUMBER_POOL),
                                         min_size=2, max_size=2)))
        return draw(st.one_of(
            st.fixed_dictionaries({"type": st.just("equals"), "path": st.just(path),
                                   "value": value, "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("one_of"), "path": st.just(path),
                                   "values": st.lists(value, min_size=1, max_size=3,
                                                      unique=True),
                                   "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("forbid"), "path": st.just(path),
                                   "value": value}),
            st.fixed_dictionaries({"type": st.just("at_most"), "path": st.just(path),
                                   "max": bound, "required": st.just(required)}),
            st.fixed_dictionaries({"type": st.just("at_least"), "path": st.just(path),
                                   "min": bound, "required": st.just(required)}),
            st.just({"type": "between", "path": path, "min": low, "max": high,
                     "required": required})))
    if kind == "boolean":
        return {"type": "equals", "path": ["b"], "value": draw(st.booleans()),
                "required": required}
    if kind == "date":
        bound = st.sampled_from(DATE_BOUND_POOL)
        return draw(st.one_of(
            st.fixed_dictionaries({"type": st.just("date_range"), "path": st.just(["d"]),
                                   "required": st.just(required)},
                                  optional={"after": bound, "before": bound}),
            st.fixed_dictionaries({"type": st.just("equals"), "path": st.just(["d"]),
                                   "value": bound, "required": st.just(required)})))
    if kind == "array":
        path = draw(st.sampled_from(ARRAY_PATHS))
        pool = {"strs": STRING_POOL[:6], "nstrs": STRING_POOL[:6], "ints": INTEGER_POOL,
                "nums": NUMBER_POOL, "objs": None}[path[0]]
        option_list = [st.just({"type": "max_items", "path": path,
                                "max": draw(st.integers(0, 3))})]
        if pool is not None:
            option_list.append(st.fixed_dictionaries({
                "type": st.just("all_items_in"), "path": st.just(path),
                "values": st.lists(st.sampled_from(pool), min_size=1, max_size=3,
                                   unique=True)}))
        return draw(st.one_of(*option_list))

    path = draw(st.sampled_from(STRING_PATHS + STRING_ARRAY_PATHS))
    include = draw(st.booleans())
    option_list = [
        {"type": "email_in_domain", "path": path, "domains": ["foo.com"],
         "include_subdomains": include, "required": required},
        {"type": "url_host_in", "path": path, "hosts": ["Foo.com"],
         "include_subdomains": include, "required": required,
         **draw(st.sampled_from([{}, {"schemes": ["https", "http"]},
                                 {"ports": [443, 8443]},
                                 {"schemes": ["https", "http"], "default_scheme": "http"},
                                 {"default_scheme": "https", "ports": [8443]}]))},
        {"type": "path_beneath", "path": path, "root": draw(st.sampled_from(["/data", "/"])),
         "required": required},
        {"type": "name_prefix", "path": path, "prefix": "agent/", "required": required},
    ]
    if path not in STRING_ARRAY_PATHS:
        option_list.append({"type": "email_list_in_domain", "path": path,
                            "domains": ["foo.com"], "include_subdomains": include,
                            "required": required})
    return draw(st.sampled_from(option_list))


def policies(max_size=3, min_size=0, budgets=False):
    return st.lists(constraints(budgets), min_size=min_size, max_size=max_size).map(
        lambda constraint_list: {"server": SERVER_NAME, "tool": TOOL_NAME,
                                 "constraints": constraint_list})


@st.composite
def calls(draw):
    """Draw arguments for SCHEMA, mostly of the right types, values from the pools."""
    string = st.sampled_from(STRING_POOL)
    integer = st.sampled_from(INTEGER_POOL) | st.integers(-5, 12)
    number = st.sampled_from(NUMBER_POOL) | st.integers(-5, 12)
    candidate_dict = {
        "s": string, "ns": string | st.none(), "i": integer, "ni": integer | st.none(),
        "n": number, "nn": number | st.none(), "b": st.booleans(),
        "d": st.sampled_from(DATE_POOL),
        "strs": st.lists(string, max_size=4) | st.lists(st.just("a"), min_size=19,
                                                        max_size=22),
        "nstrs": st.lists(string, max_size=4) | st.none(),
        "ints": st.lists(integer, max_size=4), "nums": st.lists(number, max_size=4),
        "objs": st.lists(st.fixed_dictionaries({}, optional={"k": integer}), max_size=4),
        "o": st.fixed_dictionaries({}, optional={"k": integer, "s": string, "x": integer}),
    }
    arguments = {}
    for name, strategy in candidate_dict.items():
        if draw(st.integers(0, 2)):
            arguments[name] = draw(strategy)
    return arguments


def compile_or_none(policy_list, block):
    """Return the compiled block builder, or None for a refused policy."""
    try:
        parsed_list = json_form.tool_policy_list_from_json(policy_list)
        if block == "grant":
            return cv.compile_grant_block(parsed_list, SCHEMA_BY_TOOL)
        return cv.compile_caveat_block(parsed_list, SCHEMA_BY_TOOL)
    except errors.PolicyError as error:
        assert error.code in errors.CODE_LIST
        event(f"refused: {error.code}")
        return None


def grant_token(policy_list):
    builder = compile_or_none(policy_list, "grant")
    return None if builder is None else builder.build(_key_pair.private_key)


def is_allowed(token, arguments):
    try:
        ts.authorize_call(token, SERVER_NAME, TOOL_NAME, arguments, SCHEMA, now=NOW)
    except (AuthorizationError, ts.ProjectionError):
        return False
    return True


def is_projectable(arguments):
    try:
        ts.get_fact_list(SERVER_NAME, TOOL_NAME, arguments, SCHEMA, now=NOW)
    except ts.ProjectionError:
        return False
    return True


def expected_decision(policy_list, arguments):
    return is_projectable(arguments) and passes(policy_list, arguments, SCHEMA)


# the JSON form

@given(value=st.one_of(json_values(), st.lists(st.fixed_dictionaries(
    {"server": st.text(max_size=3), "tool": st.text(max_size=3),
     "constraints": st.lists(st.one_of(constraints(budgets=True), st.dictionaries(
         st.sampled_from(["type", "path", "value", "values", "min", "max", "required",
                          "domains", "root", "prefix", "after", "before", "ports"]),
         json_values(max_leaves=4))), max_size=2)}), max_size=2)))
# an unhashable type raised TypeError in the lookup of its parser
@example(value=[{"server": "0", "tool": "0", "constraints": [{"type": []}]}])
def test_json_form_reading_is_total(value):
    try:
        json_form.tool_policy_list_from_json(value)
    except errors.PolicyError as error:
        assert error.code in errors.CODE_LIST


def escape_unassigned(text):
    """Escape the characters unassigned in Python's Unicode database as `repr` does.

    The core escapes by the Unicode version of its `regex` crate: it
    writes as they are the characters assigned since Python's version.
    """
    return "".join(repr(character)[1:-1] if unicodedata.category(character) == "Cn"
                   else character for character in text)


@given(value=st.one_of(json_values(), st.floats(allow_nan=False, allow_infinity=False)))
@example(value=["\x7f\x80\xa0\xad\u0378\u200b\u2028\ue000\U000e0001", "it's", "'\"", -0.0])
@example(value={"a": [1e16, 1e-05, 2**70, -(2**64), None, True]})
def test_messages_quote_values_as_python_repr_does(value):
    # the reader's and the compiler's messages reach the consent page and
    # agents; the core imitates Python's repr by hand
    if isinstance(value, str) and value in json_form.CONSTRAINT_KEY_SET_BY_TYPE:
        return

    constraint = {"type": value, "path": ["s"]}
    try:
        json_form.tool_policy_list_from_json(
            [{"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": [constraint]}])
    except errors.PolicyError as error:
        assert escape_unassigned(str(error)) == f"unknown constraint type: {value!r}"
    else:
        raise AssertionError("an unknown constraint type was read")


@given(policy=policies(budgets=True))
def test_json_form_round_trip(policy):
    try:
        parsed = json_form.tool_policy_from_json(policy)
    except errors.PolicyError:
        return
    written = json_form.tool_policy_to_json(parsed)
    assert json_form.tool_policy_from_json(written) == parsed
    assert json_form.tool_policy_to_json(json_form.tool_policy_from_json(written)) == written


# compiled text

STRING_LITERAL_PATTERN = re.compile(r'"([^"]*)"')
# patterns are built from parameters checked by their grammars, and hold `\.`
PATTERN_CALL_PATTERN = re.compile(r'\.matches\("[^"]*"\)')


def as_instants(value):
    """Return a JSON value with date-time strings written as UTC instants."""
    if isinstance(value, dict):
        return {key: as_instants(item) for key, item in value.items()}
    if isinstance(value, list):
        return [as_instants(item) for item in value]
    if isinstance(value, str) and DATE_TIME_PATTERN.fullmatch(value):
        return datetime.fromisoformat(value).astimezone(UTC)
    return value


DATE_TIME_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})")


@given(policy_list=st.lists(policies(budgets=True), min_size=1, max_size=2))
def test_compiled_statements_are_lines_that_read_back(policy_list):
    token = grant_token(policy_list)
    if token is None:
        return
    source = token.block_source(0)
    statement_list = ts.get_block_statement_list(token)[0]
    assert source.count("\n") == len(statement_list)
    for statement in statement_list:
        for literal in STRING_LITERAL_PATTERN.findall(PATTERN_CALL_PATTERN.sub("", statement)):
            assert not set(literal) & set(cv.UNSAFE_CHARACTERS), statement

    recognized_list = [dc.recognize_check(statement, SCHEMA_BY_TOOL)
                       for statement in statement_list
                       if statement.startswith(("check if", "reject if", "lw:budget("))]
    assert all(recognized is not None for recognized in recognized_list), statement_list

    compiled_list = [as_instants(json_form.constraint_to_json(recognized.constraint))
                     for recognized in recognized_list
                     if recognized.kind in (dc.CONSTRAINT, "budget")]
    required_argument_count = sum(recognized.kind == "required_argument"
                                  for recognized in recognized_list)
    required_total_count = 0
    for policy in policy_list:
        for constraint in policy["constraints"]:
            written = as_instants(json_form.constraint_to_json(
                json_form.constraint_from_json(constraint)))
            if written["type"] in ("email_in_domain", "url_host_in", "path_beneath",
                                   "name_prefix") and written["path"] in STRING_ARRAY_PATHS:
                # items read back optional; the required array is a check of its own
                written = {**written, "required": False}
            if written["type"] == "total_at_most":
                # the declaration does not say; the required argument is a check of its own
                required_total_count += written["required"]
                written = {**written, "required": False}
            assert written in compiled_list, (written, compiled_list)

    assert required_argument_count == required_total_count, statement_list


# decisions

# policies without constraints allow every projectable call: one example each
EMPTY_POLICY = {"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": []}


@given(policy=policies(min_size=1), arguments=calls())
@example(policy=EMPTY_POLICY, arguments={"i": 1})
def test_grant_block_decision_equals_the_reference(policy, arguments):
    token = grant_token([policy])
    if token is None:
        return
    expected = expected_decision([policy], arguments)
    event(f"expected {'allow' if expected else 'deny'}")
    assert is_allowed(token, arguments) is expected, token.block_source(0)


@given(policy=policies(min_size=1), arguments=calls())
@example(policy=EMPTY_POLICY, arguments={"i": 1})
def test_caveat_block_decision_equals_the_reference(policy, arguments):
    block = compile_or_none([policy], "caveat")
    if block is None:
        return
    base = cv.compile_grant_block(
        [cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=[])], SCHEMA_BY_TOOL)
    token = base.build(_key_pair.private_key).append(block)
    assert is_allowed(token, arguments) is expected_decision([policy], arguments), \
        token.block_source(1)


@given(grant=policies(min_size=1), caveat=policies(min_size=1), arguments=calls())
@example(grant=EMPTY_POLICY, caveat={**EMPTY_POLICY, "constraints": [
    {"type": "at_most", "path": ["i"], "max": 0}]}, arguments={"i": 1})
def test_attenuation_never_widens(grant, caveat, arguments):
    token = grant_token([grant])
    block = compile_or_none([caveat], "caveat")
    if token is None or block is None:
        return
    attenuated = token.append(block)
    if is_allowed(attenuated, arguments):
        assert is_allowed(token, arguments)
        assert expected_decision([caveat], arguments)
    else:
        assert not expected_decision([grant, caveat], arguments)


# tools and schemas of the binding check

_TOOL_KEY_LIST = [("s", "t"), ("s", "u"), ("r", "t")]
_SCHEMA_VARIANT_LIST = [SCHEMA, {"type": "object", "properties": {"x": {"type": "integer"}}}]
_block_bindings = st.lists(st.tuples(st.sampled_from(_TOOL_KEY_LIST), st.integers(0, 1)),
                           min_size=1, max_size=4)


def _compile_bindings(binding_list, kind):
    policy_list = [cv.ToolPolicy(server=server, tool=tool) for (server, tool), _ in binding_list]
    # one schema per policy: the dict is read per (server, tool), so the
    # policies of a tool given twice share the last one
    schema_by_tool = {key: _SCHEMA_VARIANT_LIST[variant] for key, variant in binding_list}
    if kind == "grant":
        return cv.compile_grant_block(policy_list, schema_by_tool).build(_key_pair.private_key)
    return cv.compile_caveat_block(policy_list, schema_by_tool)


@given(grant=_block_bindings, caveat=st.one_of(st.none(), _block_bindings),
       key=st.sampled_from(_TOOL_KEY_LIST), current=st.integers(0, 1))
def test_binding_check_names_the_tools_and_their_schemas(grant, caveat, key, current):
    token = _compile_bindings(grant, "grant")
    block_list = [grant]
    if caveat is not None:
        token = token.append(_compile_bindings(caveat, "caveat"))
        block_list.append(caveat)
    schema = _SCHEMA_VARIANT_LIST[current]

    # the hash each block was compiled with, per tool: the last of its policies
    variant_list = [dict(binding_list).get(key) for binding_list in block_list]
    is_granted = variant_list[0] is not None
    is_named = all(variant is not None for variant in variant_list)
    expected = is_named and all(variant == current for variant in variant_list)
    event(f"listed {expected}")
    try:
        ts.authorize_listing(token, *key, schema, now=NOW)
        listed = True
    except AuthorizationError:
        listed = False
    assert listed is expected

    expect_changed = is_granted and is_named and not expected
    try:
        rs.is_tool_listed(token, *key, schema, "https://mcp.example/mcp", now=NOW)
    except rs.CallDeniedError as error:
        assert expect_changed, str(error)
        assert error.cause == rs.SCHEMA_CHANGED
        return
    assert not expect_changed
