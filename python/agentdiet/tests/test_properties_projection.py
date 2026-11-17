"""
Intention:
    Property tests of the projection of a call into authorizer facts
    (chapter 4 of the profile): `ts.get_fact_list` on generated schemas and
    arguments.

Implementation details:
    - properties:
      - the projection is total: facts, or `ProjectionError` with a code of
        `PROJECTION_ERROR_CODE_LIST`;
      - it does not depend on the member order of the arguments or of the
        schema: the same facts, or the same error code and path;
      - numbers are projected exactly (section 4.3), checked against a
        reference written here with `Decimal`: scaled by 10^6 when the
        type set holds `number`, refused (`too_precise`) rather than
        rounded, integers within +-(2^53 - 1), scaled values within the
        signed 64-bit range;
      - date-times follow the grammar of section 4.4, checked against a
        reference written here from the ABNF: the instant in UTC, its
        fraction dropped, from 1970 to year 9999;
      - a value valid under its schema (drawn by `hypothesis-jsonschema`)
        is never `wrong_type`.
    - facts are compared as Biscuit renders them, sorted.

Usage tips:
    uv run pytest tests/test_properties_projection.py
"""

import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal

from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import Fact
from hypothesis import assume, given
from hypothesis import strategies as st
from hypothesis_jsonschema import from_schema
from strategies import edge_numbers, json_values, schemas

SERVER_NAME = "s"
TOOL_NAME = "t"
NOW = datetime(2026, 11, 17, tzinfo=UTC)
INT64_MAX = 2**63 - 1
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def project(arguments, schema):
    """Return ("facts", sorted rendered facts) or ("error", code, path)."""
    try:
        fact_list = ts.get_fact_list(SERVER_NAME, TOOL_NAME, arguments, schema, now=NOW)
    except ts.ProjectionError as error:
        assert error.code in ts.PROJECTION_ERROR_CODE_LIST
        return "error", error.code, error.path_list
    return "facts", sorted(str(fact) for fact in fact_list)


def reverse_members(value):
    """Return a JSON value with the members of every object in reverse order."""
    if isinstance(value, dict):
        return {key: reverse_members(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [reverse_members(item) for item in value]
    return value


def arg_fact(path_list, value):
    return str(Fact("mcp:arg({path}, {value})", {"path": path_list, "value": value}))


@given(schema=schemas(), arguments=st.dictionaries(st.sampled_from(["a", "b", "amount", "when",
                                                                    "tags", "é", "z"]),
                                                   json_values(), max_size=4))
def test_projection_is_total_and_order_free(schema, arguments):
    result = project(arguments, schema)
    assert project(reverse_members(arguments), schema) == result
    assert project(arguments, reverse_members(schema)) == result


# numbers

def reference_number(value, type_list):
    """Return the projected number, or the error code, by sections 2.4 and 4.3."""
    # section 2.4: the shortest decimal that reads back as the binary64 value
    exact = Decimal(value) if isinstance(value, int) else Decimal(repr(value))
    integral = exact == exact.to_integral_value()
    if "number" in type_list or (not type_list and not integral):
        scaled = exact * 10**6
        if scaled != scaled.to_integral_value():
            return "too_precise"
        if not -INT64_MAX - 1 <= scaled <= INT64_MAX:
            return "out_of_range"
        return int(scaled)

    if not integral:
        return "wrong_type"
    if abs(exact) > ts.MAX_SAFE_INTEGER:
        return "out_of_range"
    return int(exact)


@given(value=edge_numbers(),
       type_list=st.sampled_from([["number"], ["integer"], ["integer", "number"], [],
                                  ["number", "null"], ["integer", "null"]]))
def test_numbers_are_projected_exactly(value, type_list):
    schema = {"type": "object", "properties": {"x": {"type": type_list} if type_list else {}}}
    expected = reference_number(value, type_list)
    result = project({"x": value}, schema)
    if isinstance(expected, str):
        assert result == ("error", expected, ["x"])
    else:
        assert arg_fact(["x"], expected) in result[1]


# date-times

DATE_TIME_PATTERN = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?"
                               r"(?:([Zz])|([+-])(\d{2}):(\d{2}))", re.ASCII)


def reference_date_time(text):
    """Return the projected instant, or the error code, by section 4.4."""
    match = DATE_TIME_PATTERN.fullmatch(text)
    if match is None:
        return "invalid_date_time"
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    sign, offset_hour, offset_minute = match.group(9), match.group(10), match.group(11)
    try:
        local = datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        return "invalid_date_time"
    offset = timedelta()
    if sign is not None:
        if int(offset_hour) > 23 or int(offset_minute) > 59:
            return "invalid_date_time"
        offset = timedelta(hours=int(offset_hour), minutes=int(offset_minute))
        offset = offset if sign == "+" else -offset
    try:
        instant = local - offset
    except OverflowError:
        return "out_of_range"
    if instant < EPOCH or instant.year > 9999:
        return "out_of_range"
    return instant


@st.composite
def date_time_texts(draw):
    """Draw RFC 3339 date-times, near-misses and edge values."""
    digits = st.integers
    part_list = [f"{draw(st.sampled_from([0, 1, 1969, 1970, 2026, 9999]) | digits(0, 9999)):04d}",
                 "-", f"{draw(digits(0, 13)):02d}", "-", f"{draw(digits(0, 32)):02d}",
                 draw(st.sampled_from(["T", "t", " ", "_"])),
                 f"{draw(digits(0, 24)):02d}", ":", f"{draw(digits(0, 60)):02d}", ":",
                 f"{draw(digits(0, 61)):02d}",
                 draw(st.sampled_from(["", ".5", ".999999999", ".", ",5", ".0"])),
                 draw(st.sampled_from(["Z", "z", "+00:00", "-00:00", "+05:30", "-23:59",
                                       "+24:00", "+05:60", "+0530", "", "+5:30", "UTC"]))]
    text = "".join(part_list)
    if draw(st.booleans()):
        position = draw(st.integers(0, len(text)))
        text = text[:position] + draw(st.sampled_from(["", "0", "\n", "١", ":"])) \
            + text[position + draw(st.integers(0, 1)):]
    return text


@given(text=date_time_texts())
def test_date_times_follow_the_grammar(text):
    schema = {"type": "object", "properties": {"x": {"type": "string", "format": "date-time"}}}
    expected = reference_date_time(text)
    result = project({"x": text}, schema)
    if isinstance(expected, str):
        assert result == ("error", expected, ["x"]), text
    else:
        assert arg_fact(["x"], expected) in result[1], text


# values valid under their schema

TYPED_LEAF = st.sampled_from([
    {"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"},
    {"type": "null"}, {"type": ["integer", "null"]}, {"type": ["string", "number"]},
    {"type": "string", "format": "date-time"}])


def typed_schemas():
    node = st.recursive(TYPED_LEAF, lambda children: st.one_of(
        st.builds(lambda items: {"type": "array", "items": items}, children),
        st.builds(lambda properties: {"type": "object", "properties": properties},
                  st.dictionaries(st.sampled_from(["a", "b", "c"]), children, max_size=3))),
        max_leaves=6)
    return st.dictionaries(st.sampled_from(["a", "b", "c"]), node, max_size=3).map(
        lambda properties: {"type": "object", "properties": properties})


@given(data=st.data(), schema=typed_schemas())
def test_valid_values_are_never_wrong_type(data, schema):
    arguments = data.draw(from_schema(schema))
    assume(isinstance(arguments, dict))
    result = project(arguments, schema)
    assert result[:2] != ("error", ts.WRONG_TYPE), (arguments, result)
