"""
Intention:
    Property tests of the projection of a call into authorizer facts
    (chapter 4 of the profile): `ts.get_fact_list` on generated schemas and
    arguments.

Implementation details:
    - arguments for a drawn schema are drawn from it (`object_values`):
      most of its properties, references and unions followed, values of a
      type the node names (date-times valid or near-misses), one value in
      ten and an extra member now and then off the schema; so that several
      members are projected at once, or refused.
    - properties:
      - the projection is total: facts, or `ProjectionError` with a code of
        `PROJECTION_ERROR_CODE_LIST`;
      - it does not depend on the member order of the arguments or of the
        schema: the same facts, or the same error code and path;
      - numbers are projected exactly (section 4.3), checked against a
        reference written here with `Fraction` (no decimal context, so no
        rounding at 28 digits): scaled by 10^6 when the type set holds
        `number`, refused (`too_precise`) rather than rounded, integers
        within +-(2^53 - 1), scaled values within the signed 64-bit range;
        `Decimal` values of up to 60 digits, as Python callers pass bounds,
        by the same reference;
      - date-times follow the grammar of section 4.4, checked against a
        reference written here from the ABNF: the instant in UTC, its
        fraction dropped, from 1970 to year 9999;
      - a value valid under its schema (drawn by `hypothesis-jsonschema`,
        objects closed by `additionalProperties: false`) is never
        `wrong_type`.
    - facts are compared as Biscuit renders them, sorted.

Usage tips:
    uv run pytest tests/test_properties_projection.py
"""

import copy
import re
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from fractions import Fraction

from hypothesis import event, given
from hypothesis import strategies as st
from hypothesis_jsonschema import from_schema
from leastward.biscuit import Fact
from leastward.tool_schema import tool_schema as ts
from strategies import edge_integers, edge_numbers, edge_text, json_values, schemas

SERVER_NAME = "s"
TOOL_NAME = "t"
NOW = datetime(2026, 11, 17, tzinfo=UTC)
INT64_MAX = 2**63 - 1
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
DEFS_PREFIX = "#/$defs/"
# drawn schemas may refer to themselves; past this depth a value is noise
MAX_VALUE_DEPTH = 6


def project(arguments, schema):
    """Return ("facts", sorted rendered facts) or ("error", code, path)."""
    try:
        fact_list = ts.get_fact_list(SERVER_NAME, TOOL_NAME, arguments, schema, now=NOW)
    except ts.ProjectionError as error:
        assert error.code in ts.PROJECTION_ERROR_CODE_LIST
        return "error", error.code, error.path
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


def resolve_ref(schema, node):
    """Return the target of a local reference (`#` or `#/$defs/<name>`), or None."""
    ref = node["$ref"]
    if ref == "#":
        return schema
    if isinstance(ref, str) and ref.startswith(DEFS_PREFIX):
        return schema.get("$defs", {}).get(ref.removeprefix(DEFS_PREFIX))
    return None


@st.composite
def schema_values(draw, schema, node, depth=0):
    """Draw a value for a node of a drawn schema: mostly of a type it names, sometimes not."""
    noise = json_values(max_leaves=4)
    if depth > MAX_VALUE_DEPTH or not isinstance(node, dict) or not draw(st.integers(0, 9)):
        return draw(noise)

    if "$ref" in node:
        target = resolve_ref(schema, node)
        return draw(noise if target is None else schema_values(schema, target, depth + 1))

    for keyword in ("anyOf", "oneOf", "allOf"):
        if keyword in node:
            branch = draw(st.sampled_from(node[keyword]))
            return draw(schema_values(schema, branch, depth + 1))

    type_value = node.get("type")
    if type_value is None:
        type_value = ("object" if "properties" in node or "additionalProperties" in node
                      else "array" if "items" in node else None)
    type_name = draw(st.sampled_from(type_value)) if isinstance(type_value, list) else type_value
    if type_name == "object":
        return draw(object_values(schema, node, depth))
    if type_name == "array":
        return draw(st.lists(schema_values(schema, node.get("items", {}), depth + 1),
                             max_size=3))
    if type_name == "string" and node.get("format") == "date-time":
        return draw(st.one_of(valid_date_times(), date_time_texts()))

    strategy = {"string": edge_text(), "integer": edge_integers(), "number": edge_numbers(),
                "boolean": st.booleans(), "null": st.none()}.get(type_name, noise)
    return draw(strategy)


@st.composite
def object_values(draw, schema, node, depth=0):
    """Draw an object for an object node: most of its properties, maybe an extra member.

    The root object holds at least one of its properties, when it has any.
    """
    value = {}
    property_dict = node.get("properties", {})
    name_list = list(property_dict) if isinstance(property_dict, dict) else []
    kept_list = [name for name in name_list if draw(st.integers(0, 3))]
    if depth == 0 and name_list and not kept_list:
        kept_list = [draw(st.sampled_from(name_list))]
    for name in kept_list:
        value[name] = draw(schema_values(schema, property_dict[name], depth + 1))

    if draw(st.booleans()):
        name = draw(st.sampled_from(["z", "extra", "é"]))
        value[name] = draw(schema_values(schema, node.get("additionalProperties", {}),
                                         depth + 1))
    return value


@given(data=st.data(), schema=schemas(min_properties=1))
def test_projection_is_total_and_order_free(data, schema):
    arguments = data.draw(object_values(schema, schema), label="arguments")
    result = project(arguments, schema)
    event(f"{result[0]}{', ' + result[1] if result[0] == 'error' else ''}")
    assert project(reverse_members(arguments), schema) == result
    assert project(arguments, reverse_members(schema)) == result


# numbers

def reference_number(value, type_list):
    """Return the projected number, or the error code, by sections 2.4 and 4.3."""
    # section 2.4: the shortest decimal that reads back as the binary64 value
    if isinstance(value, float):
        value = Decimal(repr(value))
    exact = Fraction(value)
    integral = exact.denominator == 1
    if "number" in type_list or (not type_list and not integral):
        scaled = exact * 10**6
        if scaled.denominator != 1:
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


@st.composite
def long_decimals(draw):
    """Draw decimals of up to 60 digits, beyond the 28 of the default context."""
    digit_text = draw(st.text("0123456789", min_size=1, max_size=60))
    exponent = draw(st.integers(-45, 25))
    sign = draw(st.sampled_from([0, 1]))
    return Decimal((sign, tuple(int(digit) for digit in digit_text), exponent))


@given(value=long_decimals())
def test_long_decimals_are_scaled_exactly(value):
    expected = reference_number(value, ["number"])
    try:
        result = ts.convert_leaf_value(value, {"type": "number"})
    except ts.ProjectionError as error:
        result = error.code
    event(str(result) if isinstance(result, str) else "scaled")
    assert result == expected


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


def valid_date_times():
    """Draw RFC 3339 date-times within the projected range, in UTC or with an offset."""
    offset = st.integers(-23 * 60 - 59, 23 * 60 + 59).map(
        lambda minutes: timezone(timedelta(minutes=minutes)))
    # st.datetimes takes naive bounds, read in the drawn time zone
    return st.datetimes(min_value=datetime(1970, 1, 2),  # noqa: DTZ001
                        max_value=datetime(9999, 12, 30),  # noqa: DTZ001
                        timezones=st.one_of(st.just(UTC), offset)).map(
        lambda moment: moment.isoformat().replace("+00:00", "Z"))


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

# copied: sampled_from returns the same object each time
TYPED_LEAF = st.sampled_from([
    {"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"},
    {"type": "null"}, {"type": ["integer", "null"]}, {"type": ["string", "number"]},
    {"type": "string", "format": "date-time"}]).map(copy.deepcopy)


def closed_object(properties):
    return {"type": "object", "properties": properties, "additionalProperties": False}


# closed objects: with extra members allowed, hypothesis-jsonschema often
# failed to draw a name not yet used and gave the example up
def typed_schemas():
    node = st.recursive(TYPED_LEAF, lambda children: st.one_of(
        st.builds(lambda items: {"type": "array", "items": items}, children),
        st.builds(closed_object,
                  st.dictionaries(st.sampled_from(["a", "b", "c"]), children, max_size=3))),
        max_leaves=6)
    return st.dictionaries(st.sampled_from(["a", "b", "c"]), node, max_size=3).map(
        closed_object)


@given(data=st.data(), schema=typed_schemas())
def test_valid_values_are_never_wrong_type(data, schema):
    arguments = data.draw(from_schema(schema))
    result = project(arguments, schema)
    assert result[:2] != ("error", ts.WRONG_TYPE), (arguments, result)
