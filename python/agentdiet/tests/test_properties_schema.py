"""
Intention:
    Property tests of schema reading (chapter 3 of the profile) and of the
    canonical JSON (section 2.6): `ts.normalize_schema`,
    `ts.get_argument_summary`, `ts.get_schema_hash`, `ts.to_canonical_json`.

Implementation details:
    - properties:
      - schema reading is total on any JSON value, schemas drawn by
        `strategies.schemas` (references, unions, boolean sub-schemas,
        non-standard type names) and the schemas of the `normalization`
        vectors among them;
      - the normalised schema is at most `MAX_REF_EXPANSION_COUNT + 1`
        times the size of the schema: the expansion budget bounds the
        copies, so a fan-out of references cannot blow up;
      - the hash is kept by member order (within the expansion budget), by
        annotations and by keywords
        the profile does not read (`enum`, `required`, bounds), and by a
        reference replaced with its target;
      - the hash changes when the type set of a summary path changes;
      - schema reading is total at any nesting, and the summary holds no
        path longer than `MAX_DEPTH` steps (section 3.1);
      - canonical JSON reads back as the value it was written from; in
        the `differential` tests it equals the `rfc8785` package's.

Usage tips:
    uv run pytest tests/test_properties_schema.py
    uv run pytest tests/test_properties_schema.py -m differential
"""

import copy
import json

import pytest
import rfc8785
from agentdiet.tool_schema import tool_schema as ts
from hypothesis import assume, given
from hypothesis import strategies as st
from strategies import (
    edge_numbers,
    edge_text,
    json_values,
    schemas,
    vector_seeds,
)

ANY_SCHEMA = st.one_of(schemas(), vector_seeds("normalization", "schema"),
                       json_values(max_leaves=8))
MAX_REF_EXPANSION_COUNT = 1000


def read(schema):
    return (ts.normalize_schema(schema), ts.get_argument_summary(schema),
            ts.get_schema_hash(schema))


def size(value):
    return len(json.dumps(value))


def map_nodes(schema, edit):
    """Return a copy of a schema with `edit(node)` applied to every object node."""
    if isinstance(schema, list):
        return [map_nodes(item, edit) for item in schema]
    if not isinstance(schema, dict):
        return schema
    return edit({key: map_nodes(value, edit) for key, value in schema.items()})


def reverse_members(value):
    if isinstance(value, dict):
        return {key: reverse_members(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [reverse_members(item) for item in value]
    return value


@given(schema=ANY_SCHEMA)
def test_schema_reading_is_total_and_bounded(schema):
    normalized, summary, schema_hash = read(schema)
    assert isinstance(schema_hash, bytes) and len(schema_hash) == ts.SCHEMA_HASH_LENGTH
    assert size(normalized) <= (MAX_REF_EXPANSION_COUNT + 1) * size(schema)
    assert all(entry["type"] == sorted(set(entry["type"])) for entry in summary)


# past the expansion budget, the order decides which references are expanded
# (section 3.1), so drawn schemas stay within it
@given(schema=schemas())
def test_hash_is_kept_by_member_order(schema):
    assert ts.get_schema_hash(reverse_members(schema)) == ts.get_schema_hash(schema)


def add_unread_keywords(node):
    if "$ref" in node:
        return {**node, "description": "edited"}
    return {**node, "description": "edited", "title": "t", "enum": [1, "a"], "required": ["a"],
            "minimum": 0, "pattern": "^a$", "examples": [None]}


@given(schema=schemas())
def test_hash_is_kept_by_unread_keywords(schema):
    assert ts.get_schema_hash(map_nodes(schema, add_unread_keywords)) == \
        ts.get_schema_hash(schema)


@given(schema=schemas(), data=st.data())
def test_hash_is_kept_by_a_reference_replaced_with_its_target(schema, data):
    target = data.draw(typed_schemas().map(lambda root: root["properties"].get("a", root)))
    with_ref = copy.deepcopy(schema)
    with_ref.setdefault("$defs", {})["T"] = copy.deepcopy(target)
    inlined = copy.deepcopy(with_ref)
    with_ref["properties"]["r"] = {"$ref": "#/$defs/T"}
    inlined["properties"]["r"] = copy.deepcopy(target)
    assert ts.get_schema_hash(with_ref) == ts.get_schema_hash(inlined)


# copied: sampled_from returns the same object each time, and a deep copy
# keeps two uses of it one object, so editing one node would edit both
TYPED_LEAF = st.sampled_from([{"type": "string"}, {"type": "integer"}, {"type": "number"},
                              {"type": ["integer", "null"]}, {"type": "boolean"},
                              {"type": "string", "format": "date-time"}]).map(copy.deepcopy)


def typed_schemas():
    node = st.recursive(TYPED_LEAF, lambda children: st.one_of(
        st.builds(lambda items: {"type": "array", "items": items}, children),
        st.builds(lambda properties: {"type": "object", "properties": properties},
                  st.dictionaries(st.sampled_from(["a", "b"]), children, min_size=1,
                                  max_size=2)),
        st.builds(lambda extra: {"type": "object", "additionalProperties": extra}, children)),
        max_leaves=5)
    return st.dictionaries(st.sampled_from(["a", "b", "c"]), node, min_size=1, max_size=3).map(
        lambda properties: {"type": "object", "properties": properties})


def get_node(schema, path_list):
    node = schema
    for step in path_list:
        if step is None:
            node = node["additionalProperties"]
        elif isinstance(step, int):
            node = node["items"]
        else:
            node = node["properties"][step]
    return node


@given(schema=typed_schemas(), data=st.data(),
       new_type=st.sampled_from(["string", "integer", "number", "boolean", ["number", "null"]]))
def test_hash_changes_with_a_type_set(schema, data, new_type):
    summary = ts.get_argument_summary(schema)
    entry = data.draw(st.sampled_from(summary))
    edited = copy.deepcopy(schema)
    node = get_node(edited, entry["path"])
    old_type = node["type"]
    assume(sorted(set(new_type if isinstance(new_type, list) else [new_type]))
           != entry["type"])
    node["type"] = new_type
    assert ts.get_schema_hash(edited) != ts.get_schema_hash(schema), (old_type, new_type)


def fan_out_schema(width, depth):
    """Return a schema whose references each point to `width` references one level down."""
    definition_dict = {f"D{level}": {"type": "object", "properties": {
        f"p{index}": {"$ref": f"#/$defs/D{level + 1}"} for index in range(width)}}
        for level in range(depth)}
    definition_dict[f"D{depth}"] = {"type": "string"}
    return {"type": "object", "properties": {"root": {"$ref": "#/$defs/D0"}},
            "$defs": definition_dict}


@pytest.mark.parametrize(("width", "depth"), [(2, 20), (10, 6), (30, 4)])
def test_reference_fan_out_stays_bounded(width, depth):
    schema = fan_out_schema(width, depth)
    assert size(ts.normalize_schema(schema)) <= (MAX_REF_EXPANSION_COUNT + 1) * size(schema)


def nest(depth, wrap, leaf):
    node = leaf
    for _ in range(depth):
        node = wrap(node)
    return node


WRAPPER_LIST = [
    lambda node: {"type": "object", "properties": {"a": node}},
    lambda node: {"type": "array", "items": node},
    lambda node: {"type": "object", "additionalProperties": node},
    lambda node: {"anyOf": [node, {"type": "null"}]},
    lambda node: {"allOf": [node]},
]


def test_schema_past_the_converter_limit_is_refused_too_deep():
    schema = {"type": "object", "properties": {"x": nest(600, WRAPPER_LIST[0],
                                                          {"type": "string"})}}
    with pytest.raises(ts.InvalidRequestError) as raised:
        ts.get_argument_summary(schema)
    assert raised.value.code == ts.TOO_DEEP


# a wrapper adds up to two levels of Python nesting, three wrappers six:
# 150 levels of schema stay under the converter's limit of 1,000
@given(depth=st.sampled_from([1, 63, 64, 65, 150]),
       wrap_list=st.lists(st.sampled_from(WRAPPER_LIST), min_size=1, max_size=3))
def test_schema_depth_is_bounded(depth, wrap_list):
    def wrap(node):
        for item in wrap_list:
            node = item(node)
        return node

    schema = {"type": "object", "properties": {"x": nest(depth, wrap, {"type": "string"})}}
    summary = ts.get_argument_summary(schema)
    ts.get_schema_hash(schema)
    assert all(len(entry["path"]) <= ts.MAX_DEPTH for entry in summary)


# canonical JSON

def finite_json(max_leaves=12):
    return json_values(max_leaves=max_leaves, text=edge_text(max_size=8))


def as_binary64(value, every_integer=False):
    """Return a JSON value with integers from 2^53 (or all) replaced by their binary64 value."""
    if isinstance(value, dict):
        return {key: as_binary64(item, every_integer) for key, item in value.items()}
    if isinstance(value, list):
        return [as_binary64(item, every_integer) for item in value]
    if (isinstance(value, int) and not isinstance(value, bool)
            and (every_integer or abs(value) >= 2**53)):
        return float(value)
    return value


@given(value=finite_json())
def test_canonical_json_reads_back(value):
    # numbers read back as binary64: 2.443180096363495e+16 is written 24431800963634950
    text = ts.to_canonical_json(value)
    assert json.loads(text, parse_int=float) == as_binary64(value, every_integer=True)
    assert ts.to_canonical_json(json.loads(text)) == text


@pytest.mark.differential
@given(value=st.one_of(finite_json(), edge_numbers()))
def test_canonical_json_equals_rfc8785(value):
    # rfc8785 refuses integers beyond 2^53; the profile writes their binary64 value
    try:
        reference = rfc8785.dumps(as_binary64(value)).decode("utf-8")
    except (rfc8785.FloatDomainError, OverflowError):
        with pytest.raises(ts.CanonicalJsonError):
            ts.to_canonical_json(value)
        return
    assert ts.to_canonical_json(value) == reference, value
