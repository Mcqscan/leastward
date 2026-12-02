"""
Intention:
    Property tests of how a request is read before any projection (section
    4.6 of the profile): `ts.parse_request_body` and `ts.read_call_params`
    on generated request texts.

Implementation details:
    - bodies are drawn as JSON trees (`strategies.json_trees`) with
      duplicate member names, escaped characters, surrogate pairs, lone
      surrogates and number spellings, then rendered as text; half of them
      without duplicates or lone surrogates, so that large bodies are
      accepted and compared too.
    - properties:
      - the reading is total: it returns, or raises `InvalidRequestError`
        (with a code of `INVALID_REQUEST_CODE_LIST`) or `ValueError`;
      - a duplicate member name at any depth is refused
        (`duplicate_name`), checked first; otherwise a lone surrogate in
        any key or string is refused (`surrogate`);
      - an accepted body reads as plain `json.loads` reads it, and as the
        tree it was rendered from: one reading;
      - `read_call_params` refuses params of the wrong shape and returns
        the name and arguments of the others, `{}` for absent arguments;
      - a body nested deeper than `MAX_DEPTH` is refused (`too_deep`),
        whatever the depth, never with a `RecursionError`; so are parsed
        arguments deeper than `MAX_ARGUMENTS_DEPTH`.

Usage tips:
    uv run pytest tests/test_properties_request.py
"""

import json
import random

import pytest
from leastward.tool_schema import tool_schema as ts
from hypothesis import event, example, given
from hypothesis import strategies as st
from strategies import (
    _make_escaper,
    escapers,
    has_duplicate_name,
    has_lone_surrogate,
    json_trees,
    json_values,
    render_json,
    tree_to_value,
    vector_seeds,
)


def read_body(text):
    """Return ("ok", value), ("invalid", code) or ("parse_error", None)."""
    try:
        return "ok", ts.parse_request_body(text)
    except ts.InvalidRequestError as error:
        assert error.code in ts.INVALID_REQUEST_CODE_LIST
        return "invalid", error.code
    except ValueError:
        return "parse_error", None


# half the trees hold neither duplicates nor lone surrogates: otherwise most
# trees hold one, and only small ones reach the accepted branch
@given(tree=st.one_of(json_trees(), json_trees(duplicates=False, surrogates=False)),
       escape=escapers())
# two names holding different lone surrogates are two names
@example(tree=("object", [("\ud800", ("array", [])), ("\udbff", ("array", []))]),
         escape=_make_escaper(random.Random(0)))
def test_body_reading_refuses_duplicates_then_surrogates(tree, escape):
    # drawn trees stay far within MAX_DEPTH
    text = render_json(tree, escape)
    outcome, result = read_body(text)
    event(f"{outcome} {result}" if outcome == "invalid" else f"{outcome}, top {tree[0]}")

    if has_duplicate_name(tree):
        assert (outcome, result) == ("invalid", ts.DUPLICATE_NAME), text
    elif has_lone_surrogate(tree):
        assert (outcome, result) == ("invalid", ts.SURROGATE), text
    else:
        assert outcome == "ok", text
        assert result == tree_to_value(tree)
        assert result == json.loads(text)


@given(text=st.one_of(st.text(), st.binary().map(lambda data: data.decode("latin-1")),
                      vector_seeds("projection", "request")),
       cut=st.integers(0, 200))
def test_body_reading_is_total_on_any_text(text, cut):
    read_body(text)
    read_body(text[:cut])


@given(params=st.one_of(json_values(), st.fixed_dictionaries(
    {"name": st.one_of(st.text(), json_values())},
    optional={"arguments": st.one_of(json_values(), st.dictionaries(st.text(), json_values()))})))
def test_call_params_are_read_or_refused(params):
    try:
        name, arguments = ts.read_call_params(params)
    except ts.InvalidRequestError as error:
        assert error.code in (ts.INVALID_PARAMS, ts.SURROGATE)
        shape_ok = (isinstance(params, dict) and isinstance(params.get("name"), str)
                    and isinstance(params.get("arguments", {}), dict))
        assert (error.code == ts.INVALID_PARAMS) is (not shape_ok)
        if error.code == ts.SURROGATE:
            assert ts.holds_surrogate(params["name"]) or ts.holds_surrogate(params["arguments"])
        return

    assert isinstance(params, dict)
    assert name == params["name"]
    assert arguments == params.get("arguments", {})
    assert not ts.holds_surrogate(name) and not ts.holds_surrogate(arguments)


def nested_text(shape, depth):
    if shape == "array":
        return "[" * depth + "]" * depth
    return '{"a":' * (depth - 1) + "{}" + "}" * (depth - 1)


@pytest.mark.parametrize("depth", [1, ts.MAX_DEPTH, ts.MAX_DEPTH + 1, 400, 1000, 100_000])
@pytest.mark.parametrize("shape", ["array", "object"])
def test_depth_beyond_the_limit_is_refused(depth, shape):
    outcome, result = read_body(nested_text(shape, depth))
    if depth <= ts.MAX_DEPTH:
        assert outcome == "ok"
        assert ts.get_depth(result) == depth
    else:
        assert (outcome, result) == ("invalid", ts.TOO_DEEP)


def nested_value(depth):
    value = {}
    for _ in range(depth - 1):
        value = {"a": value}
    return value


@pytest.mark.parametrize("depth", [ts.MAX_ARGUMENTS_DEPTH, ts.MAX_ARGUMENTS_DEPTH + 1, 5000])
def test_parsed_arguments_beyond_the_limit_are_refused(depth):
    arguments = nested_value(depth)
    if depth <= ts.MAX_ARGUMENTS_DEPTH:
        assert ts.read_call_params({"name": "t", "arguments": arguments})[1] == arguments
        ts.get_fact_list("s", "t", arguments, {"type": "object"})
        return

    for read in (lambda: ts.read_call_params({"name": "t", "arguments": arguments}),
                 lambda: ts.get_fact_list("s", "t", arguments, {"type": "object"})):
        with pytest.raises(ts.InvalidRequestError) as raised:
            read()
        assert raised.value.code == ts.TOO_DEEP


@given(tree=json_trees(duplicates=False, surrogates=False), escape=escapers(),
       wrap=st.integers(0, ts.MAX_DEPTH + 2))
def test_depth_is_counted_on_the_whole_body(tree, escape, wrap):
    text = "[" * wrap + render_json(tree, escape) + "]" * wrap
    outcome, result = read_body(text)
    depth = wrap + ts.get_depth(tree_to_value(tree))
    if depth > ts.MAX_DEPTH:
        assert (outcome, result) == ("invalid", ts.TOO_DEEP)
    else:
        assert outcome == "ok"
