"""
Intention:
    Property tests of how a request is read before any projection (section
    4.6 of the profile): `ts.parse_request_body` and `ts.read_call_params`
    on generated request texts.

Implementation details:
    - bodies are drawn as JSON trees (`strategies.json_trees`) with
      duplicate member names, escaped characters, surrogate pairs, lone
      surrogates and number spellings, then rendered as text.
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
      - nesting deeper than any parser allows is refused with a documented
        error, never a `RecursionError`.

Usage tips:
    uv run pytest tests/test_properties_request.py
"""

import json

import pytest
from agentdiet.tool_schema import tool_schema as ts
from hypothesis import given
from hypothesis import strategies as st
from strategies import (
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


@given(tree=json_trees(), escape=escapers())
def test_body_reading_refuses_duplicates_then_surrogates(tree, escape):
    text = render_json(tree, escape)
    outcome, result = read_body(text)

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


# open finding: RecursionError from about 330 levels; the profile sets no limit
@pytest.mark.parametrize("depth", [100, pytest.param(400, marks=pytest.mark.xfail(
    strict=True, raises=RecursionError)), *[pytest.param(depth, marks=pytest.mark.xfail(
        strict=True, raises=RecursionError)) for depth in (1000, 5000, 100_000)]])
@pytest.mark.parametrize("shape", ["array", "object"])
def test_deep_nesting_is_refused_with_a_documented_error(depth, shape):
    if shape == "array":
        text = "[" * depth + "]" * depth
    else:
        text = '{"a":' * depth + "1" + "}" * depth
    read_body(text)
