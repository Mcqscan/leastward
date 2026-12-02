"""
Intention:
    Hypothesis strategies shared by the property tests of `agentdiet`
    (`test_properties_*.py`): JSON values with the edges the profile cares
    about, request bodies as raw text (duplicate member names, escapes,
    surrogates, number spellings), JSON Schemas of the shapes chapter 3 of
    the profile reads, and the inputs of the conformance vectors as seeds.

Implementation details:
    - JSON trees: a request body is drawn as a tree whose objects are lists
      of `(key, child)` pairs, so that two members may share a name, then
      rendered by `render_json` with random escapes (`\\u` escapes of any
      character, surrogate pairs escaped as two units, lone surrogates)
      and number spellings (`1e2`, `1E+02`, `100.0`, `-0`). `tree_to_value`
      gives the value a parser keeping the last member reads, and
      `has_duplicate_name` / `has_lone_surrogate` say what the profile
      refuses (section 4.6).
    - strings: `edge_text` mixes ASCII, the characters the parameter rule
      refuses, line breaks of UAX #14, non-BMP characters, the Kelvin sign
      and fullwidth letters, NUL and surrogates when asked.
    - numbers: `edge_numbers` draws integers around +-(2^53 - 1) and 2^63,
      floats with few and many decimals, subnormals, `-0.0`; never NaN or
      an infinity unless asked (`json.loads` reads `1e400` as one).
    - schemas: `schemas()` draws objects of typed nodes (`type` as a
      string or a list, nullable unions as Pydantic writes them, `format:
      date-time`), `properties`, `additionalProperties`, `items`, local
      `$ref` into `$defs` (recursive ones included), boolean sub-schemas
      and keywords the profile ignores.
    - seeds: `load_vector_inputs(family)` returns the `input` of every
      case of a vector family; `vector_seeds(family, key)` samples one
      member of them, so strategies start from the vectors and mutate.

Usage tips:
    from strategies import request_trees, render_json, schemas
"""

import json
import string
from pathlib import Path

from hypothesis import strategies as st

VECTOR_DIR = Path(__file__).resolve().parents[3] / "spec" / "vectors"

MAX_SAFE_INTEGER = 2**53 - 1

# characters the parameter rule refuses, line breaks of UAX #14 among them
UNSAFE_CHARACTER_LIST = ['"', "\\", "\n", "\x0b", "\x0c", "\r", "\x85", " ", " "]
# characters that look like ASCII to a careless reader
LOOKALIKE_CHARACTER_LIST = ["K", "ａ", "ı", "ſ", "а", "é",
                            "é", "\U0001f600", "．", "。", "\x00", "\t", " ",
                            ";", "%", "@", ".", "/", ":", ",", "#", "?"]
LONE_SURROGATE_LIST = ["\ud800", "\udbff", "\udc00", "\udfff"]


def edge_text(alphabet=string.ascii_letters + string.digits, max_size=12, surrogates=False):
    """Draw strings mixing an alphabet with unsafe and lookalike characters."""
    piece_list = [st.sampled_from(alphabet), st.sampled_from(UNSAFE_CHARACTER_LIST),
                  st.sampled_from(LOOKALIKE_CHARACTER_LIST),
                  st.characters(codec="utf-8")]
    if surrogates:
        piece_list.append(st.sampled_from(LONE_SURROGATE_LIST))
    return st.lists(st.one_of(*piece_list), max_size=max_size).map("".join)


def edge_integers():
    """Draw integers around the boundaries the projection uses."""
    boundary_list = [0, 1, -1, MAX_SAFE_INTEGER, MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER,
                     -MAX_SAFE_INTEGER - 1, 2**63 - 1, 2**63, -(2**63), 2**64, 10**6, 10**13]
    return st.one_of(st.integers(-1000, 1000), st.sampled_from(boundary_list),
                      st.sampled_from(boundary_list).flatmap(
                          lambda bound: st.integers(bound - 3, bound + 3)))


def edge_floats():
    """Draw finite floats: few and many decimals, subnormals, -0.0, large ones."""
    return st.one_of(
        st.decimals(min_value=-1000, max_value=1000, places=6, allow_nan=False)
        .map(float),
        st.decimals(min_value=-10, max_value=10, places=9, allow_nan=False).map(float),
        st.sampled_from([0.0, -0.0, 5e-324, 1e-7, 1e21, 9.2e12, 9.3e12, 1.7976931348623157e308,
                         2.0**53, 2.0**63, 0.1, 0.3, 1e-6, 1.5e-6]),
        st.floats(allow_nan=False, allow_infinity=False),
    )


def edge_numbers():
    return st.one_of(edge_integers(), edge_floats())


def json_values(max_leaves=12, text=None):
    """Draw JSON values as `json.loads` returns them, finite numbers only."""
    if text is None:
        text = edge_text()
    scalar = st.one_of(st.none(), st.booleans(), edge_numbers(), text)
    return st.recursive(
        scalar,
        lambda children: st.one_of(st.lists(children, max_size=4),
                                   st.dictionaries(text, children,
                                                   max_size=4)),
        max_leaves=max_leaves)


# raw JSON text

@st.composite
def json_trees(draw, max_leaves=12, surrogates=True, duplicates=True):
    """Draw a JSON tree: `("object", [(key, child), ...])`, `("array", [...])` or a scalar.

    A scalar is `("string", text)`, `("number", spelling)` (the JSON text
    of the number) or `("literal", "true" | "false" | "null")`.
    """
    key = edge_text(max_size=6, surrogates=surrogates)
    scalar = st.one_of(
        edge_text(surrogates=surrogates).map(lambda text: ("string", text)),
        number_spellings().map(lambda spelling: ("number", spelling)),
        st.sampled_from(["true", "false", "null"]).map(lambda literal: ("literal", literal)))

    def extend(children):
        if duplicates:
            pair_list = st.lists(st.tuples(key, children), max_size=4).flatmap(
                _with_duplicate)
        else:
            pair_list = st.lists(st.tuples(key, children), max_size=4,
                                 unique_by=lambda pair: join_pairs(pair[0]))
        return st.one_of(st.lists(children, max_size=4).map(lambda items: ("array", items)),
                         pair_list.map(lambda pairs: ("object", pairs)))

    return draw(st.recursive(scalar, extend, max_leaves=max_leaves))


def _with_duplicate(pair_list):
    """Sometimes repeat one member name of an object, with another value."""
    if not pair_list:
        return st.just(pair_list)
    return st.one_of(
        st.just(pair_list),
        st.tuples(st.integers(0, len(pair_list) - 1), st.integers(0, len(pair_list))).map(
            lambda pick: _insert_duplicate(pair_list, *pick)))


def _insert_duplicate(pair_list, source, position):
    duplicate = (pair_list[source][0], ("literal", "null"))
    return pair_list[:position] + [duplicate] + pair_list[position:]


@st.composite
def number_spellings(draw):
    """Draw the JSON text of a number, in one of its spellings."""
    number = draw(edge_numbers())
    if isinstance(number, int):
        spelling = draw(st.sampled_from(["plain", "fraction", "exponent"]))
        if spelling == "fraction":
            return f"{number}.0"
        if spelling == "exponent" and number % 100 == 0 and number:
            return f"{number // 100}E+02"
        return str(number)

    text = repr(number)
    if draw(st.booleans()) and "e" in text:
        text = text.replace("e", "E")
    return text


def render_json(tree, escape):
    """Render a JSON tree as text; `escape(text)` writes the inside of a string."""
    kind, content = tree
    if kind == "object":
        member_list = [f'"{escape(key)}":{render_json(child, escape)}'
                       for key, child in content]
        return "{" + ",".join(member_list) + "}"
    if kind == "array":
        return "[" + ",".join(render_json(child, escape) for child in content) + "]"
    if kind == "string":
        return f'"{escape(content)}"'
    return content


def escapers():
    """Draw a function writing the inside of a JSON string, with random \\u escapes."""
    return st.randoms(use_true_random=False).map(_make_escaper)


def _make_escaper(random):
    def escape(text):
        piece_list = []
        for character in text:
            code = ord(character)
            if 0xD800 <= code <= 0xDFFF:
                piece_list.append(f"\\u{code:04x}")
            elif code > 0xFFFF and random.random() < 0.5:
                high, low = _to_surrogate_pair(code)
                piece_list.append(f"\\u{high:04x}\\u{low:04x}")
            elif character in '"\\' or code < 0x20 or random.random() < 0.2:
                piece_list.append(f"\\u{code:04X}" if code <= 0xFFFF and random.random() < 0.5
                                  else json.dumps(character, ensure_ascii=True)[1:-1])
            else:
                piece_list.append(character)
        return "".join(piece_list)

    return escape


def _to_surrogate_pair(code):
    offset = code - 0x10000
    return 0xD800 + (offset >> 10), 0xDC00 + (offset & 0x3FF)


def tree_to_value(tree):
    """Return the value of a tree as a parser keeping the last member reads it."""
    kind, content = tree
    if kind == "object":
        return {join_pairs(key): tree_to_value(child) for key, child in content}
    if kind == "array":
        return [tree_to_value(child) for child in content]
    if kind == "string":
        return join_pairs(content)
    return json.loads(content)


def join_pairs(text):
    """Join adjacent surrogates into the character they encode, as a JSON parser does."""
    return text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def has_duplicate_name(tree):
    kind, content = tree
    if kind == "object":
        key_list = [join_pairs(key) for key, _ in content]
        if len(set(key_list)) != len(key_list):
            return True
        return any(has_duplicate_name(child) for _, child in content)
    if kind == "array":
        return any(has_duplicate_name(child) for child in content)
    return False


def has_lone_surrogate(tree):
    kind, content = tree
    if kind == "object":
        return any(_holds_surrogate(key) or has_lone_surrogate(child) for key, child in content)
    if kind == "array":
        return any(has_lone_surrogate(child) for child in content)
    return kind == "string" and _holds_surrogate(content)


def _holds_surrogate(text):
    text = join_pairs(text)
    return any(0xD800 <= ord(character) <= 0xDFFF for character in text)


# schemas

TYPE_NAME_LIST = ["null", "boolean", "object", "array", "number", "string", "integer"]
ANNOTATION_KEY_LIST = ["title", "description", "default", "examples", "deprecated",
                       "readOnly", "writeOnly", "$comment"]
IGNORED_KEY_LIST = ["enum", "const", "minimum", "maximum", "pattern", "minLength", "required",
                    "not", "if", "prefixItems", "patternProperties", "$schema"]
PROPERTY_NAME_LIST = ["a", "b", "amount", "when", "tags", "x y", "é", "\U0001f600",
                      "~1", "a/b", "%25"]


def type_values():
    """Draw a `type` member: a name, a list of names, or a non-standard name."""
    name = st.sampled_from(TYPE_NAME_LIST)
    return st.one_of(name, st.lists(name, min_size=1, max_size=3),
                     st.sampled_from(["int", "any", ["integer", "any"]]))


@st.composite
def schemas(draw, max_leaves=10, min_properties=0):
    """Draw a tool `inputSchema`: an object of typed nodes, with `$defs` and references."""
    def_name_list = draw(st.lists(st.sampled_from(["A", "B", "C"]), max_size=3, unique=True))
    ref = (st.sampled_from([f"#/$defs/{name}" for name in def_name_list]) if def_name_list
           else st.nothing())
    ref = st.one_of(ref, st.sampled_from(["#", "#/properties/a", "#/$defs/missing",
                                          "https://example.com/s.json", "#/$defs/%zz",
                                          "#/definitions/A"]))

    leaf = st.one_of(
        st.fixed_dictionaries({"type": type_values()}),
        st.fixed_dictionaries({"type": st.just("string"), "format": st.just("date-time")}),
        st.fixed_dictionaries({"$ref": ref}),
        st.fixed_dictionaries({"$ref": ref, "description": st.just("d")}),
        st.builds(dict), st.booleans())

    def extend(children):
        node = st.fixed_dictionaries(
            {}, optional={"type": type_values(),
                          "properties": st.dictionaries(st.sampled_from(PROPERTY_NAME_LIST),
                                                        children, max_size=3),
                          "additionalProperties": children,
                          "items": children,
                          "format": st.sampled_from(["date-time", "email", "uri"]),
                          "description": st.just("d"),
                          "enum": st.just([1, "a"])})
        union = st.tuples(st.sampled_from(["anyOf", "oneOf", "allOf"]),
                          st.lists(st.one_of(children, st.just({"type": "null"})),
                                   min_size=1, max_size=3))
        return st.one_of(node, union.map(lambda pair: {pair[0]: pair[1]}))

    node = st.recursive(leaf, extend, max_leaves=max_leaves)
    property_dict = draw(st.dictionaries(st.sampled_from(PROPERTY_NAME_LIST), node,
                                         min_size=min_properties, max_size=4))
    schema = {"type": "object", "properties": property_dict}
    if def_name_list:
        schema["$defs"] = {name: draw(node) for name in def_name_list}
    if draw(st.booleans()):
        schema["additionalProperties"] = draw(node)
    return schema


# conformance vectors as seeds

def load_vector_inputs(family):
    """Return the `input` of every case of a vector family."""
    return [json.loads(path.read_text(encoding="utf-8"))["input"]
            for path in sorted((VECTOR_DIR / family).glob("*.json"))]


def vector_seeds(family, key):
    """Sample the member `key` of the inputs of a family that have it."""
    value_list = [case_input[key] for case_input in load_vector_inputs(family)
                  if key in case_input]
    return st.sampled_from(value_list)
