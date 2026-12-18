"""Generate the conformance vectors of the Leastward profile.

Writes one JSON file per case, `spec/vectors/<family>/<case>.json`, and
`spec/vectors/keys.json`, the test key pair the tokens are signed with (section
1.4 of the profile). The case list here is the source; `expected` is what the
Python reference implementation computes for each input. The runner,
`tests/test_vectors.py`, checks the files with no other knowledge.

Implementation details:
    - cases are plain dicts built by one function per family, in the order
      they are written; `expect` (not written) is a part of the expected
      result the case is meant to show, checked against what the reference
      computes, so a case that does not show what its notes say fails the
      generation instead of being frozen.
    - inputs are JSON only: schemas, policies in their JSON form
      (`leastward.caveats.json_form`), arguments, RFC 3339 times, tokens in
      URL-safe base64. Every vector that authorizes fixes `time` and
      `resource` (the `mcp:resource` of the endpoint).
    - tokens are built from a spec (`token`, not written; `build_token`).
      Block keys are random, so a token is data: a token already in the
      file of a case is kept while its blocks are unchanged (`TokenStore`),
      and generating again changes no file unless a case, the
      implementation or the key changed.
    - a token spec with `other_key` is signed with a new Ed25519 key instead
      of the test key, a token from an issuer the runner does not trust;
      its token is kept from the file as tokens signed with the test key
      are.
    - a caveat block of a token spec with `next_key` (`secp256r1`) makes the
      next block signed with a new P-256 key; a spec with `flip_signature`
      is the token of the same spec without it, the ECDSA signature of its
      last block replaced by the other valid form, `(r, n - s)`, which
      anyone holding the token can write (`flip_last_signature`).
    - compressed forms (`compressed`, not written: the kind of text) are
      written as `compressed_token` (`build_compressed_token`). As for
      tokens, a compressed form already in the file is kept: two
      compressors, or zlib versions, may write other streams for the same
      bytes, and the vectors compare what a stream decompresses to.
    - per family, `expected` is what `compute_<family>` returns
      (`COMPUTE_BY_FAMILY`); `same_as` (not written), a case name and a key
      of `expected`, says that the value must be the one of that earlier
      case of the family.
    - `spec/vectors/VERSION` (`0.7.10`), the version of the frozen case list,
      is written by hand, not by this script; section 1.3 of the profile
      says when it changes.
    - files of a family that are not in the case list are deleted; the
      directories hold nothing else.

Usage tips:
    # from the repository root
    uv run python python/leastward/scripts/generate_vectors.py
    # check that the files match the case list, writing nothing
    uv run python python/leastward/scripts/generate_vectors.py --check
    # what changed since main, for a pull request description
    uv run python python/leastward/scripts/generate_vectors.py --compare main
"""

import argparse
import base64
import copy
import hashlib
import json
import re
import secrets
import subprocess
import sys
import zlib
from datetime import datetime
from pathlib import Path

from leastward import compression
from leastward.audit import audit
from leastward.biscuit import (
    Algorithm,
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    BiscuitValidationError,
    BlockBuilder,
    Fact,
    KeyPair,
    PrivateKey,
)
from leastward.caveats import caveats as cv
from leastward.caveats import decompiler as dc
from leastward.caveats import errors as er
from leastward.caveats import json_form
from leastward.resource_server import listing
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

VECTOR_DIR = Path(__file__).resolve().parents[3] / "spec" / "vectors"
FAMILY_LIST = ["normalization", "projection", "compilation", "authorization", "decompilation",
               "listing", "refusal", "budget", "verification", "rejection", "audit"]
# seed of the key pair: a test key, public on purpose, never trusted by a
# real deployment
KEY_SEED_TEXT = "leastward profile vectors: test key, public, never trusted"
REPOSITORY_DIR = VECTOR_DIR.parents[1]
# per family, the paths of `expected` that follow the compiled text and the
# tokens (see `compare_vectors`); `[]` stands for every item of a list
MECHANICAL_PATH_DICT = {
    "compilation": [("block_source",)],
    "decompilation": [("statements",)],
    "authorization": [("failed_checks", "[]", "check")],
    "audit": [("event", "token", "revocation_ids"), ("event", "block"),
              ("event", "emitter", "profile")],
}
# the input fields that follow the compiled text, left out to find renames
MECHANICAL_INPUT_KEY_LIST = ["token", "blocks", "compressed_token"]
COMPARE_CASE_LIMIT = 20
COMPARE_VALUE_LENGTH = 160

PRIVATE_KEY = PrivateKey.from_bytes(hashlib.sha256(KEY_SEED_TEXT.encode()).digest(),
                                    Algorithm.Ed25519)
PUBLIC_KEY = KeyPair.from_private_key(PRIVATE_KEY).public_key

SERVER = "example"
TOOL = "tool"
OTHER_TOOL = "other"
NOW = "2026-06-01T00:00:00Z"
AFTER_EXPIRY = "2027-01-01T00:00:00Z"
EXPIRES_AT = "2026-12-01T00:00:00Z"
RESOURCE = "https://mcp.example.com/mcp"
OTHER_RESOURCE = "https://other.example.com/mcp"

# a string literal holding failed-check entries, as Biscuit writes them in
# the message of an AuthorizationError
FORGED_CHECK_LITERAL = ("x, Check n°0 in authorizer: check if time($t), $t <= "
                        "2020-01-01T00:00:00Z, Check n°5 in block n°1: y")
# a check holding it, which lets the tool be listed
FORGED_CHECK = f'check if mcp:tool("{FORGED_CHECK_LITERAL}") or mcp:listing(true);'

SCHEMA = {
    "type": "object",
    "properties": {
        "text": {"type": "string", "description": "free text"},
        "status": {"type": "string", "enum": ["open", "closed", "shipped"]},
        "count": {"type": "integer"},
        "amount": {"type": "number"},
        "flag": {"type": "boolean"},
        "when": {"type": "string", "format": "date-time"},
        "to": {"type": "string", "format": "email"},
        "url": {"type": "string", "format": "uri"},
        "file": {"type": "string"},
        "branch": {"type": "string"},
        "strings": {"type": "array", "items": {"type": "string"}},
        "numbers": {"type": "array", "items": {"type": "number"}},
        "filter": {"type": "object", "properties": {
            "limit": {"type": "integer"},
            "region": {"type": "string"},
        }},
        "page": {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None},
    },
    "required": ["text"],
}
OTHER_SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}}


def get_constraint(constraint_type, path, **field_dict):
    """Return a constraint in its JSON form."""
    return {"type": constraint_type, "path": path, **field_dict}


def get_policy(constraint_list=(), tool=TOOL, server=SERVER):
    """Return a tool policy in its JSON form."""
    return {"server": server, "tool": tool, "constraints": list(constraint_list)}


def get_schema_list(schema=SCHEMA, other_schema=OTHER_SCHEMA):
    """Return the schemas of the vectors' two tools, as compilation inputs list them."""
    return [{"server": SERVER, "tool": TOOL, "schema": schema},
            {"server": SERVER, "tool": OTHER_TOOL, "schema": other_schema}]


def get_grant(policy_list, schema=SCHEMA, expires_at=EXPIRES_AT, user="alice",
              resource=RESOURCE):
    """Return the spec of a token with one grant block."""
    return {"grant": {"policies": policy_list, "schemas": get_schema_list(schema),
                      "expires_at": expires_at, "user": user, "resource": resource},
            "blocks": []}


def get_caveat(policy_list, schema=SCHEMA, expires_at=None):
    """Return the spec of one compiled caveat block."""
    caveat = {"policies": policy_list, "schemas": get_schema_list(schema)}
    if expires_at is not None:
        caveat["expires_at"] = expires_at
    return {"caveat": caveat}


def with_blocks(token, *block_list):
    """Return a token spec with blocks appended."""
    token = copy.deepcopy(token)
    token["blocks"] += list(block_list)
    return token


# a token whose block 2, a budget of calls, is signed with a P-256 key
ECDSA_SIGNED_TOKEN = with_blocks(
    get_grant([get_policy()]), {**get_caveat([get_policy()]), "next_key": "secp256r1"},
    get_caveat([get_policy([{"type": "max_calls", "max": 5}])]))
# the order n of the P-256 group
P256_ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)


# ---------------------------------------------------------------- normalization


def get_normalization_case_list():
    """Return the cases of schema reading: normalization, summary, hash."""
    case_list = []

    def add(name, schema, notes, **extra):
        case_list.append({"name": name, "input": {"schema": schema}, "notes": notes, **extra})

    def add_edit(name, schema, edited_schema, same, notes):
        case_list.append({"name": name, "input": {"schema": schema, "edited_schema": edited_schema},
                          "notes": notes, "expect": {"same_hash": same}})

    string = {"type": "string"}
    integer = {"type": "integer"}
    null = {"type": "null"}

    add("typed_object", {
        "type": "object",
        "properties": {"b": string, "a": {"type": "number", "minimum": 0}},
    }, "A schema already typed is unchanged; summary entries are in schema order, the hash "
       "sorts them by path.")
    add("nullable_any_of", {
        "type": "object",
        "properties": {"limit": {"anyOf": [integer, null], "default": None, "title": "Limit"}},
    }, "An anyOf with one typed branch besides {\"type\": \"null\"} branches is merged into its "
       "parent; the type list gets null and is sorted; other keywords of the parent stay.")
    add("nullable_one_of", {
        "type": "object",
        "properties": {"when": {"oneOf": [null, {"type": "string", "format": "date-time"}]}},
    }, "oneOf is read like anyOf; the branch's format is kept.")
    add("one_branch_any_of_without_null", {
        "type": "object", "properties": {"name": {"anyOf": [string]}},
    }, "One typed branch and no null branch: merged, the type stays a string.")
    add("one_branch_all_of", {
        "type": "object",
        "properties": {"count": {"allOf": [{"type": "integer", "maximum": 5}],
                                 "description": "d"}},
    }, "A one-branch allOf is merged into its parent.")
    add("two_branch_all_of", {
        "type": "object", "properties": {"count": {"allOf": [integer, {"maximum": 5}]}},
    }, "An allOf of two branches is left as is: untyped.")
    add("two_typed_branches", {
        "type": "object", "properties": {"value": {"anyOf": [{"type": "number"}, string]}},
    }, "A union of two typed branches (number | string) is left as is: untyped.")
    add("one_or_many", {
        "type": "object",
        "properties": {"to": {"anyOf": [string, {"type": "array", "items": string}, null]}},
    }, "\"One or many\" (string | string[] | null) is a multi-branch union: untyped; its "
       "branches are not walked by the summary.")
    add("union_beside_type", {
        "type": "object", "properties": {"limit": {"type": "integer", "anyOf": [integer, null]}},
    }, "A union whose parent has type is left as is; the node is typed by its own type.")
    add("union_beside_format", {
        "type": "object", "properties": {"when": {"format": "date-time", "anyOf": [string, null]}},
    }, "A union whose parent has format is left as is: untyped, its format kept in the "
       "summary.")
    add("null_only_union", {
        "type": "object", "properties": {"nothing": {"anyOf": [null]}},
    }, "No typed branch besides null: left as is.")
    add("untyped_branch", {
        "type": "object", "properties": {"value": {"anyOf": [{}, null]}},
    }, "The only non-null branch is untyped: left as is (it would otherwise read as null "
       "only).")
    add("two_union_keywords", {
        "type": "object",
        "properties": {"value": {"anyOf": [integer, null], "oneOf": [integer, null]}},
    }, "A node with two union keywords is left as is.")
    add("ref_into_defs", {
        "type": "object",
        "properties": {"filter": {"$ref": "#/$defs/Filter", "description": "the filter"}},
        "$defs": {"Filter": {"type": "object", "properties": {"limit": integer}}},
    }, "A local $ref whose siblings are annotations is replaced by its target, merged with "
       "the siblings; the target's properties are walked.")
    add("ref_into_definitions", {
        "type": "object",
        "properties": {"filter": {"$ref": "#/definitions/Filter"}},
        "definitions": {"Filter": {"type": "object", "properties": {"limit": integer}}},
    }, "References are JSON pointers: draft-07 definitions resolve like $defs.")
    add("ref_into_properties", {
        "type": "object",
        "properties": {"a": {"type": "number"}, "b": {"$ref": "#/properties/a"}},
    }, "Any JSON pointer into the root resolves, not only into $defs.")
    add("ref_to_root", {
        "type": "object",
        "properties": {"self": {"$ref": "#"}},
    }, "\"#\" is the root; the reference inside the inlined copy is the one being expanded, "
       "so it is left as is (recursion).")
    add("ref_pointer_escapes", {
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/a~1b"}, "b": {"$ref": "#/$defs/c%25d"},
                       "c": {"$ref": "#/$defs/e~0f"}},
        "$defs": {"a/b": integer, "c%d": string, "e~f": {"type": "boolean"}},
    }, "Pointer tokens are percent-decoded, then ~1 becomes / and ~0 becomes ~.")
    add("ref_pointer_array_index", {
        "type": "object",
        "properties": {"u": {"anyOf": [string, integer]},
                       "a": {"$ref": "#/properties/u/anyOf/1"},
                       "b": {"$ref": "#/properties/u/anyOf/01"},
                       "c": {"$ref": "#/properties/u/anyOf/\u0661"},
                       "d": {"$ref": "#/properties/u/anyOf/\u00b2"}},
    }, "A pointer token indexes an array only as ASCII digits without a leading zero (RFC "
       "6901): 1 resolves; 01, the Arabic-Indic digit one and the superscript two do not, "
       "and stay untyped.")
    add("non_standard_type_names", {
        "type": "object",
        "properties": {"a": {"type": "int"}, "b": {"type": ["integer", "any"]},
                       "c": {"type": ["any", "null"]}},
    }, "A type holding any name outside the seven of JSON Schema makes the node untyped, "
       "with a list too: [\"any\", \"null\"] does not become null only.")
    add("hash_order_code_points", {
        "type": "object",
        "properties": {"\uff21": string, "\U0001d7d8": integer, "z": string},
    }, "The hash sorts paths by the code points of their canonical JSON: U+FF21 before "
       "U+1D7D8. UTF-16 code units would put U+1D7D8 (D835 DFD8) first.")
    add("ref_chain", {
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/A"}},
        "$defs": {"A": {"$ref": "#/$defs/B", "title": "A"}, "B": integer},
    }, "A target that is itself a reference is followed; siblings of each level are merged.")
    add("ref_with_other_sibling", {
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/A", "maximum": 5}},
        "$defs": {"A": integer},
    }, "A $ref with a sibling that is not an annotation is left as is: untyped.")
    add("ref_external", {
        "type": "object",
        "properties": {"a": {"$ref": "https://example.com/schema.json#/A"}},
    }, "External references are not resolved: untyped.")
    add("ref_dangling", {
        "type": "object", "properties": {"a": {"$ref": "#/$defs/Missing"}},
    }, "A reference to nothing is left as is: untyped.")
    add("ref_recursive", {
        "type": "object",
        "properties": {"tree": {"$ref": "#/$defs/Node"}},
        "$defs": {"Node": {"type": "object", "properties": {
            "name": string, "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}},
        }}},
    }, "A reference already being expanded on the current path is left as is: the first "
       "level is inlined, the deeper one stays a $ref (untyped).")
    add("ref_in_nullable_union", {
        "type": "object",
        "properties": {"filter": {"anyOf": [{"$ref": "#/$defs/Filter"}, null], "default": None}},
        "$defs": {"Filter": {"type": "object", "properties": {"limit": integer}}},
    }, "Union branches are normalized first: Pydantic's optional nested model becomes a "
       "nullable object with its properties.")
    node_defs = {"Node": {"type": "object", "properties": {"next": {"$ref": "#/$defs/Node"}}}}
    add("ref_recursive_in_nullable_union", {
        "type": "object",
        "properties": {"head": {"anyOf": [{"$ref": "#/$defs/Node"}, null]}},
        "$defs": node_defs,
    }, "A recursive reference behind a nullable union: the merged node takes the references "
       "expanded in its typed branch, and its children are normalized once, so head.next "
       "stays a $ref, as without the union. Normalizing the children again, with the "
       "references of the union's node only, would expand head.next one level more.",
        expect={"summary": [{"path": ["head"], "type": ["null", "object"]},
                            {"path": ["head", "next"], "type": []}]})
    add("ref_recursive_in_nested_union", {
        "type": "object",
        "properties": {"head": {"anyOf": [{"anyOf": [{"$ref": "#/$defs/Node"}, null]},
                                          null]}},
        "$defs": node_defs,
    }, "A union inside the typed branch of a union: the references the inner collapse "
       "expanded are those of the merged node too, so head.next stays a $ref.",
        expect={"summary": [{"path": ["head"], "type": ["null", "object"]},
                            {"path": ["head", "next"], "type": []}]})
    add("ref_with_type_in_union_branch", {
        "type": "object",
        "properties": {"filter": {"anyOf": [{"$ref": "#/$defs/Filter", "type": "object"},
                                            null]}},
        "$defs": {"Filter": {"type": "object", "properties": {"limit": integer}}},
    }, "A branch whose $ref has a sibling other than an annotation keeps its $ref "
       "(section 3.1, step 1), and still collapses on its own type: a nullable object "
       "without properties. Steps 1 and 2 are not run again on the merged node.",
        expect={"summary": [{"path": ["filter"], "type": ["null", "object"]}]})
    add("ref_pointer_invalid_percent", {
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/a%zz"}, "b": {"$ref": "#/$defs/%ff"},
                       "c": {"$ref": "#/$defs/%C3%A9"}},
        "$defs": {"a%zz": integer, "\u00ff": integer, "\u00e9": integer},
    }, "A % not followed by two hex digits (%zz), or percent-encoded bytes that are not "
       "UTF-8 (%ff), leave the reference unresolved: a and b stay untyped. %C3%A9 is the "
       "UTF-8 of e with an acute accent: c resolves.",
        expect={"summary": [{"path": ["a"], "type": []}, {"path": ["b"], "type": []},
                            {"path": ["c"], "type": ["integer"]}]})
    budget_defs = {f"L{index}": {"type": "object", "properties": {
        "x": {"$ref": f"#/$defs/L{index + 1}"}, "y": {"$ref": f"#/$defs/L{index + 1}"},
    }} for index in range(10)}
    budget_defs["L10"] = integer
    add("ref_expansion_budget", {
        "type": "object",
        "properties": {"root": {"$ref": "#/$defs/L0"}},
        "$defs": budget_defs,
    }, "Each level references the next twice: 2047 expansions are needed, the budget is 1000 "
       "per schema; expansions past it are left as $ref (untyped), depth first in schema "
       "order. Only the hash is pinned (the summary has over a thousand entries).",
        hash_only=True)

    order_defs = {f"L{index}": {"type": "object", "properties": {
        "x": {"$ref": f"#/$defs/L{index + 1}"}, "y": {"$ref": f"#/$defs/L{index + 1}"},
    }} for index in range(8)}
    order_defs["L8"] = integer
    add("ref_expansion_budget_member_order", {
        "type": "object",
        "properties": {"y": {"$ref": "#/$defs/L0"}, "x": {"$ref": "#/$defs/L0"}},
        "$defs": order_defs,
    }, "Each argument needs 511 expansions; the budget of 1000 runs out inside the second "
       "one in schema order, x. y is read whole, x in part. A reader that sorts the members "
       "of properties reads x whole and y in part: another summary, another hash. Only the "
       "hash is pinned.", hash_only=True)

    # 1 object + type + the array and its items: 1001 values
    medium = {"type": "integer", "examples": [0] * 998}
    size_properties = {f"p{index:02d}": {"$ref": "#/$defs/Medium"} for index in range(100)}
    size_properties["q"] = {"$ref": "#/$defs/Small"}
    add("ref_expansion_size_budget", {
        "type": "object",
        "properties": size_properties,
        "$defs": {"Medium": medium, "Small": string},
    }, "Medium holds 1001 JSON values (its object, type and the array of examples with its 998 "
       "items). The size budget of 100000 values inlines it 99 times (99099 values) and has "
       "901 left: p99 stays a $ref (untyped), within the count budget. Small (2 values) still "
       "fits, so q, met later, is expanded. The normalized schema is not pinned (it holds the "
       "examples 99 times).",
        summary_only=True,
        expect={"summary": [{"path": [f"p{index:02d}"], "type": ["integer"]}
                            for index in range(99)]
                + [{"path": ["p99"], "type": []}, {"path": ["q"], "type": ["string"]}]})

    def nest(depth, wrap, leaf):
        node = leaf
        for _ in range(depth):
            node = wrap(node)
        return node

    add("depth_limit", {
        "type": "object",
        "properties": {"deep": nest(65, lambda node: {"type": "array", "items": node}, string)},
    }, "Nodes deeper than MAX_DEPTH (64) are not read: the array at depth 64 is kept without "
       "its items, so the summary ends with a path of 64 steps and the string below is not "
       "in it.")
    add("depth_limit_union", {
        "type": "object",
        "properties": {"x": nest(65, lambda node: {"allOf": [node]}, string)},
    }, "Union branches count as a level: 65 nested one-branch allOf reach MAX_DEPTH before "
       "the string, the innermost union at the limit is kept without its branches, so no "
       "union collapses and x is untyped.",
        expect={"summary": [{"path": ["x"], "type": []}]})
    add("additional_properties", {
        "type": "object",
        "properties": {"labels": {"type": "object", "additionalProperties": string}},
    }, "additionalProperties is walked: its summary path step is null (any other key).")
    add("array_items", {
        "type": "object",
        "properties": {"lines": {"type": "array", "items": {
            "type": "object", "properties": {"sku": string, "quantity": integer},
        }}},
    }, "items is walked: its summary path step is 0 (any index).")
    add("ignored_keywords", {
        "type": "object",
        "properties": {
            "tuple": {"prefixItems": [string, integer]},
            "tuple_items": {"items": [string, integer]},
            "pattern": {"patternProperties": {"^x": string}},
            "constant": {"const": "a"},
            "choice": {"enum": ["a", "b"]},
            "negated": {"not": string},
            "conditional": {"if": string, "then": string},
        },
    }, "Keywords outside the enumerated rules type nothing: prefixItems, tuple items, "
       "patternProperties, const, enum, not, if. Each node is untyped and its content is "
       "not walked.")
    add("type_list_cleaned", {
        "type": "object",
        "properties": {"a": {"type": ["string", "null", "string", 5]},
                       "b": {"type": "string", "format": 7}},
    }, "In the summary, type lists keep unique strings, sorted; a format that is not a "
       "string is left out.")
    add("non_object_schema", True,
        "A schema that is not an object (here true) is not normalized and has an empty "
        "summary.")
    add("empty_schema", {},
        "A schema without properties has an empty summary.")
    add("non_ascii_names", {
        "type": "object", "properties": {"prénom": string, "名前": string},
    }, "Non-ASCII names enter the hash input as they are (UTF-8), not escaped.")
    add("escaped_names", {
        "type": "object",
        "properties": {'a"b': string, "c\\d": string, "e\bf": string, "g\x1fh": string,
                       "i\x7fj": string, "k\u2028l": string},
    }, "Names needing JSON escapes enter the hash input as canonical JSON writes them: \\\" "
       "and \\\\, the short escape \\b, other control characters as \\u001f (lower-case "
       "hex); U+007F and U+2028 are not escaped.")
    add("sort_by_path_text", {
        "type": "object",
        "properties": {"b": {"type": "object", "properties": {"a": string}}, "a": string,
                       "a_b": string},
    }, "The hash sorts entries by the canonical JSON of their path: [\"a\"] < [\"a_b\"] < "
       "[\"b\"] < [\"b\",\"a\"]; the summary keeps schema order.")

    base = {"type": "object", "properties": {
        "limit": {"type": "integer", "description": "page size", "maximum": 100},
        "status": {"type": "string", "enum": ["open", "closed"]},
        "when": {"type": "string", "format": "date-time"},
    }, "required": ["limit"]}

    def edited(change):
        schema = copy.deepcopy(base)
        change(schema)
        return schema

    def set_property(name, value):
        return lambda schema: schema["properties"].__setitem__(name, value)

    add_edit("hash_kept_by_description", base, edited(
        lambda schema: schema["properties"]["limit"].__setitem__("description", "rows")),
        True, "A description edit does not change the hash.")
    add_edit("hash_kept_by_enum", base, edited(
        lambda schema: schema["properties"]["status"]["enum"].append("shipped")),
        True, "An enum edit does not change the hash.")
    add_edit("hash_kept_by_required", base, edited(
        lambda schema: schema.__setitem__("required", [])),
        True, "required is not in the summary.")
    add_edit("hash_kept_by_bounds", base, edited(
        lambda schema: schema["properties"]["limit"].__setitem__("maximum", 10)),
        True, "Bounds, patterns and other validation keywords are not in the summary.")
    add_edit("hash_kept_by_order", base, edited(
        lambda schema: schema.__setitem__("properties", dict(reversed(
            list(schema["properties"].items()))))),
        True, "The order of properties does not change the hash.")
    add_edit("hash_kept_by_equivalent_ref", base, edited(
        lambda schema: (schema.__setitem__("$defs", {"Limit": schema["properties"]["limit"]}),
                        schema["properties"].__setitem__(
                            "limit", {"$ref": "#/$defs/Limit", "title": "Limit"}))),
        True, "Moving an argument's schema behind a local $ref gives the same normalized "
              "summary.")
    add_edit("hash_kept_by_additional_properties_false", base, edited(
        lambda schema: schema.__setitem__("additionalProperties", False)),
        True, "additionalProperties: false types no argument: no summary entry.")
    add_edit("hash_kept_by_skipped_surrogate_name", edited(set_property("\ud835(", "object")),
             base, True, "A property whose schema is not an object is skipped by the summary, "
                         "its name too: a name holding a lone surrogate, which has no "
                         "canonical form, leaves the hash as it is.")
    add_edit("hash_changed_by_added_argument", base, edited(set_property("note", string)),
             False, "Adding an argument changes the hash.")
    add_edit("hash_changed_by_removed_argument", base, edited(
        lambda schema: schema["properties"].pop("status")),
        False, "Removing an argument changes the hash.")
    add_edit("hash_changed_by_retyped_argument", base, edited(
        lambda schema: schema["properties"]["limit"].__setitem__("type", "number")),
        False, "integer to number changes the hash: bounds are compiled in other units.")
    add_edit("hash_changed_by_nullable", base, edited(
        lambda schema: schema["properties"]["limit"].__setitem__("type", ["integer", "null"])),
        False, "Adding null to a type set changes the hash.")
    add_edit("hash_changed_by_format", base, edited(
        lambda schema: schema["properties"]["when"].pop("format")),
        False, "Removing format: date-time changes the hash: the argument stops being a "
               "date.")
    add_edit("hash_changed_by_typing_untyped", edited(set_property("any", {})),
             edited(set_property("any", string)),
             False, "An untyped argument ({}) becoming typed changes the hash.")
    add_edit("hash_changed_by_additional_properties", base, edited(
        lambda schema: schema.__setitem__("additionalProperties", string)),
        False, "additionalProperties adds a summary entry with path step null.")
    return case_list


# ---------------------------------------------------------------- projection


def get_projection_case_list():
    """Return the cases of the projection of a call."""
    case_list = []
    schema = {
        "type": "object",
        "properties": {
            "count": {"type": "integer"},
            "amount": {"type": "number"},
            "both": {"type": ["integer", "number"]},
            "flag": {"type": "boolean"},
            "text": {"type": "string"},
            "when": {"type": "string", "format": "date-time"},
            "page": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
            "price": {"anyOf": [{"type": "number"}, {"type": "null"}]},
            "filter": {"type": "object", "properties": {"limit": {"type": "integer"}}},
            "numbers": {"type": "array", "items": {"type": "number"}},
            "lines": {"type": "array", "items": {
                "type": "object", "properties": {"quantity": {"type": "number"}},
            }},
            "labels": {"type": "object", "additionalProperties": {"type": "number"}},
            "model": {"$ref": "#/$defs/Model"},
        },
        "$defs": {"Model": {"type": "object", "properties": {"rate": {"type": "number"}}}},
    }

    def add(name, arguments, notes, expect=None, case_schema=schema):
        case = {"name": name, "notes": notes,
                "input": {"server": SERVER, "tool": TOOL, "arguments": arguments,
                          "schema": case_schema, "time": NOW}}
        if expect is not None:
            case["expect"] = expect
        case_list.append(case)

    def unprojectable(code, path=None):
        expected = {"error": "unprojectable", "code": code}
        if path is not None:
            expected["path"] = path
        return expected

    def add_request(name, request, notes, expect, case_schema=schema):
        """Add a case whose input is the raw text of a tools/call request."""
        case_list.append({"name": name, "notes": notes, "expect": expect, "input": {
            "server": SERVER, "request": request, "schema": case_schema, "time": NOW}})

    def get_request(params_text):
        return '{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ' \
               + params_text + '}'

    add("no_arguments", {},
        "Context facts only: mcp:server, mcp:tool, time, mcp:projection(2) and "
        "mcp:schema(server, tool, hash of the called tool's schema, a byte array).")
    add("integer", {"count": 42}, "An integer argument is projected as is.")
    add("integer_from_integral_float", {"count": 5.0},
        "Under an integer-only schema, an integral JSON number written 5.0 is the integer 5.")
    add("integer_from_exponent", {"count": 1e2},
        "1e2 is integral: 100 under an integer schema.")
    add("number_scaled", {"amount": 12.5},
        "number arguments are integers in millionths: 12.5 is 12500000.")
    add("number_from_integer", {"amount": 5},
        "An integer under a number schema is scaled too: 5 is 5000000.")
    add("number_smallest_unit", {"amount": 0.000001}, "Six decimals: 1.")
    add("number_negative", {"amount": -0.5}, "Negative numbers are scaled: -500000.")
    add("number_large", {"amount": 9223372036854},
        "Near the upper limit (2^63 - 1 millionths is 9223372036854.775807): "
        "9223372036854000000. The value is exact in a double, so parsers that read JSON "
        "numbers as doubles project it the same.")
    add("integer_or_number", {"both": 3},
        "A type list holding number scales, even for an integer value.")
    add("boolean", {"flag": True}, "Booleans are projected as is.")
    add("string", {"text": "héllo \"world\""},
        "Strings are projected as is, any character included: arguments are data, not "
        "compiled text.")
    add("date_time_utc", {"when": "2026-01-01T12:00:00Z"},
        "format: date-time strings are Datalog dates.")
    add("date_time_offset", {"when": "2026-01-01T12:00:00+02:00"},
        "Offsets are converted to the same instant in UTC.")
    add("date_time_fraction", {"when": "2026-01-01T12:00:00.750Z"},
        "Dates have whole seconds: the fraction is dropped (truncated).")
    add("null", {"page": None}, "JSON null is the literal null, under a type that allows it.")
    add("nullable_integer", {"page": 3}, "A nullable integer (normalized anyOf) is an integer.")
    add("nullable_number", {"price": 1.5}, "A nullable number is scaled.")
    add("nested_object", {"filter": {"limit": 5}},
        "An object below the root gets mcp:arg_container(path, \"object\"); its leaves get "
        "their full path.")
    add("empty_containers", {"filter": {}, "numbers": []},
        "Empty containers get their container fact and nothing else.")
    add("array_items", {"numbers": [1, 2.5]},
        "Array items have their index as path step and the items' type: scaled here.")
    add("array_of_objects", {"lines": [{"quantity": 1.5}, {"quantity": 2}]},
        "Containers at every level, items typed through items then properties.")
    add("additional_properties", {"labels": {"a": 0.5}},
        "A key not in properties is typed by additionalProperties.")
    add("ref_typed", {"model": {"rate": 0.25}},
        "Leaves under a $ref are typed after normalization: scaled.")
    add("untyped_integer", {"other": 5},
        "A leaf with no schema: an integer stays an integer.")
    add("untyped_float", {"other": 2.5}, "A leaf with no schema: a float is scaled.")
    add("untyped_integral_float", {"other": 5.0},
        "A leaf with no schema written 5.0 is an integral number: 5, as if written 5. The "
        "projection does not depend on the JSON text of a number, which a language reading "
        "JSON numbers as doubles cannot see.")
    add("boolean_sub_schema", {"anything": 2.5, "nothing": 5},
        "A sub-schema that is not an object (true, false) types nothing: its leaves are "
        "projected as untyped ones (2.5 scaled, 5 as is). Checking arguments against the "
        "schema is the server's job.",
        case_schema={"type": "object", "properties": {"anything": True, "nothing": False}})
    add("non_standard_type_name", {"count": 2.5, "flag": "yes"},
        "A node typed by a name outside JSON Schema (\"int\", \"bool\") is untyped: any "
        "value projects, none is refused as wrong_type.",
        case_schema={"type": "object", "properties": {"count": {"type": "int"},
                                                      "flag": {"type": "bool"}}})
    add("number_too_precise", {"amount": 0.0000001},
        "More than six decimals cannot be projected: the call is refused, never rounded.",
        unprojectable(ts.TOO_PRECISE))
    add("number_out_of_range", {"amount": 9223372036855},
        "Out of the signed 64-bit range once scaled: refused.", unprojectable(ts.OUT_OF_RANGE))
    add("integer_largest_safe", {"count": 2**53 - 1},
        "2^53 - 1, the largest integer every JSON parser reads exactly: projected.")
    add("integer_out_of_range", {"count": 2**53},
        "2^53: integers are projected within +-(2^53 - 1), so that a language reading JSON "
        "numbers as doubles reads the same value. Refused.", unprojectable(ts.OUT_OF_RANGE))
    add("untyped_integer_out_of_range", {"other": -(2**53)},
        "An untyped integer stays an integer, within the same range: -2^53 is refused.",
        unprojectable(ts.OUT_OF_RANGE))
    add("integer_not_integral", {"count": 2.5},
        "A non-integral number is a number, not an integer: refused under an integer-only "
        "type.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_string_for_integer", {"count": "0"},
        "A typed argument must have a JSON type of its type set: a string under integer is "
        "refused.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_boolean_for_integer", {"count": True},
        "A boolean is not a number.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_null", {"count": None},
        "A null where the type set has no null.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_array_for_scalar", {"count": [3]},
        "An array where an integer is typed.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_object_for_array", {"numbers": {"0": 1}},
        "An object where an array is typed.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_scalar_for_array", {"numbers": 5},
        "A scalar where an array is typed.", unprojectable(ts.WRONG_TYPE))
    add("wrong_type_nested_item", {"numbers": [1, [2]]},
        "Items are checked against items: an array where a number is typed.",
        unprojectable(ts.WRONG_TYPE))
    add("wrong_type_nested_property", {"filter": {"limit": "5"}},
        "Below the root too: a string where an integer is typed.",
        unprojectable(ts.WRONG_TYPE))
    add("date_time_lower_case", {"when": "2026-01-01t12:00:00z"},
        "RFC 3339 allows t and z in lower case.")
    add("date_time_long_fraction", {"when": "2026-01-01T12:00:00.123456789+01:00"},
        "Any number of fraction digits, truncated to whole seconds.")
    add("date_time_without_offset", {"when": "2026-01-01T12:00:00"},
        "A date-time without an offset: refused.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_invalid", {"when": "tomorrow"},
        "A date-time that does not parse: refused.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_space", {"when": "2026-01-01 12:00:00Z"},
        "A space instead of T is not RFC 3339: refused.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_basic_format", {"when": "20260101T120000Z"},
        "The ISO 8601 basic format is not RFC 3339: refused.",
        unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_offset_without_colon", {"when": "2026-01-01T12:00:00+0100"},
        "An offset without its colon: refused.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_offset_minutes_60", {"when": "2026-01-01T12:00:00+05:60"},
        "Offset minutes go from 00 to 59 (RFC 3339): +05:60 is refused, not read as "
        "+06:00.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_comma_fraction", {"when": "2026-01-01T12:00:00,5Z"},
        "A comma before the fraction: refused.", unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_leap_second", {"when": "2016-12-31T23:59:60Z"},
        "A leap second (allowed by RFC 3339) has no instant to project: refused.",
        unprojectable(ts.INVALID_DATE_TIME))
    add("date_time_after_year_9999", {"when": "9999-12-31T23:59:59-01:00"},
        "The same instant in UTC is in year 10000: refused, like any date out of range.",
        unprojectable(ts.OUT_OF_RANGE))
    add("date_time_before_1970", {"when": "1969-12-31T23:59:59Z"},
        "Datalog dates count seconds from 1970: an earlier date is refused.",
        unprojectable(ts.OUT_OF_RANGE))

    # which unprojectable value is reported
    order_schema = {"type": "object", "properties": {
        "\uff01": {"type": "integer"},
        "\U0001f600": {"type": "number"},
        "a": {"type": "object", "properties": {"x": {"type": "number"},
                                               "y": {"type": "integer"}}},
        "b": {"type": "integer"},
    }}
    add("order_code_points", {"\U0001f600": 0.1234567, "\uff01": "x"},
        "Two unprojectable values: the first in code point order of the keys is reported. "
        "U+FF01 comes before U+1F600 in code point order; in UTF-16 code units (JavaScript's "
        "default sort) U+1F600 (D83D DE00) would come first.",
        unprojectable(ts.WRONG_TYPE, ["\uff01"]), case_schema=order_schema)
    add("order_depth_first", {"b": "x", "a": {"y": 1, "x": 0.1234567}},
        "Depth first: the members of a are projected before b, so a.x (more than 6 "
        "decimals) is reported, not b (a string under integer).",
        unprojectable(ts.TOO_PRECISE, ["a", "x"]), case_schema=order_schema)
    add("order_container_first", {"a": [0.1234567]},
        "A container's own type is checked before its children: an array where an object "
        "is typed is reported, not the number in it.",
        unprojectable(ts.WRONG_TYPE, ["a"]), case_schema=order_schema)

    # the request around the arguments
    add_request("number_beyond_binary64", get_request(
        '{"name": "tool", "arguments": {"count": 1e400}}'),
        "A number beyond the binary64 range is out_of_range on any node, checked before the "
        "type check: not wrong_type under integer.", unprojectable(ts.OUT_OF_RANGE, ["count"]))
    add_request("request_duplicate_argument", get_request(
        '{"name": "tool", "arguments": {"count": 1, "count": 500}}'),
        "Two members of the same name: parsers keep the first, the last, or refuse, so the "
        "authorizer and the server could read different values. An invalid request, "
        "before any projection.", {"error": "invalid_request"})
    add_request("request_duplicate_tool_name", get_request(
        '{"name": "tool", "name": "other", "arguments": {}}'),
        "Duplicate names anywhere in the body, the tool's name included.",
        {"error": "invalid_request"})
    add_request("request_surrogate_value", get_request(
        '{"name": "tool", "arguments": {"text": "a\\ud800"}}'),
        "A string holding a lone UTF-16 surrogate is not Unicode text: an invalid request. "
        "The JSON grammar allows the escape, and common parsers accept it.",
        {"error": "invalid_request"})
    add_request("request_surrogate_key", get_request(
        '{"name": "tool", "arguments": {"\\udc00": 1}}'),
        "A member name holding a lone surrogate: an invalid request.",
        {"error": "invalid_request"})
    add_request("request_surrogate_tool_name", get_request(
        '{"name": "to\\ud800ol", "arguments": {}}'),
        "The tool's name holding a lone surrogate: an invalid request.",
        {"error": "invalid_request"})
    add_request("request_surrogate_pair", get_request(
        '{"name": "tool", "arguments": {"text": "\\ud83d\\ude00"}}'),
        "A surrogate pair is one character (U+1F600): projected.",
        {"facts": sorted(str(fact) for fact in ts.get_fact_list(
            SERVER, TOOL, {"text": "\U0001f600"}, schema, now=parse_time(NOW)))})
    deep_arguments = "[" * 61 + "]" * 61
    add_request("request_depth_at_limit", get_request(
        '{"name": "tool", "arguments": {"deep": ' + deep_arguments + '}}'),
        "A body nested 64 levels deep (MAX_DEPTH): the body, params, arguments, then 61 "
        "arrays. Read and projected.",
        {"facts": sorted(str(fact) for fact in ts.get_fact_list(
            SERVER, TOOL, {"deep": json.loads(deep_arguments)}, schema,
            now=parse_time(NOW)))})
    add_request("request_too_deep", get_request(
        '{"name": "tool", "arguments": {"deep": [' + deep_arguments + ']}}'),
        "A body nested 65 levels deep, one more than MAX_DEPTH: an invalid request. Parsers "
        "stop at different depths, so the profile sets one.", {"error": "invalid_request"})
    add("arguments_too_deep", {"deep": json.loads("[" + deep_arguments + "]")},
        "Arguments already parsed (no request text), nested 63 levels deep: more than "
        "MAX_DEPTH - 2, their depth in a body at the limit. An invalid request.",
        {"error": "invalid_request"})
    add_request("request_arguments_absent", get_request('{"name": "tool"}'),
        "Absent arguments are the empty object: context facts only.",
        {"facts": sorted(str(fact) for fact in ts.get_fact_list(
            SERVER, TOOL, {}, schema, now=parse_time(NOW)))})
    add_request("request_arguments_null", get_request('{"name": "tool", "arguments": null}'),
        "Explicit null arguments are an invalid request, not the empty object.",
        {"error": "invalid_request"})
    add_request("request_arguments_array", get_request('{"name": "tool", "arguments": [1]}'),
        "Arguments that are not an object: an invalid request.", {"error": "invalid_request"})
    return case_list


# ---------------------------------------------------------------- compilation


def get_compilation_case_list():
    """Return the cases of the compiled text of blocks."""
    case_list = []

    def add(name, constraint_list, notes, block="caveat", **extra):
        case_list.append({"name": name, "notes": notes, "input": {
            "block": block, "policies": [get_policy(constraint_list)],
            "schemas": get_schema_list(), **extra}})

    c = get_constraint
    add("equals_required_string", [c("equals", ["text"], value="hello")],
        "Every block starts with the projection check, then its binding check (one "
        "alternative per policy). A required constraint is a check guarded by its tool, "
        "with the listing alternative.")
    add("equals_optional_integer", [c("equals", ["count"], value=3, required=False)],
        "An optional constraint is a reject if on a present value that fails it.")
    add("equals_boolean", [c("equals", ["flag"], value=True)], "A boolean value.")
    add("equals_date_time", [c("equals", ["when"], value="2026-01-01T12:00:00+02:00")],
        "A value on a date-time argument is a date, in UTC.")
    add("equals_number", [c("equals", ["amount"], value=12.5)],
        "A value on a number argument is in millionths.")
    add("one_of_required_strings", [c("one_of", ["status"], values=["shipped", "open"])],
        "A set, rendered sorted.")
    add("one_of_optional_numbers", [c("one_of", ["amount"], values=[2.5, 1],
                                      required=False)],
        "Values of a number argument in millionths.")
    add("at_most_required_integer", [c("at_most", ["count"], max=10)], "An integer bound.")
    add("at_most_optional_number", [c("at_most", ["amount"], max="100.25", required=False)],
        "A decimal bound given as a string, in millionths.")
    add("at_most_number_canonical_readback", [c("at_most", ["amount"], max="007.50")],
        "The bound reads back as a canonical decimal string: \"7.5\".")
    add("at_least_required_number", [c("at_least", ["amount"], min="-0.5")],
        "A negative bound.")
    add("at_least_optional_integer", [c("at_least", ["count"], min=1, required=False)],
        "Optional lower bound.")
    add("between_required_integer", [c("between", ["count"], min=1, max=10)],
        "Both bounds joined by &&.")
    add("between_optional_number", [c("between", ["amount"], min="0.000001", max=1,
                                      required=False)],
        "Optional, both bounds.")
    add("date_range_after", [c("date_range", ["when"], after="2026-01-01T00:00:00Z")],
        "A lower bound on a date.")
    add("date_range_before_optional", [c("date_range", ["when"],
                                         before="2026-07-01T02:00:00+02:00", required=False)],
        "An upper bound with an offset, in UTC.")
    add("date_range_both", [c("date_range", ["when"], after="2026-01-01T00:00:00Z",
                              before="2026-12-31T23:59:59Z")],
        "Both bounds.")
    add("date_time_zero_long_fraction", [c("date_range", ["when"],
                                           after="2026-01-01T12:00:00.0000000Z")],
        "A fraction of zeros, whatever its length, is whole seconds: the bound compiles to "
        "12:00:00Z.")
    add("all_items_in_strings", [c("all_items_in", ["strings"], values=["b", "a"])],
        "A reject if on any item outside the set (selected by path prefix).")
    add("all_items_in_numbers", [c("all_items_in", ["numbers"], values=[1, 2.5])],
        "Item values typed by items: millionths.")
    add("forbid_integer", [c("forbid", ["count"], value=0)],
        "A reject if on the value.")
    add("forbid_number", [c("forbid", ["amount"], value=1.5)],
        "A number in millionths; it reads back in real units.")
    add("forbid_string", [c("forbid", ["text"], value="admin")],
        "Forbid compiles on strings too (it is not offered for them).")
    add("email_in_domain_required", [c("email_in_domain", ["to"], domains=["Example.COM"])],
        "Domain lowered, letters written as [Xx] classes; the pattern is anchored.")
    add("email_in_domain_optional_subdomains", [c("email_in_domain", ["to"],
                                                  domains=["example.com", "example.org"],
                                                  include_subdomains=True, required=False)],
        "Several domains, subdomains allowed; optional form negates the whole expression.")
    add("email_in_domain_items", [c("email_in_domain", ["strings"], domains=["example.com"])],
        "On an array of strings: every item, the array required, and MaxItems(path, 20) "
        "added because the policy has no item bound.")
    add("email_in_domain_items_optional_bounded", [
        c("email_in_domain", ["strings"], domains=["example.com"], required=False),
        c("max_items", ["strings"], max=5)],
        "With its own MaxItems, no default bound is added; optional: the array is not "
        "required.")
    add("email_list_in_domain_required", [c("email_list_in_domain", ["to"],
                                            domains=["example.com"])],
        "Comma-separated addresses.")
    add("email_list_in_domain_optional", [c("email_list_in_domain", ["to"],
                                            domains=["example.com"], include_subdomains=True,
                                            required=False)],
        "Optional, with subdomains.")
    add("url_host_in_required", [c("url_host_in", ["url"], hosts=["example.com"])],
        "https only by default, any port.")
    add("url_host_in_optional_schemes_ports", [c("url_host_in", ["url"],
                                                 hosts=["example.com"], include_subdomains=True,
                                                 schemes=["HTTPS", "http"], ports=[443, 80],
                                                 required=False)],
        "Schemes lowered; with ports, a URL without one passes only if every scheme's "
        "default port is listed (here it is).")
    add("url_host_in_port_without_default", [c("url_host_in", ["url"], hosts=["example.com"],
                                               ports=[8443])],
        "A port list without the default port: the port is required.")
    add("url_host_in_items", [c("url_host_in", ["strings"], hosts=["example.com"])],
        "Items of an array.")
    add("path_beneath_required", [c("path_beneath", ["file"], root="/data/")],
        "Root stored without its trailing slash.")
    add("path_beneath_root", [c("path_beneath", ["file"], root="/")],
        "The root directory itself.")
    add("path_beneath_optional", [c("path_beneath", ["file"], root="/data", required=False)],
        "Optional.")
    add("path_beneath_items", [c("path_beneath", ["strings"], root="/data")],
        "Items of an array.")
    add("name_prefix_required", [c("name_prefix", ["branch"], prefix="agent/")],
        "The pattern plus three fixed conditions (no .., no //, no .lock suffix).")
    add("name_prefix_optional", [c("name_prefix", ["branch"], prefix="agent/",
                                   required=False)],
        "Optional: the whole conjunction negated.")
    add("name_prefix_items", [c("name_prefix", ["strings"], prefix="agent/")],
        "Items of an array.")
    add("max_length_required", [c("max_length", ["text"], max=5)], "UTF-8 bytes.")
    add("max_length_optional", [c("max_length", ["text"], max=5, required=False)],
        "Optional.")
    add("max_items", [c("max_items", ["strings"], max=3)],
        "A reject if on an item, and on a container, at index max.")
    add("nested_path", [c("at_most", ["filter", "limit"], max=5)],
        "A path through properties of an object.")
    add("nullable_argument", [c("at_most", ["page"], max=50, required=False)],
        "A nullable argument (normalized anyOf) accepts a bound.")
    add("item_index_path", [c("at_most", ["numbers", 0], max=1)],
        "An integer path step follows items: only that index is checked.")
    add("several_constraints_one_argument", [c("at_least", ["count"], min=1),
                                             c("at_most", ["count"], max=10,
                                               required=False)],
        "Each constraint compiles on its own, in policy order.")
    add("max_items_zero", [c("max_items", ["strings"], max=0)],
        "MaxItems 0: any item, at index 0, is rejected; an empty array passes.")
    add("absent_scalar", [c("absent", ["page"])],
        "Two reject if: a leaf other than null at the path, and a container at the path. "
        "An absent argument and an explicit null pass.")
    add("absent_object", [c("absent", ["filter"])],
        "Any argument the schema declares, objects and arrays included: the container "
        "condition catches them.")
    add("url_host_in_default_scheme", [c("url_host_in", ["url"], hosts=["example.com"],
                                         schemes=["https", "HTTP"], default_scheme="http")],
        "The scheme part is optional; the default scheme is written first, so that the "
        "pattern reads back with it.")
    add("integral_numbers_read_by_value",
        [c("max_items", ["strings"], max=2.0), c("max_length", ["text"], max=10.0),
         c("url_host_in", ["url"], hosts=["example.com"], ports=[8443.0]),
         c("at_most", ["numbers", 1.0], max=5)],
        "Counts, ports and path indexes are integral JSON numbers, read by value: 2.0, 10.0, "
        "8443.0 and the index 1.0 compile as 2, 10, 8443 and 1, as a parser reading numbers "
        "as doubles sees them.")
    add("decimal_string_by_value", [c("at_most", ["count"], max="5.0000000")],
        "A decimal string is read by its exact value: \"5.0000000\" is integral, so it "
        "compiles on an integer argument, and its trailing zeros are not decimals.")
    add("additional_properties_path", [c("at_most", ["labels", "any_key"], max=5)],
        "A key outside properties follows additionalProperties.", schemas=[
            {"server": SERVER, "tool": TOOL, "schema": {"type": "object", "properties": {
                "labels": {"type": "object", "additionalProperties": {"type": "integer"}}}}}])
    add("string_characters", [c("equals", ["text"], value="caf\u00e9; a\tb \U0001f600")],
        "Non-ASCII characters, ; and a tab are written in the string literal as they are.")
    add("set_numeric_order", [c("one_of", ["count"], values=[10, 9, 100])],
        "A set of integers renders in numeric order, not as text (\"10\" < \"9\"); "
        "its values read back in numeric order.")
    add("set_string_order", [c("one_of", ["status"], values=["z\u00e9ro", "\u00e9t\u00e9",
                                                               "zone", "Alpha"])],
        "The strings of a set read back in code point order, not in the order of their "
        "escaped JSON text (\\u00e9 sorts after z).")
    add("policy_without_constraints", [],
        "A policy without constraints: the projection and binding checks only.")
    case_list.append({"name": "two_policies", "notes": "The binding check has one "
                      "alternative per policy, in order, with its schema hash.", "input": {
                          "block": "caveat",
                          "policies": [get_policy([c("at_most", ["count"], max=5)]),
                                       get_policy([], tool=OTHER_TOOL)],
                          "schemas": get_schema_list()}})
    odd_server, odd_tool = "mcp.example.com/v1", "files.read/all"
    case_list.append({"name": "names_with_dot_and_slash", "notes": "Server and tool names "
                      "with . and / are written as they are.", "input": {
                          "block": "caveat",
                          "policies": [get_policy([c("at_most", ["count"], max=5)],
                                                  server=odd_server, tool=odd_tool)],
                          "schemas": [{"server": odd_server, "tool": odd_tool,
                                       "schema": SCHEMA}]}})
    case_list.append({"name": "duplicate_policy", "notes": "The same policy twice compiles "
                      "twice: two rights, two alternatives of the binding check, each check twice. Nothing "
                      "is merged.", "input": {
                          "block": "grant",
                          "policies": [get_policy([c("at_most", ["count"], max=5)])] * 2,
                          "schemas": get_schema_list()}})
    case_list.append({"name": "caveat_with_expiry", "notes": "The expiry check ends the block, "
                      "in whole seconds, UTC.", "input": {
                          "block": "caveat", "policies": [get_policy()],
                          "schemas": get_schema_list(),
                          "expires_at": "2026-06-30T14:00:00.900+02:00"}})
    case_list.append({"name": "grant_minimal", "notes": "A grant block: lw:compiler(3), one "
                      "right per policy, the projection check, the binding check, then the "
                      "policies.", "input": {
                          "block": "grant", "policies": [get_policy()],
                          "schemas": get_schema_list()}})
    case_list.append({"name": "grant_full", "notes": "Facts render before checks: "
                      "lw:compiler, user, rights; checks in order, then the expiry, then the "
                      "audience check the issuer adds.", "input": {
                          "block": "grant",
                          "policies": [get_policy([c("one_of", ["status"], values=["open"])]),
                                       get_policy([], tool=OTHER_TOOL)],
                          "schemas": get_schema_list(), "expires_at": EXPIRES_AT,
                          "user": "alice@example.com", "resource": RESOURCE}})

    # budgets
    add("total_at_most_required", [c("total_at_most", ["amount"], max="500")],
        "A budget is a declaration, lw:budget(block, server, tool, path, max), block the "
        "index of the caveat block in its token (1 here), max in millionths on "
        "a number argument; then the ledger presence check of its policy and, required, the "
        "presence of its argument. The declaration reads back as the budget, not required: "
        "the presence check of its argument says it is.")
    add("total_at_most_optional_integer", [c("total_at_most", ["count"], max=100,
                                             required=False)],
        "An optional budget on an integer argument: its declaration and the ledger presence "
        "check.")
    add("max_calls", [{"type": "max_calls", "max": 3}],
        "A budget of calls: its path is the string calls.")
    add("budgets_with_a_bound", [c("at_most", ["amount"], max=50),
                                 c("total_at_most", ["amount"], max=500, required=False),
                                 {"type": "max_calls", "max": 10}],
        "The first budget of a policy writes the ledger presence check, at its place among "
        "the conditions; a later one writes its declaration only. Facts come first in the "
        "text.")
    add("budget_grant", [c("total_at_most", ["amount"], max="500")],
        "In a grant block, the declarations follow the rights.", block="grant",
        expires_at=EXPIRES_AT, user="alice", resource=RESOURCE)
    case_list.append({"name": "budgets_two_policies", "notes": "Each policy with a budget "
                      "has its own presence check, guarded by its tool.", "input": {
                          "block": "caveat",
                          "policies": [get_policy([c("total_at_most", ["amount"], max=5,
                                                     required=False)]),
                                       get_policy([{"type": "max_calls", "max": 2}],
                                                  tool=OTHER_TOOL)],
                          "schemas": get_schema_list()}})

    # the most items one string type on an array may check within the budget
    cost_case = {"name": "cost_within_budget", "notes": "", "input": {
        "block": "caveat",
        "policies": [get_policy([c("email_in_domain", ["strings"], domains=["example.com"]),
                                 c("max_items", ["strings"], max=COST_MAX_ITEMS)])],
        "schemas": get_schema_list()}}
    cost_case["notes"] = (f"Cost of the block: {COST_MAX_ITEMS} items x (2800 + 36 x "
                          f"{EMAIL_PATTERN_LENGTH} pattern characters) = "
                          f"{get_cost(COST_MAX_ITEMS)}, under the budget of 1000000 "
                          f"(hundredths of a microsecond).")
    case_list.append(cost_case)

    # two patterns whose costs sum to the budget exactly; in floating point
    # (0.28 and 0.0036 per microsecond) the sum rounds above it
    short_prefix, long_prefix = "ab/", "abcde/"
    short_length = len(cv.get_pattern(cv.NamePrefix(path=["x"], prefix=short_prefix)))
    long_length = len(cv.get_pattern(cv.NamePrefix(path=["x"], prefix=long_prefix)))
    case_list.append({"name": "cost_at_budget", "notes": (
        f"Costs are integers: 240 items x (2800 + 36 x {short_length}) + 40 items x (2800 + "
        f"36 x {long_length}) = {get_cost(240, short_length) + get_cost(40, long_length)}, "
        f"exactly the budget of a block, compiles. Summed in floating point, in "
        f"microseconds, it would round above 10000."), "input": {
            "block": "caveat",
            "policies": [get_policy([c("name_prefix", ["strings"], prefix=short_prefix),
                                     c("max_items", ["strings"], max=240)]),
                         get_policy([c("name_prefix", ["strings"], prefix=long_prefix),
                                     c("max_items", ["strings"], max=40)], tool=OTHER_TOOL)],
            "schemas": get_schema_list(SCHEMA, SCHEMA)}})
    return case_list


EMAIL_PATTERN_LENGTH = len(cv.get_pattern(cv.EmailInDomain(path=["x"], domains=["example.com"])))
# the most items an EmailInDomain of one domain may check within a block's budget
COST_MAX_ITEMS = cv.MAX_PATTERN_COST // (cv.PATTERN_BASE_COST
                                        + cv.PATTERN_CHARACTER_COST * EMAIL_PATTERN_LENGTH)


# the cost of a call (section 7.5): two blocks at MAX_PATTERN_COST, and a
# tenth more for the bytes of the values the pattern checks read
MAX_AUTHORIZATION_COST = 21 * cv.MAX_PATTERN_COST // 10
INPUT_BYTE_COST = 2
COST_ITEM = "a@example.com"


def get_cost(item_count, pattern_length=EMAIL_PATTERN_LENGTH):
    """Return the estimated cost of one string type on item_count items, as the compiler does."""
    return (cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST * pattern_length) * item_count


def get_call_cost_item_count():
    """Return the fewest COST_ITEM a call sends under one email check past the cost bound."""
    item_cost = get_cost(1) + INPUT_BYTE_COST * len(COST_ITEM)
    return MAX_AUTHORIZATION_COST // item_cost + 1


# ---------------------------------------------------------------- rejection


def get_rejection_case_list():
    """Return the cases of policies refused at compile time."""
    case_list = []
    c = get_constraint

    def add(name, policy_list, stage, rejection_class, notes, message, schema=SCHEMA,
            **extra):
        case_list.append({"name": name, "notes": notes, "class": rejection_class,
                          "message": message, "stage": stage, "input": {
                              "block": extra.pop("block", "caveat"), "policies": policy_list,
                              "schemas": get_schema_list(schema), **extra}})

    def add_one(name, constraint, stage, rejection_class, notes, message, schema=SCHEMA):
        add(name, [get_policy([constraint])], stage, rejection_class, notes, message, schema)

    # the JSON form
    add("json_unknown_policy_key", [{"server": SERVER, "tool": TOOL, "constriants": []}],
        "policy", "json_form", "Unknown keys are refused: a typo would drop restrictions "
        "silently.", "unknown keys")
    add_one("json_unknown_constraint_key", c("at_most", ["count"], maximum=5), "policy",
            "json_form", "A key of JSON Schema in place of the form's own.", "unknown keys")
    add_one("json_unknown_type", c("less_than", ["count"], max=5), "policy", "json_form",
            "Unknown constraint type.", "unknown constraint type")
    add_one("json_bad_decimal", c("at_most", ["count"], max="ten"), "policy", "json_form",
            "A bound that is not a decimal.", "not a decimal")
    for label, text in [("exponent", "1e3"), ("spaces", " 5 "), ("underscore", "1_0"),
                        ("non_ascii_digit", "\u0665"), ("nan", "NaN"), ("plus_sign", "+5")]:
        add_one(f"json_decimal_{label}", c("at_most", ["count"], max=text), "policy",
                "json_form", f"A decimal string is -?[0-9]+(.[0-9]+)? only: {json.dumps(text)} "
                "is refused.", "not a decimal")
    add_one("json_empty_values", c("one_of", ["status"], values=[]), "policy", "json_form",
            "An empty set of values.", "non-empty list")
    one_kind = "strings only, numbers only or booleans only"
    add_one("json_values_mix_boolean_number", c("one_of", ["count"], values=[1, True]),
            "policy", "json_form", "Values mixing booleans and numbers are refused before "
            "any schema is read: true and 1 are distinct values, which some sets merge.",
            one_kind)
    add_one("json_all_items_in_mix_boolean_number",
            c("all_items_in", ["numbers"], values=[False, 0]), "policy", "json_form",
            "Likewise for all_items_in: false and 0 together are refused.", one_kind)
    add_one("json_values_mix_string_number", c("one_of", ["count"], values=["x", 1]),
            "policy", "json_form", "Values mixing strings and numbers are refused before any "
            "schema is read: a Biscuit set holds one type of term, so no block could be "
            "written, whatever the argument's type set.", one_kind)
    add_one("json_all_items_in_mix_string_boolean",
            c("all_items_in", ["strings"], values=["x", True]), "policy", "json_form",
            "Likewise for all_items_in: a string and a boolean together are refused.",
            one_kind)
    add_one("json_null_value", c("equals", ["text"], value=None), "policy", "json_form",
            "A null value (null is never a constraint value).", "string, number or boolean")
    add_one("json_empty_path", c("equals", [], value=1), "policy", "json_form",
            "An empty path.", "'path'")
    count_range = "an integer from 0 to 2^53 - 1"
    add_one("json_negative_count", c("max_items", ["strings"], max=-1), "policy", "json_form",
            "A negative item count.", count_range)
    add_one("json_count_out_of_range", c("max_items", ["strings"], max=2**53), "policy",
            "json_form", "A count of 2^53: counts are in [0, 2^53 - 1], the range of path "
            "indexes, since max_items writes the index of its count.", count_range)
    add_one("json_count_not_integral", c("max_length", ["text"], max=2.5), "policy",
            "json_form", "A count that is not integral.", count_range)
    add_one("json_count_boolean", c("max_items", ["strings"], max=True), "policy",
            "json_form", "A boolean is not a count, although some languages read true as "
            "the integer 1.", count_range)
    add_one("json_negative_index", c("at_most", ["numbers", -1], max=5), "policy",
            "json_form", "A negative path index: the projection never emits one, so the "
            "constraint would deny every call (required) or never fire (optional).", "'path'")
    add_one("json_index_out_of_range", c("at_most", ["numbers", 2**53], max=5), "policy",
            "json_form", "A path index of 2^53: indexes are integers from 0 to 2^53 - 1, as "
            "projected.", "'path'")
    add_one("json_missing_path", {"type": "equals", "value": 1}, "policy", "json_form",
            "A constraint without a path.", "'path'")
    add_one("json_missing_value", c("equals", ["text"]), "policy", "json_form",
            "Equals without a value.", "missing 'value'")
    add_one("json_required_not_boolean", c("equals", ["text"], value="x", required="yes"),
            "policy", "json_form", "required must be a boolean: \"yes\" is not read as true.",
            "boolean")
    add_one("json_empty_schemes", c("url_host_in", ["url"], hosts=["example.com"], schemes=[]),
            "policy", "json_form", "An empty scheme list would allow no URL.", "non-empty list")
    add_one("json_empty_ports", c("url_host_in", ["url"], hosts=["example.com"], ports=[]),
            "policy", "json_form", "An empty port list would allow no URL (leave ports out for "
            "any port).", "non-empty list")
    add("json_empty_server", [get_policy(server="")], "policy", "json_form",
        "An empty server name.", "non-empty string")

    # the parameter rule
    unsafe = {"quote": '"', "backslash": "\\", "line_feed": "\n", "carriage_return": "\r",
              "vertical_tab": "\x0b", "form_feed": "\x0c", "next_line": "\x85",
              "line_separator": "\u2028", "paragraph_separator": "\u2029"}
    for label, character in unsafe.items():
        add_one(f"parameter_rule_value_{label}", c("equals", ["text"], value=f"a{character}b"),
                "policy", "parameter_rule",
                f"A string value holding {label.replace('_', ' ')} (U+{ord(character):04X}).",
                "must not contain")
    add("parameter_rule_server", [get_policy(server='ex"ample')], "policy", "parameter_rule",
        "A server name holding a quote.", "must not contain")
    add("parameter_rule_tool", [get_policy(tool="to\nol")], "policy", "parameter_rule",
        "A tool name holding a line break.", "must not contain")
    add_one("parameter_rule_path_step", c("at_most", ["filter", 'li"mit'], max=1), "policy",
            "parameter_rule", "An argument path step holding a quote.", "must not contain")
    add_one("parameter_rule_one_of", c("one_of", ["status"], values=["open", "a\\b"]),
            "policy", "parameter_rule", "One value of a set.", "must not contain")
    add_one("parameter_rule_all_items_in", c("all_items_in", ["strings"], values=["a\u2028"]),
            "policy", "parameter_rule", "An item value.", "must not contain")
    add_one("parameter_rule_forbid", c("forbid", ["text"], value="\r"), "policy",
            "parameter_rule", "A forbidden value.", "must not contain")
    add("parameter_rule_user", [get_policy()], "compile", "parameter_rule",
        "The grant's user.", "must not contain", block="grant", user='al"ice')
    add("parameter_rule_resource", [get_policy()], "resource", "parameter_rule",
        "The audience URI of the grant.", "must not contain", block="grant",
        resource='https://mcp.example.com/"mcp')
    add_one("parameter_rule_value_surrogate", c("equals", ["text"], value="a\ud800b"),
            "policy", "parameter_rule", "A string value holding a lone UTF-16 surrogate "
            "(U+D800) is not Unicode text: refused, so that no block holds one.",
            "Unicode text")
    add("parameter_rule_tool_surrogate", [get_policy(tool="to\udc00ol")], "policy",
        "parameter_rule", "A tool name holding a lone surrogate.", "Unicode text")

    # grammars of the typed string constraints
    add_one("grammar_domain_unicode", c("email_in_domain", ["to"], domains=["exämple.com"]),
            "policy", "parameter_grammar", "Domains are ASCII (A-labels).", "")
    add_one("grammar_domain_numeric_label", c("url_host_in", ["url"], hosts=["10.0.0.1"]),
            "policy", "parameter_grammar", "The last label must start with a letter (IPv4 "
            "literals are refused).", "")
    add_one("grammar_domain_long_label", c("email_in_domain", ["to"],
                                           domains=["a" * 64 + ".com"]),
            "policy", "parameter_grammar", "A label of 64 characters: at most 63.", "")
    add_one("grammar_domain_trailing_dot", c("email_in_domain", ["to"],
                                             domains=["example.com."]),
            "policy", "parameter_grammar", "No trailing dot.", "")
    add_one("grammar_domain_bad_label", c("email_in_domain", ["to"], domains=["-a.com"]),
            "policy", "parameter_grammar", "Labels are letters, digits and inner hyphens.", "")
    add_one("grammar_scheme", c("url_host_in", ["url"], hosts=["example.com"],
                                schemes=["ht tp"]),
            "policy", "parameter_grammar", "A scheme outside its grammar.", "")
    add_one("grammar_port", c("url_host_in", ["url"], hosts=["example.com"], ports=[70000]),
            "policy", "parameter_grammar", "A port out of range.", "")
    add_one("grammar_default_scheme", c("url_host_in", ["url"], hosts=["example.com"],
                                        default_scheme="http"),
            "policy", "parameter_grammar", "The default scheme must be one of the schemes "
            "(https only by default).", "default scheme")
    add_one("json_default_scheme_not_string", c("url_host_in", ["url"], hosts=["example.com"],
                                                default_scheme=["https"]),
            "policy", "json_form", "The default scheme is a string, or null.",
            "non-empty string")
    add_one("json_absent_required", c("absent", ["page"], required=True), "policy",
            "json_form", "absent has no required: an absent argument is what it asks for.",
            "unknown keys")
    add_one("unknown_path_absent", c("absent", ["missing"]), "compile", "unknown_path",
            "absent needs a path the schema declares.", "unknown argument path")
    add_one("grammar_root_relative", c("path_beneath", ["file"], root="data"), "policy",
            "parameter_grammar", "The root must be absolute.", "")
    add_one("grammar_root_dot_dot", c("path_beneath", ["file"], root="/data/../etc"),
            "policy", "parameter_grammar", "No .. segment in the root.", "")
    add_one("grammar_prefix", c("name_prefix", ["branch"], prefix="agent branch"), "policy",
            "parameter_grammar", "A prefix outside the name charset.", "")

    # against the schema
    add("no_schema", [get_policy(tool="missing")], "compile", "no_schema",
        "A policy for a tool without a schema.", "no inputSchema")
    add_one("unknown_path", c("at_most", ["nothing"], max=1), "compile", "unknown_path",
            "A path the schema does not have.", "unknown argument path")
    add_one("unknown_nested_path", c("at_most", ["filter", "other"], max=1), "compile",
            "unknown_path", "An object without additionalProperties has only its "
            "properties.", "unknown argument path")
    untyped_schema = {"type": "object", "properties": {
        "union": {"anyOf": [{"type": "number"}, {"type": "string"}]},
        "empty": {},
        "tuple": {"type": "array", "prefixItems": [{"type": "string"}]},
        "tuple_items": {"type": "array", "items": [{"type": "string"}]},
        "pattern": {"type": "object", "patternProperties": {"^x": {"type": "integer"}}},
        "constant": {"const": 3},
        "choice": {"enum": [1, 2]},
        "negated": {"not": {"type": "string"}},
        "conditional": {"if": {"type": "integer"}, "then": {"maximum": 3}},
        "external": {"$ref": "https://example.com/schema.json"},
        "ref_sibling": {"$ref": "#/$defs/Count", "maximum": 3},
        "all_of": {"allOf": [{"type": "integer"}, {"maximum": 3}]},
        "union_typed_parent": {"type": "object", "anyOf": [{"type": "integer"}]},
        "tree": {"$ref": "#/$defs/Node"},
    }, "$defs": {
        "Count": {"type": "integer"},
        "Node": {"type": "object", "properties": {"size": {"type": "integer"},
                                                  "child": {"$ref": "#/$defs/Node"}}},
    }}
    for name, path, notes in [
        ("union", ["union"], "A union of two typed branches."),
        ("empty", ["empty"], "An empty schema {}."),
        ("const", ["constant"], "const alone does not type."),
        ("enum", ["choice"], "enum alone does not type."),
        ("not", ["negated"], "not does not type."),
        ("if", ["conditional"], "if / then do not type."),
        ("external_ref", ["external"], "An external $ref is not resolved."),
        ("ref_with_sibling", ["ref_sibling"], "A $ref beside a non-annotation keyword."),
        ("all_of", ["all_of"], "An allOf of two branches."),
    ]:
        add_one(f"untyped_{name}", c("at_most", path, max=1), "compile", "untyped_argument",
                f"{notes} The node stays untyped: no constraint compiles on it.",
                "scalar-typed", untyped_schema)
    # below an untyped node, no path is known
    add_one("untyped_recursive_ref", c("at_most", ["tree", "child", "size"], max=1),
            "compile", "unknown_path", "The second level of a recursive $ref is not inlined: "
            "it stays untyped, so the paths below it are unknown.", "unknown argument path",
            untyped_schema)
    add_one("untyped_tuple_item", c("at_most", ["tuple", 0], max=1), "compile",
            "unknown_path", "prefixItems types nothing: the items of the array are unknown "
            "paths.", "unknown argument path", untyped_schema)
    add_one("untyped_tuple_items", c("at_most", ["tuple_items", 0], max=1), "compile",
            "unknown_path", "items as a list (a tuple) types nothing: the items of the array "
            "are unknown paths.", "unknown argument path", untyped_schema)
    add_one("untyped_pattern_properties", c("at_most", ["pattern", "x1"], max=1), "compile",
            "unknown_path", "patternProperties is not read: the key is an unknown path.",
            "unknown argument path", untyped_schema)
    add_one("untyped_union_beside_type", c("at_most", ["union_typed_parent"], max=1),
            "compile", "not_scalar", "A union beside type is not merged: the node is an "
            "object, not a scalar.", "scalar-typed", untyped_schema)
    add_one("not_scalar_object", c("equals", ["filter"], value=1), "compile", "not_scalar",
            "A value constraint on an object.", "scalar-typed")
    add_one("not_scalar_array", c("one_of", ["strings"], values=["a"]), "compile",
            "not_scalar", "A value constraint on an array.", "scalar-typed")
    add_one("not_scalar_one_or_many", c("equals", ["to"], value="a"), "compile", "not_scalar",
            "string | string[]: a scalar constraint has no meaning on it.", "scalar-typed",
            {"type": "object", "properties": {"to": {"type": ["string", "array"],
                                                     "items": {"type": "string"}}}})
    add_one("wrong_type_bound_on_string", c("at_most", ["text"], max=5), "compile",
            "wrong_type", "A numeric bound on a string.", "integer or number only")
    add_one("wrong_type_number_value_on_string", c("equals", ["text"], value=5), "compile",
            "wrong_type", "A numeric value needs an integer or number argument: it never "
            "equals a string.", "integer/number")
    add_one("wrong_type_string_value_on_integer", c("forbid", ["count"], value="0"),
            "compile", "wrong_type", "A string value never equals an integer argument: the "
            "Forbid would never fire.", "string value needs a string argument")
    add_one("wrong_type_boolean_value_on_string", c("equals", ["text"], value=True),
            "compile", "wrong_type", "A boolean value needs a boolean argument.",
            "boolean value needs a boolean argument")
    add_one("wrong_type_string_value_on_boolean", c("one_of", ["flag"], values=["true"]),
            "compile", "wrong_type", "A string value needs a string argument, \"true\" "
            "included.", "string value needs a string argument")
    add_one("wrong_type_number_item_on_strings", c("all_items_in", ["strings"], values=[1]),
            "compile", "wrong_type", "AllItemsIn values have the items' type.",
            "numeric value needs an integer/number argument")
    add_one("wrong_type_date_range_on_string", c("date_range", ["text"],
                                                 after="2026-01-01T00:00:00Z"),
            "compile", "wrong_type", "DateRange needs format: date-time.", "date-time")
    mixed_schema = {"type": "object", "properties": {
        "code": {"type": ["string", "integer"]},
        "stamp": {"type": "integer", "format": "date-time"},
        "size": {"type": ["integer", "number", "null"]},
    }}
    add_one("wrong_type_bound_on_string_or_integer", c("at_most", ["code"], max=5), "compile",
            "wrong_type", "A numeric bound needs an argument typed integer or number only, "
            "null aside: on [\"string\", \"integer\"], a string could only deny, with an "
            "evaluation error.", "integer or number only", schema=mixed_schema)
    add_one("wrong_type_date_range_on_integer", c("date_range", ["stamp"],
                                                  after="2026-01-01T00:00:00Z"),
            "compile", "wrong_type", "DateRange needs a string argument with format: "
            "date-time; an integer with that format is projected as an integer, which no "
            "date bound can compare.", "date-time string", schema=mixed_schema)
    add_one("wrong_type_string_type_on_integer", c("email_in_domain", ["count"],
                                                   domains=["example.com"]),
            "compile", "wrong_type", "A string grammar on an integer.", "string argument")
    add_one("wrong_type_string_type_on_date_time", c("max_length", ["when"], max=5),
            "compile", "wrong_type", "A date-time is projected as a date, not a string.",
            "string argument")
    add_one("wrong_type_email_list_on_array", c("email_list_in_domain", ["strings"],
                                                domains=["example.com"]),
            "compile", "wrong_type", "EmailListInDomain applies to one string only.",
            "string argument")
    add_one("wrong_type_max_length_on_array", c("max_length", ["strings"], max=5), "compile",
            "wrong_type", "MaxLength applies to one string only.", "string argument")
    add_one("wrong_type_all_items_in_on_string", c("all_items_in", ["text"], values=["a"]),
            "compile", "wrong_type", "AllItemsIn needs an array.", "array argument")
    add_one("wrong_type_max_items_on_string", c("max_items", ["text"], max=1), "compile",
            "wrong_type", "MaxItems needs an array.", "array argument")
    add_one("wrong_type_all_items_in_objects", c("all_items_in", ["lines"], values=["a"]),
            "compile", "not_scalar", "AllItemsIn needs scalar items.", "scalar-typed",
            {"type": "object", "properties": {"lines": {"type": "array", "items": {
                "type": "object"}}}})
    add_one("wrong_type_all_items_in_one_or_many", c("all_items_in", ["to"], values=["a"]),
            "compile", "wrong_type", "AllItemsIn needs an array-only argument: on string | "
            "string[], a string would be no item, and nothing would check it.",
            "array argument", {"type": "object", "properties": {"to": {
                "type": ["string", "array"], "items": {"type": "string"}}}})
    add_one("untyped_non_standard_type_name", c("at_most", ["count"], max=1), "compile",
            "untyped_argument", "A node typed by a name outside JSON Schema (\"int\") is "
            "untyped.", "scalar-typed", {"type": "object", "properties": {"count": {
                "type": "int"}}})
    add_one("no_bounds", c("date_range", ["when"]), "compile", "no_bounds",
            "A DateRange without after or before.", "without bounds")
    add_one("empty_range_between", c("between", ["count"], min=10, max=1), "compile",
            "empty_range", "A lower bound above the upper bound: no call could pass.",
            "lower bound above")
    add_one("empty_range_between_number", c("between", ["amount"], min="1.5", max="1.25"),
            "compile", "empty_range", "Bounds are compared as numbers, not as text.",
            "lower bound above")
    add_one("empty_range_date_range", c("date_range", ["when"],
                                        after="2026-01-01T23:00:00-02:00",
                                        before="2026-01-02T00:00:00Z"),
            "compile", "empty_range", "Date bounds are compared as instants, not as text: "
            "after, 23:00 at -02:00, is 01:00 UTC the next day, an hour past before.",
            "lower bound above")
    sub_second = "2026-01-01T12:00:00.5Z"
    add_one("sub_second_date_range_bound", c("date_range", ["when"], after=sub_second),
            "compile", "sub_second_date_time", "Dates are whole seconds: truncating after "
            "would loosen it.", "sub-second")
    add_one("sub_second_equals", c("equals", ["when"], value=sub_second), "compile",
            "sub_second_date_time", "Truncated, the value would also pass a call later in the "
            "same second.", "sub-second")
    add_one("sub_second_one_of", c("one_of", ["when"], values=["2026-01-01T12:00:00Z",
                                                                sub_second]),
            "compile", "sub_second_date_time", "One value of the set with a fraction.",
            "sub-second")
    add_one("sub_second_forbid", c("forbid", ["when"], value=sub_second), "compile",
            "sub_second_date_time", "Truncated, the value would also forbid the rest of the "
            "second.", "sub-second")
    add_one("sub_second_all_items_in", c("all_items_in", ["dates"], values=[sub_second]),
            "compile", "sub_second_date_time", "An item value with a fraction.", "sub-second",
            {"type": "object", "properties": {"dates": {
                "type": "array", "items": {"type": "string", "format": "date-time"}}}})
    add_one("sub_second_beyond_microsecond", c("date_range", ["when"],
                                               after="2026-01-01T12:00:00.0000001Z"),
            "compile", "sub_second_date_time", "A non-zero digit past the microsecond is a "
            "fraction too: a reader that keeps six digits would truncate the bound to "
            "12:00:00Z.", "sub-second")
    add_one("unprojectable_bound", c("at_most", ["amount"], max="0.0000001"), "compile",
            "unprojectable_value", "A bound with seven decimals.", "millionths")
    add_one("bound_beyond_28_digits", c("at_most", ["amount"],
                                        max="0.99999999999999999999999999999"),
            "compile", "unprojectable_value", "29 significant digits: rounded to 28 before "
            "scaling, the bound would read 1 and allow 1. Never rounded.", "millionths")
    add_one("bound_long_too_precise", c("at_most", ["amount"],
                                        max="12345678901234567890123.0000001"),
            "compile", "unprojectable_value", "Too large once scaled and too precise: the "
            "precision is checked first, and both are unprojectable values.", "millionths")
    add_one("unprojectable_integer_value", c("equals", ["count"], value=2.5), "compile",
            "unprojectable_value", "A non-integral value on an integer argument.",
            "non-integral")
    add_one("unprojectable_integer_bound", c("at_most", ["count"], max=2**53), "compile",
            "unprojectable_value", "A bound of 2^53 on an integer argument: integers are "
            "projected within +-(2^53 - 1).", "out of range")
    add_one("unprojectable_integer_value_out_of_range", c("equals", ["count"], value=2**53),
            "compile", "unprojectable_value", "A value of 2^53 on an integer argument.",
            "out of range")
    add_one("unprojectable_date_bound_before_1970", c("date_range", ["when"],
                                                      after="1969-12-31T23:59:59Z"),
            "compile", "unprojectable_value", "A date bound before 1970.", "out of range")
    add_one("unprojectable_date_bound_not_rfc3339", c("date_range", ["when"],
                                                      after="2026-01-01 00:00:00Z"),
            "compile", "unprojectable_value", "A date bound that is not RFC 3339 (a space "
            "instead of T).", "RFC 3339")
    add_one("invalid_date_value", c("equals", ["when"], value="tomorrow"), "compile",
            "unprojectable_value", "A value that is not a date-time on a date-time argument.",
            "")

    # cost limits
    over_count = COST_MAX_ITEMS + 1
    add_one("cost_over_budget", None, "compile", "cost_limit", "", "regex checks")
    case_list[-1]["input"]["policies"] = [get_policy([
        c("email_in_domain", ["strings"], domains=["example.com"]),
        c("max_items", ["strings"], max=over_count)])]
    case_list[-1]["notes"] = (f"{over_count} items x (2800 + 36 x {EMAIL_PATTERN_LENGTH}) = "
                              f"{get_cost(over_count)}, over the budget of a block, 1000000 "
                              f"(hundredths of a microsecond).")
    add("cost_summed_over_policies", [
        get_policy([c("email_in_domain", ["strings"], domains=["example.com"]),
                    c("max_items", ["strings"], max=100)]),
        get_policy([c("url_host_in", ["strings"], hosts=["example.com"]),
                    c("max_items", ["strings"], max=100)], tool=OTHER_TOOL),
    ], "compile", "cost_limit", "", "regex checks")
    case_list[-1]["input"]["schemas"] = get_schema_list(SCHEMA, SCHEMA)
    url_length = len(cv.get_pattern(cv.UrlHostIn(path=["x"], hosts=["example.com"])))
    case_list[-1]["notes"] = (f"Each policy is under the budget ({get_cost(100)} and "
                              f"{get_cost(100, url_length)}), their sum is over it: the "
                              f"budget is per block.")
    add("cost_default_item_bound", [get_policy([
        c("email_in_domain", ["strings"], domains=[f"d{index}.example.com"
                                                   for index in range(40)]),
    ])], "compile", "cost_limit", "", "regex checks")
    long_length = len(cv.get_pattern(cv.EmailInDomain(
        path=["x"], domains=[f"d{index}.example.com" for index in range(40)])))
    case_list[-1]["notes"] = (f"No MaxItems: the default bound of 20 items applies, 20 x "
                              f"(2800 + 36 x {long_length}) = {get_cost(20, long_length)}, "
                              f"over the budget.")

    # budgets
    add_one("budget_path_index", c("total_at_most", ["numbers", 0], max=5), "policy",
            "budget_path", "A budget's path names object keys only: an index reaches array "
            "items, which would give several amounts per call.", "not array items")
    add_one("total_at_most_on_string", c("total_at_most", ["text"], max=5), "compile",
            "wrong_type", "A total adds up numbers: an argument typed integer or number "
            "only.", "integer or number only")
    add_one("total_at_most_on_array", c("total_at_most", ["numbers"], max=5), "compile",
            "not_scalar", "A total adds up one number per call.", "scalar-typed")
    add_one("total_at_most_unprojectable", c("total_at_most", ["amount"], max="0.0000001"),
            "compile", "unprojectable_value", "The limit converts as a bound does: more than "
            "6 decimals on a number argument is refused.", "not representable")
    add_one("json_max_calls_path", {"type": "max_calls", "path": ["count"], "max": 3},
            "policy", "json_form", "max_calls counts calls: it has no path.", "unknown keys")
    add_one("json_max_calls_negative", {"type": "max_calls", "max": -1}, "policy",
            "json_form", "A count of calls is an integer from 0 to 2^53 - 1.",
            "integer from 0")
    add_one("json_total_at_most_missing_max", c("total_at_most", ["amount"]), "policy",
            "json_form", "A total needs its max.", "missing 'max'")
    add("duplicate_budget", [get_policy([c("total_at_most", ["amount"], max=5),
                                         c("total_at_most", ["amount"], max=3,
                                           required=False)])],
        "compile", "duplicate_budget", "Two budgets of one block on the same tool and path "
        "would share one ledger entry.", "two budgets of one block")
    add("duplicate_budget_two_policies", [get_policy([{"type": "max_calls", "max": 2}]),
                                          get_policy([{"type": "max_calls", "max": 3}])],
        "compile", "duplicate_budget", "Across the policies of a block too.",
        "two budgets of one block")

    # blocks
    add("empty_caveat_block", [], "compile", "empty_block",
        "A caveat block needs at least one policy.", "at least one")
    add("empty_grant_block", [], "compile", "empty_block",
        "A grant block needs at least one policy: without a right, it would grant no tool.",
        "at least one", block="grant")
    add("naive_expiry", [get_policy()], "compile", "bad_expiry",
        "An expiry without an offset.", "aware datetime", expires_at="2026-12-01T00:00:00")
    add("budget_without_block_index", [get_policy([{"type": "max_calls", "max": 2}])],
        "compile", "block_index", "A caveat block declaring a budget writes the index it "
        "will have in its token in the declaration; compiled without that index "
        "(block_index null), it is refused, after every other refusal.", "index it will have",
        block_index=None)
    return case_list


# ---------------------------------------------------------------- decompilation


def get_decompilation_case_list():
    """Return the cases of reading checks back, and of splitting blocks into statements."""
    case_list = []
    c = get_constraint
    schema_list = get_schema_list()

    def add(name, check, notes, schemas=schema_list, expect=None, block_index=None):
        case = {"name": name, "notes": notes, "input": {"check": check, "schemas": schemas}}
        if block_index is not None:
            case["input"]["block_index"] = block_index
        if expect is not None:
            case["expect"] = expect
        case_list.append(case)

    statement_list = get_caveat_statement_list([get_policy([c("at_most", ["amount"],
                                                                max="12.5")])])
    add("projected_units_without_schema", statement_list[2], "Without the tool's schema, "
        "values stay projected: millionths.", schemas=[])
    add("schema_of_another_tool", statement_list[2], "Only the schema of the check's own "
        "tool converts units.", schemas=[{"server": SERVER, "tool": OTHER_TOOL,
                                          "schema": SCHEMA}])
    add("projection_check", statement_list[0], "The projection check.")
    add("schema_binding", statement_list[1], "The binding check of a block of one policy.")
    two_tool_list = get_caveat_statement_list([get_policy(), get_policy(tool=OTHER_TOOL)])
    add("schema_binding_two_tools", two_tool_list[1], "A binding check of two policies: its "
        "alternatives in order, each with its server, tool and hash.")
    grant_list = get_grant_statement_list()
    add("expiry_check", grant_list[-2], "The expiry check.")
    add("resource_check", grant_list[-1], "The audience check.")
    add("compiler_check", str(ts.get_compiler_check()).removesuffix(";"),
        "The authorizer's compiler check, as it appears among the failed checks.")

    guard = f'mcp:server($s), mcp:tool($t), ($s != "{SERVER}" || $t != "{TOOL}")'
    unrecognized = {"recognized": None}
    for name, check, notes in [
        ("unguarded_check", 'check if mcp:arg(["text"], $v), $v == "hello"',
         "A constraint without the tool guard is not a compiled shape."),
        ("quote_in_string", (f'check if {guard} or mcp:arg(["text"], $v), $v == "a"b" or '
                            f"mcp:listing(true)"),
         "A string holding a quote (as Biscuit renders it, unescaped) matches no shape."),
        ("backslash_in_string", (f'check if {guard} or mcp:arg(["text"], $v), $v == "a\\b" '
                                f"or mcp:listing(true)"),
         ("A string holding a backslash matches the shape, but its constraint refuses the "
         "value: not recognized.")),
        ("quote_in_set", (f'check if {guard} or mcp:arg(["status"], $v), {{"a", "b"c"}}'
                         f".contains($v) or mcp:listing(true)"),
         "A set whose items do not read back exactly."),
        ("foreign_schema_hash", f'check if mcp:schema("{SERVER}", "{TOOL}", hex:abc0)',
         "A binding check whose hash is not 16 bytes."),
        ("schema_hash_as_string", (f'check if mcp:schema("{SERVER}", "{TOOL}", '
                                  f'"{"ab" * ts.SCHEMA_HASH_LENGTH}")'),
         "A binding check whose hash is a string, not a byte array."),
        ("guarded_schema_binding", (f'check if {guard} or mcp:schema("{SERVER}", "{TOOL}", '
                                   f'hex:{"ab" * ts.SCHEMA_HASH_LENGTH})'),
         "A binding guarded by its tool, as compilers before version 3 wrote it."),
        ("foreign_pattern", (f'check if {guard} or mcp:arg(["to"], $v), '
                            f'$v.matches("^.*@example\\.com$") or mcp:listing(true)'),
         "A pattern the compiler did not write."),
        ("strict_expiry", "check if time($t), $t < 2026-12-01T00:00:00Z",
         "Expiry in another shape (strict comparison) is not the expiry check."),
        ("projection_strict", "check if mcp:projection($v), $v > 1",
         "Projection check in another shape."),
        ("binding_with_condition", (f'check if mcp:schema("{SERVER}", "{TOOL}", '
                                   f'hex:{"ab" * ts.SCHEMA_HASH_LENGTH}), time($t)'),
         "A binding alternative with another predicate."),
        ("max_items_string_step", (f'reject if mcp:server("{SERVER}"), mcp:tool("{TOOL}"), '
                                  f'mcp:arg(["strings", "x"], $item)'),
         "The MaxItems shape with a last path step that is not an index."),
        ("swapped_guard", (f'check if mcp:tool($t), mcp:server($s), ($s != "{SERVER}" || '
                          f'$t != "{TOOL}") or mcp:arg(["count"], $v), $v <= 10 or '
                          f"mcp:listing(true)"),
         "Predicates in another order."),
        ("without_listing_alternative", (f'check if {guard} or mcp:arg(["count"], $v), '
                                        f"$v <= 10"),
         "A required constraint without the listing alternative."),
        ("string_bound", (f'check if {guard} or mcp:arg(["count"], $v), $v >= "5" or '
                         f"mcp:listing(true)"),
         "A bound is an integer or a date, never a string, even a decimal one."),
        ("boolean_bound", (f'check if {guard} or mcp:arg(["count"], $v), $v <= true or '
                          f"mcp:listing(true)"),
         "A boolean bound."),
        ("date_and_integer_bounds", (f'check if {guard} or mcp:arg(["when"], $v), '
                                    f"$v >= 2026-01-01T00:00:00Z && $v <= 5 or "
                                    f"mcp:listing(true)"),
         "Bounds of two kinds: neither between nor date_range."),
        ("null_value", (f'check if {guard} or mcp:arg(["text"], $v), $v == null or '
                       f"mcp:listing(true)"),
         "A null value: values are strings, integers, booleans or dates."),
        ("array_value", (f'check if {guard} or mcp:arg(["text"], $v), $v == [1, 2] or '
                        f"mcp:listing(true)"),
         "An array value."),
        ("forbid_null", (f'reject if mcp:server("{SERVER}"), mcp:tool("{TOOL}"), '
                        f'mcp:arg(["count"], null)'),
         "The Forbid shape with a null value."),
        ("absent_without_null_exclusion", (f'reject if mcp:server("{SERVER}"), '
                                          f'mcp:tool("{TOOL}"), mcp:arg(["page"], $absent)'),
         "The leaf condition of absent without its $absent != null: no compiled shape."),
        ("empty_set", (f'check if {guard} or mcp:arg(["text"], $v), {{,}}.contains($v) or '
                      f"mcp:listing(true)"),
         "Biscuit renders an empty set {,}, which is no literal of the grammar."),
        ("empty_map", (f'check if {guard} or mcp:arg(["text"], $v), {{}}.contains($v) or '
                      f"mcp:listing(true)"),
         ("Biscuit renders an empty map {}, which reads as a set without items: a set "
          "read back is not empty.")),
    ]:
        add(name, check, notes, expect=unrecognized)

    # literals and paths that name no value, and the round trip with a schema
    one_of_shape = (f'check if {guard} or mcp:arg(["status"], $v), VALUES.contains($v) or '
                    f"mcp:listing(true)")
    for name, check, notes in [
        ("mixed_kind_set", one_of_shape.replace("VALUES", "{1, true}"),
         ("A set of two kinds: no constraint takes it (a reader merging true with 1 would "
          "read one_of [1]).")),
        ("invalid_date_literal", (f'check if {guard} or mcp:arg(["when"], $v), '
                                 f"$v >= 2026-13-01T00:00:00Z or mcp:listing(true)"),
         "A date literal naming no instant (month 13)."),
        ("date_literal_before_1970", (f'check if {guard} or mcp:arg(["when"], $v), '
                                     f"$v >= 0001-01-01T00:00:00Z or mcp:listing(true)"),
         "A date literal before 1970: Biscuit dates hold no such instant."),
        ("date_literal_after_year_9999", (f'check if {guard} or mcp:arg(["when"], $v), '
                                         f"$v <= 9999-12-31T23:59:59-01:00 or "
                                         f"mcp:listing(true)"),
         "A date literal whose instant falls in year 10000 in UTC."),
        ("invalid_date_in_set", one_of_shape.replace(
            "VALUES", '{"a", 2026-13-01T00:00:00Z, "b"}'),
         ("A set rendered from one string holding quotes (Biscuit renders strings "
          "unescaped), whose middle reads as a date naming no instant.")),
        ("required_array_boolean_step", (f"check if {guard} or mcp:arg_container([true], "
                                        f'$k), $k == "array" or mcp:listing(true)'),
         "A required array whose path step is neither a key nor an index."),
        ("required_array_negative_index", (f"check if {guard} or mcp:arg_container([-1], "
                                          f'$k), $k == "array" or mcp:listing(true)'),
         "A required array whose path step is a negative index."),
    ]:
        add(name, check, notes, schemas=[], expect=unrecognized)
    add("date_and_string_set", one_of_shape.replace("VALUES", '{"b", 2026-01-01T00:00:00Z, '
                                                              '"3"}'),
        "A set of strings and a date: one kind (dates are strings of the model), the date "
        "listed after the strings.", schemas=[])
    email_shape = get_caveat_statement_list([get_policy([c(
        "email_in_domain", ["strings"], domains=["example.com"])])])[2].replace(
        'mcp:arg($p, $v), $p.starts_with(["strings"])', 'mcp:arg(["strings"], $v)')
    add("shape_on_another_type", email_shape,
        "The shape of email_in_domain on a string, at a path the schema types as an array "
        "of strings: it never fires (items are at [\"strings\", i]), and compiling "
        "email_in_domain there writes another statement, so it is not read as that "
        "constraint.", expect=unrecognized)
    add("shape_on_another_type_without_schema", email_shape,
        "The same check without the tool's schema: read as written.", schemas=[])
    beyond_binary64 = get_caveat_statement_list([get_policy([c(
        "equals", ["amount"], value=1.5)])])[2].replace("1500000", "9223372036854775807")
    add("number_value_beyond_binary64", beyond_binary64,
        "A value at a number path, 9223372036854.775807 in real units: the constraint read "
        "back holds the binary64 nearest to it, 9223372036854.775, which compiles to "
        "9223372036854775000, so the check is not read as that constraint.",
        expect=unrecognized)
    add("number_value_beyond_binary64_without_schema", beyond_binary64,
        "The same check without the tool's schema: read as written, in projected units.",
        schemas=[])

    # budget declarations
    budget = f'lw:budget(0, "{SERVER}", "{TOOL}", '
    add("budget_without_schema", budget + '["amount"], 500000000)', "Without the tool's "
        "schema, a declaration's limit stays projected: millionths.", schemas=[])
    add("budget_of_its_block", f'lw:budget(2, "{SERVER}", "{TOOL}", "calls", 3)', "A "
        "declaration is read in the block whose index it states: block 2 here.",
        block_index=2)
    add("budget_of_another_block", f'lw:budget(1, "{SERVER}", "{TOOL}", "calls", 3)', "A "
        "declaration stating another block than the one read (block 0) is unrecognised; "
        "the authorizer still counts it against the block it states.", expect=unrecognized)
    add("budget_four_terms", f'lw:budget("{SERVER}", "{TOOL}", "calls", 3)', "A declaration "
        "without its block index: unrecognised.", expect=unrecognized)
    add("budget_index_path", budget + '["numbers", 0], 5)', "A declaration whose path "
        "reaches array items is no budget the compiler writes: unrecognised.")
    add("budget_other_string_path", budget + '"amount", 5)', "A string path other than "
        "calls: unrecognised.")
    add("budget_negative_calls", budget + '"calls", -1)', "A count of calls below 0: "
        "unrecognised.")
    add("budget_on_string_argument", budget + '["text"], 5)', "With the schema, a "
        "declaration the compiler would not write (a total on a string): unrecognised.")
    add("budget_on_string_argument_without_schema", budget + '["text"], 5)', "Without the "
        "schema, read as written.", schemas=[])

    # statements of whole blocks
    grant = get_grant([get_policy([c("at_most", ["count"], max=10)])])
    case_list.append({"name": "statements_compiled_blocks", "notes": "Every statement of "
                      "every block, without its final ;, in block order.",
                      "token": with_blocks(grant, get_caveat([get_policy([c(
                          "email_in_domain", ["strings"], domains=["example.com"])])])),
                      "input": {}})
    case_list.append({"name": "statements_split_inside_string", "notes": "Biscuit renders "
                      "strings unescaped, so a string holding ; and a line break splits its "
                      "statement: a hand-written block can read as other statements. Never "
                      "used to allow (the compiler never writes such a string).",
                      "token": with_blocks(grant, {"source": 'note("a;\ncheck if true");\n'
                                                             "check if false;"}),
                      "input": {}})
    return case_list


def get_caveat_statement_list(policy_list):
    """Return the statements of a caveat block compiled against the vectors' schemas."""
    token = BiscuitBuilder().build(PRIVATE_KEY).append(
        cv.compile_caveat_block(json_form.tool_policy_list_from_json(policy_list),
                                get_schema_dict(get_schema_list()), block_index=1))
    return ts.get_block_statement_list(token)[1]


def get_grant_statement_list():
    """Return the statements of a grant block with an expiry and an audience check."""
    token = build_grant_builder({"policies": [get_policy()], "schemas": get_schema_list(),
                                 "expires_at": EXPIRES_AT, "resource": RESOURCE}
                                ).build(PRIVATE_KEY)
    return ts.get_block_statement_list(token)[0]


# ---------------------------------------------------------------- authorization


def get_authorization_case_list():
    """Return the cases of authorizing calls and listings."""
    case_list = []
    c = get_constraint

    def add(name, token, arguments, notes, decision, schema=SCHEMA, tool=TOOL, time=NOW,
            resource=RESOURCE, server=SERVER, ledger=False):
        call_input = {"server": server, "tool": tool, "schema": schema, "time": time,
                      "resource": resource}
        if ledger:
            call_input["ledger"] = True
        if arguments is None:
            call_input["listing"] = True
        else:
            call_input["arguments"] = arguments
        case_list.append({"name": name, "notes": notes, "token": token, "input": call_input,
                          "expect": {"decision": decision}})

    def add_kind(name, constraint_list, call_list):
        token = get_grant([get_policy(constraint_list)])
        for suffix, arguments, decision, notes in call_list:
            add(f"{name}_{suffix}", token, arguments, notes, decision)

    text = "hello"
    add_kind("equals_required", [c("equals", ["text"], value=text)], [
        ("equal", {"text": text}, "allow", "The value equals."),
        ("different", {"text": "bye"}, "deny", "Another value fails the check."),
        ("missing", {}, "deny", "A required argument that is absent denies."),
        ("listing", None, "allow", "A listing passes required constraints (mcp:listing)."),
    ])
    add_kind("equals_optional", [c("equals", ["count"], value=3, required=False)], [
        ("absent", {}, "allow", "An optional constraint passes when the argument is absent."),
        ("equal", {"count": 3}, "allow", "The value equals."),
        ("different", {"count": 4}, "deny", "A present value that fails it denies."),
    ])
    add_kind("one_of", [c("one_of", ["status"], values=["open", "shipped"])], [
        ("member", {"status": "open"}, "allow", "A member of the set."),
        ("other", {"status": "closed"}, "deny", "Not a member."),
    ])
    add_kind("one_of_numbers", [c("one_of", ["amount"], values=[1, 2.5], required=False)], [
        ("member", {"amount": 2.5}, "allow", "2.5 is 2500000 on both sides."),
        ("integer_member", {"amount": 1}, "allow", "1 under a number schema is 1000000."),
        ("other", {"amount": 2}, "deny", "Not a member."),
    ])
    add_kind("at_most_number", [c("at_most", ["amount"], max="100.25")], [
        ("equal", {"amount": 100.25}, "allow", "The bound is inclusive."),
        ("above", {"amount": 100.250001}, "deny", "One millionth above."),
        ("integer", {"amount": 5}, "allow", "An integer under a number schema is scaled."),
    ])
    add_kind("at_most_optional_integer", [c("at_most", ["count"], max=10, required=False)], [
        ("absent", {}, "allow", "Absent."),
        ("above", {"count": 11}, "deny", "Above."),
    ])
    add_kind("at_least_number", [c("at_least", ["amount"], min="-0.5")], [
        ("equal", {"amount": -0.5}, "allow", "Inclusive."),
        ("below", {"amount": -0.6}, "deny", "Below."),
    ])
    add_kind("between_integer", [c("between", ["count"], min=1, max=10)], [
        ("low", {"count": 1}, "allow", "Lower bound, inclusive."),
        ("below", {"count": 0}, "deny", "Below."),
        ("above", {"count": 11}, "deny", "Above."),
    ])
    add_kind("between_equal_bounds", [c("between", ["count"], min=5, max=5)], [
        ("equal", {"count": 5}, "allow", "Equal bounds compile: only that value passes."),
        ("other", {"count": 6}, "deny", "Any other value."),
    ])
    add_kind("date_range", [c("date_range", ["when"], after="2026-01-01T00:00:00Z",
                              before="2026-12-31T23:59:59Z")], [
        ("inside", {"when": "2026-03-01T10:00:00+01:00"}, "allow", "Inside, with an offset."),
        ("boundary", {"when": "2026-01-01T01:00:00+01:00"}, "allow", ("The lower bound, "
                                                                     "written with an offset.")),
        ("before", {"when": "2025-12-31T23:59:59Z"}, "deny", "One second before."),
        ("upper_fraction", {"when": "2026-12-31T23:59:59.999Z"}, "allow", ("0.999 s past "
                                                                         "before: truncated "
                                                                         "to the bound.")),
        ("after_upper", {"when": "2027-01-01T00:00:00Z"}, "deny", "One second after before."),
    ])
    add_kind("all_items_in", [c("all_items_in", ["strings"], values=["a", "b"])], [
        ("members", {"strings": ["a", "b", "a"]}, "allow", "Every item is in the set."),
        ("empty", {"strings": []}, "allow", "An empty array passes."),
        ("absent", {}, "allow", "An absent array passes."),
        ("other", {"strings": ["a", "c"]}, "deny", "One item outside the set."),
    ])
    add_kind("forbid", [c("forbid", ["count"], value=0)], [
        ("other", {"count": 1}, "allow", "Another value."),
        ("forbidden", {"count": 0}, "deny", "The forbidden value."),
    ])
    add_kind("email_in_domain", [c("email_in_domain", ["to"], domains=["example.com"])], [
        ("match", {"to": "Alice.B@Example.COM"}, "allow", "Any letter case."),
        ("suffix", {"to": "alice@example.com.evil.com"}, "deny", "Anchored at the end."),
        ("display_name", {"to": "Alice <alice@example.com>"}, "deny", ("Display names are "
                                                                     "refused.")),
        ("subdomain", {"to": "alice@mail.example.com"}, "deny", ("Subdomains need "
                                                               "include_subdomains.")),
        ("trailing_newline", {"to": "alice@example.com\n"}, "deny", ("$ matches at the end of "
                                                                    "the text only.")),
    ])
    add_kind("email_in_domain_subdomains", [c("email_in_domain", ["to"],
                                              domains=["example.com"],
                                              include_subdomains=True)], [
        ("domain", {"to": "a@example.com"}, "allow", "The domain itself."),
        ("subdomain", {"to": "a@mail.example.com"}, "allow", "A subdomain."),
        ("deep_subdomain", {"to": "a@a.b.example.com"}, "allow", "Any depth."),
        ("label_boundary", {"to": "a@evilexample.com"}, "deny", ("A subdomain ends with a "
                                                                ".: evilexample.com is "
                                                                "another domain.")),
    ])
    add_kind("email_in_domain_items", [c("email_in_domain", ["strings"],
                                         domains=["example.com"])], [
        ("match", {"strings": ["a@example.com", "b@example.com"]}, "allow", "Every item."),
        ("one_bad", {"strings": ["a@example.com", "b@evil.com"]}, "deny", "One item fails."),
        ("too_many", {"strings": [f"u{index}@example.com" for index in range(21)]}, "deny",
         "21 items: the default item bound (20) added by the compiler."),
    ])
    add_kind("email_list_in_domain", [c("email_list_in_domain", ["to"],
                                        domains=["example.com"])], [
        ("match", {"to": "a@example.com, b@example.com,c@example.com"}, "allow",
         "Comma, then at most one space."),
        ("semicolon", {"to": "a@example.com;b@example.com"}, "deny", ("Other separators are "
                                                                     "refused.")),
        ("one_outside", {"to": "a@example.com, b@evil.com"}, "deny", ("One address outside "
                                                                     "the domain.")),
        ("trailing_comma", {"to": "a@example.com,"}, "deny", "A trailing comma."),
    ])
    add_kind("url_host_in", [c("url_host_in", ["url"], hosts=["example.com"])], [
        ("match", {"url": "https://EXAMPLE.com:8443/a?b#c"}, "allow", ("Any port without a "
                                                                      "port list.")),
        ("user_info", {"url": "https://example.com@evil.com/"}, "deny", ("User info is "
                                                                        "refused.")),
        ("scheme", {"url": "http://example.com/"}, "deny", "https only by default."),
        ("backslash", {"url": "https://example.com\\@evil.com/"}, "deny", ("No \\ before the "
                                                                          "path.")),
    ])
    add_kind("url_host_in_subdomains", [c("url_host_in", ["url"], hosts=["example.com"],
                                          include_subdomains=True)], [
        ("host", {"url": "https://example.com/"}, "allow", "The host itself."),
        ("subdomain", {"url": "https://api.example.com/x"}, "allow", "A subdomain."),
        ("label_boundary", {"url": "https://evilexample.com/"}, "deny", ("evilexample.com is "
                                                                        "another domain.")),
        ("suffix", {"url": "https://example.com.evil.com/"}, "deny", "Anchored after the host."),
    ])
    add_kind("url_host_in_ports", [c("url_host_in", ["url"], hosts=["example.com"],
                                     ports=[8443])], [
        ("listed_port", {"url": "https://example.com:8443/"}, "allow", "A listed port."),
        ("default_port", {"url": "https://example.com/"}, "deny", ("No port: 443 is not "
                                                                  "listed.")),
    ])
    add_kind("path_beneath", [c("path_beneath", ["file"], root="/data")], [
        ("beneath", {"file": "/data/a/b.txt"}, "allow", "Beneath the root."),
        ("root", {"file": "/data"}, "allow", "The root itself."),
        ("dot_dot", {"file": "/data/../etc"}, "deny", "No .. segment."),
        ("sibling", {"file": "/data2/x"}, "deny", "A sibling directory sharing the prefix."),
        ("trailing_slash", {"file": "/data/a/"}, "deny", "No trailing slash."),
        ("dot_segment", {"file": "/data/./a"}, "deny", "No . segment."),
        ("empty_segment", {"file": "/data//a"}, "deny", "No empty segment (//)."),
        ("dot_file", {"file": "/data/.git/config"}, "allow", ("A segment starting with a dot "
                                                             "other than . and ..")),
        ("dot_dot_name", {"file": "/data/..a/..."}, "allow", ("..a and ... are names, not "
                                                             "the parent.")),
    ])
    add_kind("path_beneath_filesystem_root", [c("path_beneath", ["file"], root="/")], [
        ("root", {"file": "/"}, "allow", "The root itself."),
        ("beneath", {"file": "/etc/hosts"}, "allow", "Any absolute path."),
        ("double_slash", {"file": "//etc"}, "deny", "No empty segment, even first."),
        ("dot_segment", {"file": "/./etc"}, "deny", "No . segment."),
        ("dot_dot", {"file": "/.."}, "deny", "No .. segment."),
        ("relative", {"file": "etc"}, "deny", "Absolute only."),
    ])
    add_kind("name_prefix", [c("name_prefix", ["branch"], prefix="agent/")], [
        ("match", {"branch": "agent/fix-1"}, "allow", "Under the prefix."),
        ("dot_dot", {"branch": "agent/../main"}, "deny", "No .. anywhere."),
        ("lock", {"branch": "agent/x.lock"}, "deny", "No .lock suffix."),
        ("other", {"branch": "main"}, "deny", "Another name."),
        ("double_slash", {"branch": "agent//x"}, "deny", "No // anywhere."),
    ])
    add_kind("max_length", [c("max_length", ["text"], max=5, required=False)], [
        ("ascii", {"text": "abcde"}, "allow", "Five bytes."),
        ("multibyte", {"text": "ééé"}, "deny", "Three characters, six UTF-8 bytes."),
    ])
    add_kind("max_items", [c("max_items", ["strings"], max=2)], [
        ("at_bound", {"strings": ["a", "b"]}, "allow", "Two items."),
        ("over", {"strings": ["a", "b", "c"]}, "deny", "An item at index 2."),
    ])
    object_list_schema = {"type": "object", "properties": {"lines": {
        "type": "array", "items": {"type": "object"}}}}
    object_list_token = get_grant([get_policy([c("max_items", ["lines"], max=2)])],
                                  schema=object_list_schema)
    add("max_items_objects_at_bound", object_list_token, {"lines": [{}, {"a": 1}]},
        "Two objects.", "allow", schema=object_list_schema)
    add("max_items_objects_over", object_list_token, {"lines": [{}, {}, {"a": 1}]},
        "An object at index 2 leaves only mcp:arg_container: the container rule of MaxItems "
        "denies it.", "deny", schema=object_list_schema)
    add_kind("nested", [c("at_most", ["filter", "limit"], max=5)], [
        ("below", {"filter": {"limit": 5}}, "allow", "A nested argument."),
        ("missing_parent", {}, "deny", "Required: its parent must be present too."),
    ])
    add_kind("nullable_optional", [c("at_most", ["page"], max=50, required=False)], [
        ("absent", {}, "allow", "Absent."),
        ("null", {"page": None}, "deny", ("An explicit null under a nullable type: null <= 50 "
                                         "is a type error, Biscuit aborts the evaluation, so "
                                         "the call is denied with no failed check.")),
    ])
    add_kind("equals_nullable", [c("equals", ["page"], value=1, required=False)], [
        ("null", {"page": None}, "deny", ("An explicit null under a nullable type: null == 1 "
                                         "is false, not a type error, so the check fails "
                                         "and its reason explains the null.")),
    ])
    nullable_array_schema = {"type": "object", "properties": {
        "tags": {"type": ["array", "null"], "items": {"type": "string"}}}}
    for name, constraint, decision, notes in [
        ("all_items_in_nullable_null", c("all_items_in", ["tags"], values=["a"]), "deny",
         ("An explicit null on a nullable array: all_items_in reads it as an item at the "
          "array's own path, and set membership of null is an evaluation error: denied.")),
        ("email_in_domain_items_nullable_null",
         c("email_in_domain", ["tags"], domains=["example.com"], required=False), "deny",
         ("A typed string constraint on the items: a pattern applied to null is an "
          "evaluation error: denied.")),
        ("max_items_nullable_null", c("max_items", ["tags"], max=1), "allow",
         ("max_items reads only the item at its index: an explicit null has none, and "
          "passes, like an absent array.")),
    ]:
        add(name, get_grant([get_policy([constraint])], schema=nullable_array_schema),
            {"tags": None}, notes, decision, schema=nullable_array_schema)
    add_kind("forbid_nullable", [c("forbid", ["page"], value=0)], [
        ("null", {"page": None}, "allow", ("An explicit null under a nullable type is not "
                                          "the forbidden value.")),
        ("forbidden", {"page": 0}, "deny", "The forbidden value."),
    ])
    add_kind("absent", [c("absent", ["page"])], [
        ("absent", {"text": "x"}, "allow", "The argument is not sent."),
        ("null", {"page": None}, "allow", "An explicit null passes: it means not set."),
        ("value", {"page": 2}, "deny", "Any other value denies."),
        ("listing", None, "allow", "reject if needs mcp:arg facts: a listing passes."),
    ])
    add_kind("absent_object", [c("absent", ["filter"])], [
        ("empty", {"filter": {}}, "deny", "An empty object still has its container fact."),
        ("absent", {}, "allow", "The argument is not sent."),
    ])
    add_kind("absent_nested", [c("absent", ["filter", "region"])], [
        ("sibling", {"filter": {"limit": 1}}, "allow", "Another member of the object."),
        ("present", {"filter": {"region": "eu"}}, "deny", "The member is sent."),
    ])
    add_kind("url_host_in_default_scheme", [c("url_host_in", ["url"], hosts=["example.com"],
                                              schemes=["https", "http"],
                                              default_scheme="http")], [
        ("no_scheme", {"url": "example.com"}, "allow", "The host alone, read as http."),
        ("no_scheme_path", {"url": "EXAMPLE.com:8080/a?b#c"}, "allow",
         "A port, a path, a query and a fragment, without a scheme."),
        ("scheme", {"url": "https://example.com/"}, "allow", "A listed scheme still passes."),
        ("other_scheme", {"url": "ftp://example.com/"}, "deny",
         "Another scheme is not read as a host: ftp is not the host."),
        ("other_host", {"url": "evil.com/example.com"}, "deny", "The host comes first."),
        ("user_info", {"url": "example.com@evil.com"}, "deny", "No user info."),
        ("network_path", {"url": "//example.com/"}, "deny",
         "A network-path reference is not a URL without a scheme."),
    ])
    add_kind("no_constraints", [], [
        ("any_arguments", {"text": "x", "count": 10**6}, "allow", ("A policy without "
                                                                  "constraints allows any "
                                                                  "arguments.")),
    ])

    # fixed shapes and policies
    grant = get_grant([get_policy([c("at_most", ["count"], max=100, required=False)]),
                       get_policy(tool=OTHER_TOOL)])
    add("no_right", get_grant([get_policy()]), {"text": "x"}, "A tool without a right: no "
        "policy allows, and the grant's binding check, which does not name the tool, fails; "
        "the reason says the token does not grant the tool.", "deny", schema=OTHER_SCHEMA,
        tool=OTHER_TOOL)
    narrowed = with_blocks(grant, get_caveat([get_policy([c("at_most", ["count"], max=10)])]))
    add("caveat_narrows", narrowed, {"count": 50}, "A caveat block narrows the grant.", "deny")
    add("caveat_allows_within", narrowed, {"count": 10}, "Within both blocks.", "allow")
    add("caveat_removes_tool", narrowed, {"text": "x"}, "A tool without a policy in the "
        "caveat block is denied by its binding check, which does not name it.", "deny",
        schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("caveat_removes_tool_listing", narrowed, None, "Listings too.", "deny",
        schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("appended_right_does_not_grant", with_blocks(get_grant([get_policy()]), {
        "source": f'right("{SERVER}", "{OTHER_TOOL}");'}), {"text": "x"}, "A right fact in "
        "an appended block grants nothing: policies read the authority block.", "deny",
        schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("appended_listing_fact_does_not_pass", with_blocks(
        get_grant([get_policy([c("equals", ["text"], value=text)])]),
        {"source": "mcp:listing(true);"}), {"text": "bye"}, "mcp:listing(true) in an appended "
        "block is not seen by the checks of the grant block.", "deny")
    add("expired", grant, {"count": 1}, "After the expiry: the expiry check fails.", "deny",
        time=AFTER_EXPIRY)
    add("expiry_fraction", grant, {"count": 1}, "0.5 s after the expiry: the time is "
        "truncated to whole seconds, so the check passes.", "allow",
        time=EXPIRES_AT.replace("Z", ".5Z"))
    add("at_expiry", grant, {"count": 1}, "At the expiry instant: the check is inclusive.",
        "allow", time=EXPIRES_AT)
    add("caveat_expired", with_blocks(grant, get_caveat([get_policy(
        [c("at_most", ["count"], max=100, required=False)])], expires_at="2026-05-01T00:00:00Z")),
        {"count": 1}, "A caveat block's own expiry.", "deny")
    add("other_audience", grant, {"count": 1}, "Another endpoint: the audience check "
        "fails, which a resource server answers as a token error (HTTP 401), as for "
        "expiry.", "deny", resource=OTHER_RESOURCE)
    add("outdated_compiler", {"grant_source": f'lw:compiler(2);\nright("{SERVER}", "{TOOL}");',
                              "blocks": []}, {"count": 1}, "A token of compiler 2: the "
        "authorizer's compiler check fails.", "deny")
    add("without_compiler", {"grant_source": f'right("{SERVER}", "{TOOL}");', "blocks": []},
        {"count": 1}, "A token without lw:compiler: the compiler check fails.", "deny")
    add("newer_projection", with_blocks(grant, {"source": "check if mcp:projection($v), "
                                                          "$v >= 3;"}),
        {"count": 1}, "A block needing projection 3 from an authorizer of projection 2 "
        "denies.", "deny")
    drifted = copy.deepcopy(SCHEMA)
    drifted["properties"]["count"]["type"] = "number"
    add("schema_drift", grant, {"count": 1}, "The tool's schema changed (count is now a "
        "number): the binding check fails.", "deny", schema=drifted)
    add("schema_drift_listing", grant, None, "A listing denies on drift too.", "deny",
        schema=drifted)
    edited = copy.deepcopy(SCHEMA)
    edited["properties"]["count"]["description"] = "how many"
    edited["properties"]["status"]["enum"].append("lost")
    add("schema_edit_kept", grant, {"count": 1}, "Description and enum edits keep the "
        "binding.", "allow", schema=edited)
    scoped = get_grant([get_policy([c("equals", ["text"], value=text)]),
                        get_policy(tool=OTHER_TOOL)])
    add("other_tool_not_bound", scoped, {"text": "bye"}, "A check is guarded by its tool: "
        "the other tool's argument of the same name is not constrained.", "allow",
        schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("same_tool_other_server", scoped, {"text": text}, "A right names its server: the same "
        "tool name on another server is not granted.", "deny", server="other.example.com")
    add("appended_arg_fact_ignored", with_blocks(scoped, {
        "source": f'mcp:arg(["text"], "{text}");'}), {}, "An mcp:arg fact in an appended "
        "block does not supply a missing argument to the grant's checks.", "deny")
    add("appended_schema_fact_ignored", with_blocks(scoped, {
        "source": f'mcp:schema("{SERVER}", "{TOOL}", hex:{ts.get_schema_hash(drifted).hex()});'}),
        {"text": text}, "An mcp:schema fact with the drifted schema's hash in an appended "
        "block does not pass the grant's binding check.", "deny", schema=drifted)
    add("appended_projection_fact_ignored", with_blocks(
        grant, {"source": "mcp:projection(3);"},
        {"source": "check if mcp:projection($v), $v >= 3;"}), {"count": 1},
        "mcp:projection(3) in an appended block does not pass a later block's projection "
        "check: only the authorizer's projection counts.", "deny")
    add("appended_listing_fact_after_caveat", with_blocks(
        scoped, get_caveat([get_policy([c("max_length", ["text"], max=3)])]),
        {"source": "mcp:listing(true);"}), {"text": "hello"}, "mcp:listing(true) in a later "
        "block does not pass the checks of an earlier caveat block.", "deny")
    add("listing_ignores_optional", narrowed, None, "A listing passes required checks and "
        "matches no reject if.", "allow")

    # budgets: the ledger presence check
    budget = get_grant([get_policy([c("total_at_most", ["amount"], max=500)])])
    add("budget_without_ledger", budget, {"amount": 5}, "An authorizer that keeps no budget "
        "ledger states no lw:ledger(true): the presence check of a budgeted tool fails.",
        "deny")
    add("budget_with_ledger", budget, {"amount": 5}, "With lw:ledger(true), the presence "
        "check passes: the ledger decides the budget.", "allow", ledger=True)
    add("budget_listing_without_ledger", budget, None, "A listing passes the presence check "
        "(mcp:listing): a budgeted tool is listed, exhausted or not.", "allow")
    add("budget_other_tool_without_ledger", get_grant([
        get_policy([c("total_at_most", ["amount"], max=500)]), get_policy(tool=OTHER_TOOL)]),
        {"text": "x"}, "The presence check is guarded by its tool: another tool needs no "
        "ledger.", "allow", schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("appended_ledger_fact", with_blocks(budget, {"source": "lw:ledger(true);"}),
        {"amount": 5}, "lw:ledger(true) in an appended block does not pass the grant's "
        "presence check.", "deny")
    own_presence = (f'check if mcp:server($s), mcp:tool($t), ($s != "{SERVER}" || '
                    f'$t != "{TOOL}") or lw:ledger(true) or mcp:listing(true);')
    add("appended_ledger_fact_own_check", with_blocks(get_grant([get_policy()]), {
        "source": f"lw:ledger(true);\n{own_presence}"}), {"amount": 5}, "A holder's "
        "lw:ledger(true) passes its own block's presence check only: it weakens no budget "
        "but its own.", "allow")
    return case_list


# ---------------------------------------------------------------- listing


def get_listing_case_list():
    """Return the cases of constraint-aware listings."""
    case_list = []
    c = get_constraint
    tool_list = [{"name": TOOL, "description": "Does things.", "inputSchema": SCHEMA},
                 {"name": OTHER_TOOL, "description": "Does other things.",
                  "inputSchema": OTHER_SCHEMA}]

    def add(name, token, notes, tools=tool_list, **option_dict):
        case_list.append({"name": name, "notes": notes, "token": token, "input": {
            "server": SERVER, "tools": tools, "time": NOW, "resource": RESOURCE,
            **option_dict}})

    both = [get_policy(), get_policy(tool=OTHER_TOOL)]
    add("unconstrained", get_grant(both), "Tools without constraints are listed as they are.")
    guard = f'mcp:server($s), mcp:tool($t), ($s != "{SERVER}" || $t != "{TOOL}")'
    add("invalid_date_literal", with_blocks(get_grant(both), {"source": (
        f'check if {guard} or mcp:arg(["status"], $v), '
        f'{{"a\\", 2026-13-01T00:00:00Z, \\"b"}}.contains($v) or mcp:listing(true);')}),
        "A holder's check whose string literal renders as a set holding a date that names "
        "no instant: not recognized, counted among the other checks.")
    add("budgets", get_grant([get_policy([c("total_at_most", ["amount"], max="500"),
                                          {"type": "max_calls", "max": 3}]),
                              get_policy(tool=OTHER_TOOL)]),
        "A total becomes minimum 0 and maximum, no call passing it; a required one adds "
        "its argument to required. A count of calls is a line of the tool. What is left is "
        "the server's: an exhausted tool is still listed.")
    add("budget_in_caveat", with_blocks(get_grant([get_policy(), get_policy(tool=OTHER_TOOL)]),
                                        get_caveat([get_policy([c("total_at_most", ["count"],
                                                                  max=10, required=False)]),
                                                    get_policy(tool=OTHER_TOOL)])),
        "A caveat block whose only facts are budget declarations is read: no check reads "
        "them.")
    add("numeric_bounds", get_grant([get_policy([c("at_most", ["count"], max=10),
                                                 c("at_least", ["amount"], min="0.5",
                                                   required=False)]),
                                     get_policy(tool=OTHER_TOOL)]),
        "Bounds become maximum / minimum; a required constraint adds its argument to "
        "required; the description gets one line per constraint.")
    add("bounds_intersected", with_blocks(
        get_grant([get_policy([c("at_most", ["count"], max=10), c("between", ["amount"],
                                                                  min=0, max=100)])]),
        get_caveat([get_policy([c("at_most", ["count"], max=5, required=False),
                                c("at_least", ["amount"], min=1)])])),
        "Constraints of several blocks are intersected: smallest maximum, largest minimum.")
    tight_schema = {"type": "object", "properties": {"count": {"type": "integer",
                                                               "maximum": 5}}}
    add("server_keyword_kept", get_grant([get_policy([c("at_most", ["count"], max=10)])],
                                         schema=tight_schema),
        "A server's own tighter maximum is kept.", tools=[{
            "name": TOOL, "description": "Does things.", "inputSchema": tight_schema}])
    add("enum_intersected", get_grant([get_policy([c("one_of", ["status"],
                                                     values=["open", "shipped", "lost"])])]),
        "A set is intersected with the server's enum, in the server's order.")
    add("const", get_grant([get_policy([c("equals", ["text"], value="hello")])]),
        "A single value is written as const.")
    add("enum_value_order", get_grant([get_policy([c("one_of", ["count"],
                                                     values=[10, 9, 100])])]),
        "Values are listed in numeric order (9, 10, 100), not in the order of their text, "
        "in the enum and in the description.")
    add("no_common_value", with_blocks(
        get_grant([get_policy([c("one_of", ["status"], values=["open"])])]),
        get_caveat([get_policy([c("one_of", ["status"], values=["closed"])])])),
        "No value passes both blocks: no const or enum, and a line saying so.")
    add("absent_and_default_scheme", get_grant([get_policy([
        c("absent", ["page"]),
        c("url_host_in", ["url"], hosts=["example.com"], schemes=["https", "http"],
          default_scheme="http", required=False)])]),
        "absent and url_host_in get description lines only; the default scheme is named "
        "in the requirement.")
    add("nested_required", get_grant([get_policy([c("at_most", ["filter", "limit"],
                                                    max=5)])]),
        "A required nested argument is required at every step of its path.")
    add("array_constraints", get_grant([get_policy([
        c("all_items_in", ["strings"], values=["b", "a"]),
        c("max_items", ["strings"], max=3)])]),
        "items.enum and maxItems.")
    add("string_grammars", get_grant([get_policy([
        c("email_in_domain", ["strings"], domains=["example.com"]),
        c("url_host_in", ["url"], hosts=["example.com"], required=False),
        c("path_beneath", ["file"], root="/data"),
        c("name_prefix", ["branch"], prefix="agent/", required=False),
        c("max_length", ["text"], max=100),
        c("date_range", ["when"], after="2026-01-01T00:00:00Z")])]),
        "String grammars, byte lengths and dates have no keyword: description lines, and "
        "required where they are required (the array of an item constraint too: its line "
        "says required, and every item). The description cap is raised so that no line is "
        "left out.",
        description_max_length=2000)
    add("forbid_and_email_list", get_grant([get_policy([
        c("forbid", ["count"], value=0),
        c("email_list_in_domain", ["to"], domains=["example.com", "example.org"],
          include_subdomains=True, required=False)])]),
        "Forbid and EmailListInDomain have no keyword: description lines only, with "
        "\"anything but\" and \"(or a subdomain)\".")
    add("singular_counts", get_grant([get_policy([c("max_items", ["strings"], max=1),
                                                  c("max_length", ["text"], max=1)])]),
        "A count of 1 is singular: \"1 item\", \"1 byte\".")
    add("nullable_argument", get_grant([get_policy([c("at_most", ["page"], max=50,
                                                      required=False)])]),
        "maximum next to the nullable anyOf (it applies to numbers only).")
    ref_schema = {"type": "object", "properties": {"filter": {"$ref": "#/$defs/Filter"}},
                  "$defs": {"Filter": {"type": "object",
                                       "properties": {"limit": {"type": "integer"}}}}}
    add("ref_path_described_only", {"grant": {
        "policies": [get_policy([c("at_most", ["filter", "limit"], max=5)])],
        "schemas": [{"server": SERVER, "tool": TOOL, "schema": ref_schema}],
        "expires_at": EXPIRES_AT, "user": "alice", "resource": RESOURCE}, "blocks": []},
        "Keywords are written only through plain object schemas: behind a $ref, the "
        "description alone.", tools=[{"name": TOOL, "description": "Does things.",
                                      "inputSchema": ref_schema}])
    add("other_tool_constraints", get_grant([get_policy(), get_policy(
        [c("equals", ["text"], value="x")], tool=OTHER_TOOL)]),
        "Constraints are shown on their own tool only.")
    add("unrecognized_check", with_blocks(get_grant(both), {
        "source": 'check if mcp:listing(true) or mcp:arg(["count"], $v), $v < 3;'}),
        "A check the decompiler does not recognize: every listed tool gets the other "
        "checks line.")
    add("unrecognized_check_hides_tools", with_blocks(get_grant(both), {
        "source": 'check if mcp:arg(["count"], $v), $v < 3;'}),
        "A hand-written argument check without a listing alternative fails on listings: "
        "every tool is hidden (fail closed).")
    add("block_with_facts_not_read", with_blocks(get_grant(both), {
        "source": f'note("x");\ncheck if mcp:server($s), mcp:tool($t), ($s != "{SERVER}" || '
                  f'$t != "{TOOL}") or mcp:arg(["count"], $v), $v <= 1 or mcp:listing(true);'}),
        "An appended block with a fact is not read (its facts could change its own checks): "
        "its checks count as other checks.")
    add("hidden_by_caveat", with_blocks(get_grant(both), get_caveat([get_policy()])),
        "A tool a caveat block does not allow is not listed.")
    drifted = copy.deepcopy(SCHEMA)
    drifted["properties"]["count"]["type"] = "number"
    add("hidden_by_drift", get_grant(both), "A tool whose schema changed is not listed.",
        tools=[{"name": TOOL, "description": "Does things.", "inputSchema": drifted},
               tool_list[1]])
    add("description_capped", get_grant([get_policy([
        c("at_most", ["count"], max=10), c("at_least", ["amount"], min=1),
        c("one_of", ["status"], values=["open"]), c("max_length", ["text"], max=50),
        c("path_beneath", ["file"], root="/data"),
        c("name_prefix", ["branch"], prefix="agent/")])]),
        "The description suffix is capped (here at 200 characters); the lines left out are "
        "counted.", description_max_length=200)
    bounded = get_grant([get_policy([c("at_most", ["count"], max=10)])])
    add("keywords_off", bounded, "Keywords switched off: description only.", keywords=False)
    add("description_off", bounded, "Description switched off: keywords only.",
        description=False)
    add("tool_without_description", bounded, "A tool without a description gets the suffix "
        "alone.", tools=[{"name": TOOL, "inputSchema": SCHEMA}])
    return case_list


# ---------------------------------------------------------------- refusal


def get_refusal_case_list():
    """Return the cases of refusal reasons."""
    case_list = []
    c = get_constraint

    def add(name, token, arguments, notes, outcome, schema=SCHEMA, tool=TOOL, time=NOW,
            resource=RESOURCE, operation="call"):
        case_list.append({"name": name, "notes": notes, "token": token, "expect": {
            "outcome": outcome}, "input": {
            "operation": operation, "server": SERVER, "tool": tool, "arguments": arguments,
            "schema": schema, "time": time, "resource": resource}})

    def add_one(name, constraint, arguments, notes):
        add(name, get_grant([get_policy([constraint])]), arguments, notes, "denied")

    text = "hello"
    add_one("missing_required", c("equals", ["text"], value=text), {},
            "A required argument is missing.")
    add_one("wrong_value", c("equals", ["text"], value=text), {"text": 'say "hi"'},
            "Values are quoted as JSON.")
    add_one("wrong_value_long", c("equals", ["text"], value=text), {"text": "x" * 100},
            "Quoted values are cut at 80 characters.")
    add_one("null_value", c("equals", ["text"], value=text), {"text": None},
            "An explicit null under a type without null: the projection refuses it, before "
            "any check.")
    add_one("null_numeric_bound", c("at_most", ["page"], max=50, required=False),
            {"page": None}, "A null under a nullable type, compared with a number: a type "
                            "error, Biscuit aborts the evaluation with no failed check, and "
                            "the reason says a check cannot compare the value.")
    add_one("optional_violation", c("at_most", ["count"], max=10, required=False),
            {"count": 11}, "An optional constraint: the reason states the value and the "
                          "requirement, as for a required one.")
    add_one("container", c("at_most", ["count"], max=10, required=False), {"count": [1]},
            "A container where an integer is typed: the projection refuses it.")
    add_one("forbid_string_for_integer", c("forbid", ["count"], value=0), {"count": "0"},
            "A string where an integer is typed: refused before the Forbid is evaluated.")
    add_one("forbid_null", c("forbid", ["count"], value=0), {"count": None},
            "A null where the type has no null: refused.")
    add_one("max_items_scalar", c("max_items", ["strings"], max=2), {"strings": "a"},
            "A scalar where an array is typed: refused.")
    add_one("max_items_object", c("max_items", ["strings"], max=2), {"strings": {"0": "a"}},
            "An object where an array is typed: refused.")
    add_one("max_items_null", c("max_items", ["strings"], max=2), {"strings": None},
            "A null where the type has no null: refused.")
    add_one("non_integral_for_integer", c("at_most", ["count"], max=10, required=False),
            {"count": 2.5}, "A non-integral number where an integer is typed: its JSON type "
                            "is number only.")
    add_one("too_precise", c("at_most", ["amount"], max=10, required=False),
            {"amount": 0.0000001}, "More than six decimals.")
    add_one("out_of_range", c("at_most", ["count"], max=10, required=False),
            {"count": 2**53}, "An integer beyond 2^53 - 1.")
    add_one("invalid_date_time", c("date_range", ["when"], after="2026-01-01T00:00:00Z"),
            {"when": "2026-01-01 12:00:00Z"}, "A space instead of T: not RFC 3339.")
    add_one("date_before_1970", c("date_range", ["when"], after="2026-01-01T00:00:00Z"),
            {"when": "1969-12-31T23:59:59Z"}, "A date before 1970: out of range.")
    add_one("one_of", c("one_of", ["status"], values=["shipped", "open"]),
            {"status": "closed"}, "The set, sorted.")
    guard = f'mcp:server($s), mcp:tool($t), ($s != "{SERVER}" || $t != "{TOOL}")'
    add("one_of_date_and_string", with_blocks(get_grant([get_policy()]), {"source": (
        f'check if {guard} or mcp:arg(["status"], $v), '
        f'{{"b\\", 2026-01-01T00:00:00Z, \\"3"}}.contains($v) or mcp:listing(true);')}),
        {"text": text, "status": "closed"},
        "A holder's set rendered from one string holding quotes (Biscuit renders strings "
        "unescaped): it reads as strings and a date, which no compiler writes on this "
        "schema (the round trip), so it is refused with the check's text.",
        "denied")
    add_one("value_with_del", c("equals", ["text"], value="a\x7fb"), {"text": "c\x7fd"},
            "U+007F (DEL) is a control character: quoted as \\u007f, in the value sent and "
            "in the value allowed.")
    add("forged_failed_check", with_blocks(get_grant([get_policy()]), {"source": FORGED_CHECK}),
        {"text": "hello"},
        "A holder's block whose string literal reads as an expired authorizer check, then as "
        "a check of its own block: Biscuit renders strings unescaped. Entries come in "
        "Biscuit's order (the authorizer first), so the forged one is part of the block's "
        "check: one failed check, quoted, not an expired token.", "denied")
    for name, error_text, kind in [
            ("limit_text_in_check", "Reached Datalog execution limits", "a limit"),
            ("type_error_text_in_check", "Datalog  execution failure: Invalid type",
             "an evaluation error")]:
        add(name, with_blocks(get_grant([get_policy()]), {
                "source": f'check if mcp:tool("{error_text}") or mcp:listing(true);'}),
            {"text": "hello"},
            f"A holder's failed check whose string literal is the text Biscuit gives "
            f"{kind}: the evaluation stopped on no {kind.split(' ', 1)[1]}, so the call is "
            f"refused with the check's own reason, quoted.", "denied")
    add_one("number_units", c("at_most", ["amount"], max="100.25"), {"amount": 200},
            "The bound in real units, as written in the policy.")
    add_one("number_written_by_value", c("at_most", ["amount"], max=1), {"amount": 2.0},
            "A number is written by its value, not its JSON text: 2.0 is written 2, as a "
            "language reading JSON numbers as doubles writes it.")
    add_one("number_without_exponent", c("at_least", ["amount"], min=1), {"amount": 0.00001},
            "A number is written positionally, never with an exponent: 0.00001.")
    add_one("one_of_numeric_order", c("one_of", ["count"], values=[10, 9, 100]),
            {"count": 5}, "Numbers in numeric order, not in the order of their text.")
    add_one("one_of_string_order", c("one_of", ["text"], values=["it's", "abc"]),
            {"text": "x"}, "Strings in code point order.")
    add_one("at_least", c("at_least", ["count"], min=1), {"count": 0}, "Lower bound.")
    add_one("between", c("between", ["amount"], min="0.5", max=2), {"amount": 3},
            "Both bounds.")
    add_one("date_range", c("date_range", ["when"], after="2026-01-01T00:00:00Z"),
            {"when": "2025-01-01T00:00:00Z"}, "Dates as read back: UTC, with an offset.")
    add_one("all_items_in", c("all_items_in", ["strings"], values=["a", "b"]),
            {"strings": ["a", "c"]}, "The first item outside the set is named.")
    date_schema = {"type": "object", "properties": {
        "dates": {"type": "array", "items": {"type": "string", "format": "date-time"}}}}
    add("all_items_in_date_times", get_grant([get_policy([
        c("all_items_in", ["dates"], values=["2026-01-01T00:00:00Z"])])], schema=date_schema),
        {"dates": ["2026-01-01T01:00:00+01:00", "2027-01-01T00:00:00Z"]},
        "Date-time items are compared as instants: the first item names the allowed instant "
        "with another offset, so the second one is named.", "denied", schema=date_schema)
    untyped_items_schema = {"type": "object", "properties": {"u": {"type": "array"}}}
    add("all_items_in_object_item", with_blocks(get_grant([get_policy()],
                                                          schema=untyped_items_schema), {
        "source": f'reject if mcp:server("{SERVER}"), mcp:tool("{TOOL}"), mcp:arg($p, $v), '
                  '$p.starts_with(["u"]), !{"a"}.contains($v);'}),
        {"u": [{"k": "v"}]}, "A hand-written all_items_in on untyped items, where the "
        "compiler refuses all_items_in: no compiler writes it (the round trip), so the check "
        "is refused with its text, not read as all_items_in.", "denied",
        schema=untyped_items_schema)
    nullable_array_schema = {"type": "object", "properties": {
        "tags": {"type": ["array", "null"], "items": {"type": "string"}}}}
    add("required_array_null", get_grant([get_policy([
        c("email_in_domain", ["tags"], domains=["example.com"])])], schema=nullable_array_schema),
        {"tags": None}, "A required array sent as null: the item check meets null, an "
        "evaluation error, which aborts before the required_array failure is reported: the "
        "generic reason.", "denied", schema=nullable_array_schema)
    add_one("all_items_in_nested", c("all_items_in", ["strings"], values=["a"]),
            {"strings": [["a"]]}, "A nested array where the items are strings: the "
                                  "projection refuses it.")
    add_one("forbid", c("forbid", ["count"], value=0), {"count": 0}, "A forbidden value.")
    add_one("email_in_domain", c("email_in_domain", ["to"], domains=["example.com"]),
            {"to": "alice@evil.com"}, "With a hint built from the first domain.")
    add_one("email_in_domain_subdomains", c("email_in_domain", ["to"],
                                            domains=["example.com"], include_subdomains=True),
            {"to": "alice@evilexample.com"}, "Subdomains allowed: \"(or a subdomain)\".")
    add_one("email_in_domain_items", c("email_in_domain", ["strings"],
                                       domains=["example.com"]),
            {"strings": ["a@example.com", "b@evil.com"]}, "The failing item is named.")
    add_one("email_in_domain_items_scalar", c("email_in_domain", ["strings"],
                                              domains=["example.com"]),
            {"strings": "a@example.com"}, "A scalar where an array is typed: the projection "
                                          "refuses it.")
    add_one("email_list_in_domain", c("email_list_in_domain", ["to"],
                                      domains=["example.com"]),
            {"to": "a@example.com; b@example.com"}, "Comma-separated list.")
    add_one("url_host_in", c("url_host_in", ["url"], hosts=["example.com"], ports=[8443]),
            {"url": "https://example.com/"}, "The hint names a URL the grammar accepts: with "
                                              "the port when no default port is listed.")
    add_one("url_host_in_default_scheme", c("url_host_in", ["url"], hosts=["example.com"],
                                            default_scheme="https"),
            {"url": "evil.com/example.com"}, "The requirement names the default scheme.")
    add_one("absent", c("absent", ["page"]), {"page": 3},
            "absent: the argument must be left out.")
    add_one("absent_object", c("absent", ["filter"]), {"filter": {"region": "eu"}},
            "absent on an object: its container condition fails; the same reason.")
    add_one("path_beneath", c("path_beneath", ["file"], root="/data"),
            {"file": "/etc/passwd"}, "Path beneath a root.")
    add_one("name_prefix", c("name_prefix", ["branch"], prefix="agent/"),
            {"branch": "main"}, "Name under a prefix.")
    add_one("max_length", c("max_length", ["text"], max=5), {"text": "ééé"},
            "Counted in UTF-8 bytes.")
    add_one("max_items", c("max_items", ["strings"], max=2), {"strings": ["a", "b", "c"]},
            "Too many items.")
    grant = get_grant([get_policy([c("at_most", ["count"], max=100, required=False)]),
                       get_policy(tool=OTHER_TOOL)])
    narrowed = with_blocks(grant, get_caveat([get_policy([c("at_most", ["count"], max=10)])]))
    add("from_attenuation_block", narrowed, {"count": 50}, "The block a check comes from: "
        "attenuation block N.", "denied")
    add("removed_tool", narrowed, {"text": "x"}, "A tool the caveat block does not name: "
        "its failed binding check names the tools left.", "denied", schema=OTHER_SCHEMA,
        tool=OTHER_TOOL)
    add("removed_tool_unknown", narrowed, {"text": "x"}, "A tool the token does not "
        "list is unknown to its holder (checked before the call, as gateways do).",
        "unknown_tool", schema=OTHER_SCHEMA, tool=OTHER_TOOL, operation="is_tool_listed")
    add("no_right", get_grant([get_policy()]), {"text": "x"}, "No right: the grant's binding "
        "check, which does not name the tool, fails without a message, and the reason says "
        "the token does not grant the tool.", "denied", schema=OTHER_SCHEMA, tool=OTHER_TOOL)
    add("other_audience", grant, {}, "Another endpoint: a token error (HTTP 401), as for "
        "expiry, so that the client gets a token for this endpoint.", "token_error",
        resource=OTHER_RESOURCE)
    add("newer_projection", with_blocks(grant, {"source": "check if mcp:projection($v), "
                                                          "$v >= 3;"}), {},
        "A block needing a newer projection.", "denied")
    add("outdated_compiler", {"grant_source": f'lw:compiler(2);\nright("{SERVER}", "{TOOL}");',
                              "blocks": []}, {}, "The authorizer's compiler check: from the "
        "server.", "denied")
    drifted = copy.deepcopy(SCHEMA)
    drifted["properties"]["count"]["type"] = "number"
    add("schema_drift", grant, {}, "The tool's schema changed.", "denied", schema=drifted)
    add("schema_drift_before_call", grant, {}, "Checked before the call: a tool hidden only "
        "by binding checks that name it is refused with the reason, not as unknown.", "denied",
        schema=drifted, operation="is_tool_listed")
    add("schema_drift_and_caveat", with_blocks(grant, get_caveat([get_policy(
        tool=OTHER_TOOL)])), {}, "Hidden by a caveat block as well: unknown, so the block's "
        "removal of the tool does not leak.", "unknown_tool", schema=drifted,
        operation="is_tool_listed")
    add("listed", grant, {}, "A listed tool.", "listed", operation="is_tool_listed")
    add("unrecognized_check", with_blocks(grant, {"source": 'check if mcp:arg(["count"], $v),'
                                                            " $v < 3;"}), {"count": 5},
        "An unrecognized check is quoted.", "denied")
    add("expired", grant, {}, "An expired token is a token error (HTTP 401), not a denied "
        "call.", "token_error", time=AFTER_EXPIRY)
    add("caveat_expired", with_blocks(grant, get_caveat([get_policy()], expires_at=NOW)), {},
        "A caveat block's expiry is the token's expiry too.", "token_error",
        time="2026-06-01T00:00:01Z")
    add("allowed", narrowed, {"count": 5}, "An allowed call.", "allowed")

    # the cost of a call, priced before any authorizer is built (section 7.5)
    email_grant = get_grant([get_policy([c("email_in_domain", ["strings"],
                                           domains=["example.com"])])])
    past_count = get_call_cost_item_count()
    item_cost = get_cost(1) + INPUT_BYTE_COST * len(COST_ITEM)
    add("call_past_cost_bound", email_grant, {"strings": [COST_ITEM] * past_count},
        f"{past_count} items under one email_in_domain check of {EMAIL_PATTERN_LENGTH} "
        f"pattern characters: {item_cost} each ({cv.PATTERN_BASE_COST} + "
        f"{cv.PATTERN_CHARACTER_COST} per character + {INPUT_BYTE_COST} per byte of "
        f"'{COST_ITEM}'), {item_cost * past_count} in all, past MAX_AUTHORIZATION_COST "
        f"({MAX_AUTHORIZATION_COST}): denied with cause cost before any check runs, though "
        f"every item matches and the item bound ({cv.DEFAULT_MAX_ITEMS}) would refuse it "
        "too.", "denied")
    over_count = cv.DEFAULT_MAX_ITEMS + 1
    add("call_past_item_bound", email_grant, {"strings": [COST_ITEM] * over_count},
        f"{over_count} items, one past the check's item bound, {item_cost * over_count} in "
        "all: within the cost bound, so the checks run and max_items refuses the call.",
        "denied")
    add("call_within_item_bound", email_grant,
        {"strings": [COST_ITEM] * cv.DEFAULT_MAX_ITEMS},
        f"The same call with {cv.DEFAULT_MAX_ITEMS} items, the check's item bound: allowed.",
        "allowed")
    add("several_reasons_capped", get_grant([get_policy([
        c("equals", ["text"], value=text), c("at_most", ["count"], max=1),
        c("one_of", ["status"], values=["open"]), c("max_length", ["branch"], max=1),
        c("path_beneath", ["file"], root="/data"),
        c("email_in_domain", ["to"], domains=["example.com"])])]),
        {"text": "x", "count": 2, "status": "closed", "branch": "abc", "file": "/etc",
         "to": "a@evil.com"},
        "One line per failed check, in the authorizer's order, joined within 300 "
        "characters; the rest counted.", "denied")
    return case_list


# ---------------------------------------------------------------- budget


def get_budget_case_list():
    """Return the cases of the budget step: the entries a call spends, and its outcome."""
    case_list = []
    c = get_constraint

    def total(path, max_value, **field_dict):
        return c("total_at_most", path, max=max_value, **field_dict)

    def calls(max_value):
        return {"type": "max_calls", "max": max_value}

    def add(name, token, arguments, notes, outcome, ledger=True, spent=None, schema=SCHEMA,
            tool=TOOL):
        call_input = {"server": SERVER, "tool": tool, "schema": schema, "arguments": arguments,
                      "time": NOW, "resource": RESOURCE, "ledger": ledger}
        if spent is not None:
            call_input["spent"] = spent
        case_list.append({"name": name, "notes": notes, "token": token, "input": call_input,
                          "expect": {"outcome": outcome}})

    def hand_written(*line_list):
        return {"grant_source": "\n".join(["lw:compiler(3);",
                                            f'right("{SERVER}", "{TOOL}");', *line_list]),
                "blocks": []}

    def declaration(path, limit, block=0, server=SERVER, tool=TOOL):
        return f'lw:budget({block}, "{server}", "{tool}", {path}, {limit});'

    amount = {"amount": 12.5}
    budget_500 = get_grant([get_policy([total(["amount"], "500")])])
    chain = with_blocks(budget_500, get_caveat([get_policy([total(["amount"], 300)])],
                                               expires_at="2026-07-01T00:00:00Z"))

    # entries
    add("without_ledger", budget_500, amount, "Without a ledger, a budgeted call is refused "
        "by the presence check.", "denied", ledger=False)
    add("total_number", budget_500, amount, "One entry: the key of the grant's block, the "
        "amount and the limit in millionths (a number argument), the grant's expiry.",
        "allowed")
    add("one_block_order", get_grant([get_policy([total(["amount"], "500"), calls(10)])]),
        amount, "Two entries of one block, in the order of their keys: calls before "
        "[\"amount\"].", "allowed")
    add("total_integer", get_grant([get_policy([total(["count"], 100)])]), {"count": 7},
        "On an integer argument, amounts are the integer itself.", "allowed")
    add("max_calls", get_grant([get_policy([calls(3)])]), {}, "A budget of calls: amount 1, "
        "the key's path the string calls.", "allowed")
    add("optional_absent", get_grant([get_policy([total(["amount"], 500, required=False)])]),
        {}, "An optional total counts an absent argument 0.", "allowed")
    add("required_absent", budget_500, {}, "A required total refuses a call without its "
        "argument, as a check.", "denied")
    add("negative_amount", budget_500, {"amount": -1}, "A negative amount would refill the "
        "budget: refused before the ledger, cause budget.", "denied")
    add("null_amount", get_grant([get_policy([total(["page"], 10)])]), {"page": None},
        "A null amount is refused as a check meeting null: cause evaluation_error.",
        "denied")
    add("no_expiry", get_grant([get_policy([total(["amount"], 500)])], expires_at=None),
        amount, "Without expiry in the grant, the entry has none: the deployment's retention "
        "applies.", "allowed")

    # chains
    add("chain", chain, amount, "A call spends against every budget of its chain, the "
        "grant's first: a holder's budget is keyed on its own block. Every entry expires "
        "with the grant, the holder's too: its own earlier expiry is not read.", "allowed")
    add("holder_without_expiry", with_blocks(budget_500, get_caveat([get_policy([calls(5)])])),
        amount, "A holder's block without expiry: its entry expires with the grant.",
        "allowed")
    add("later_expiry_not_counted", with_blocks(
        get_grant([get_policy()]), get_caveat([get_policy([total(["amount"], 300)])]),
        get_caveat([get_policy()], expires_at="2026-07-01T00:00:00Z")), amount,
        "A later block's expiry does not shorten an earlier block's entry: a sibling without "
        "it can still spend against the entry.", "allowed")
    add("grant_without_expiry_holder_expiry", with_blocks(
        get_grant([get_policy()], expires_at=None),
        get_caveat([get_policy([calls(5)])], expires_at="2026-07-01T00:00:00Z")), amount,
        "Entries expire with the grant only: a grant without expiry gives entries without "
        "one, whatever the holder's block says.", "allowed")
    add("holder_budget_other_tool", with_blocks(
        get_grant([get_policy([total(["amount"], 500)]), get_policy(tool=OTHER_TOOL)]),
        get_caveat([get_policy(), get_policy([calls(1)], tool=OTHER_TOOL)])), amount,
        "A holder's budget on another tool is no entry of this call.", "allowed")

    # the ledger's answer
    add("exhausted", budget_500, amount, "The ledger refuses when a total would pass its "
        "limit: the reason names the budget's block, limit, total and amount, in real "
        "units.", "denied", spent=[490000000])
    add("at_limit", budget_500, amount, "A total reaching its limit exactly is allowed.",
        "allowed", spent=[487500000])
    add("holder_exhausted", chain, amount, "The holder's budget is exhausted, the grant's "
        "is not: refused, naming block 1.", "denied", spent=[0, 295000000])
    add("holder_limit_above_grant", with_blocks(budget_500, get_caveat([get_policy([
        total(["amount"], 1000)])])), amount, "A holder's higher limit does not extend the "
        "grant's: both hold.", "denied", spent=[495000000, 0])
    add("first_exhausted_in_chain_order", chain, amount, "Of several exhausted budgets, the "
        "reason names the first in chain order.", "denied", spent=[495000000, 295000000])
    add("calls_exhausted", get_grant([get_policy([calls(3)])]), {}, "A budget of calls "
        "exhausted.", "denied", spent=[3])

    # declarations as written
    add("hand_written_duplicate", hand_written(
        declaration('["amount"]', 500000000), declaration('["amount"]', 300000000)), amount,
        "Two declarations of one block on one path are one entry, of the smallest limit.",
        "allowed")
    add("unreadable_path", hand_written(declaration('"amount"', 5)),
        amount, "A declaration of the called tool whose path is neither calls nor an array "
        "denies: a budget is never ignored.", "denied")
    add("unreadable_limit", hand_written(declaration('["amount"]', '"500"')), amount,
        "Likewise a limit that is no integer.", "denied")
    add("negative_limit", hand_written(declaration('"calls"', -1)), amount, "Likewise a "
        "limit below 0.", "denied")
    add("index_past_block_count", hand_written(declaration('"calls"', 5, block=1)), amount,
        "A declaration stating a block the token does not have denies; the reason cannot "
        "name its block.", "denied")
    add("string_index", hand_written(declaration('"calls"', 5, block='"0"')), amount,
        "Likewise a block index that is no integer.", "denied")
    add("four_terms", hand_written(f'lw:budget("{SERVER}", "{TOOL}", "calls", 5);'), amount,
        "A declaration of four terms (without its block) denies every call of the token: "
        "which tool it limits cannot be read.", "denied")
    add("six_terms", hand_written(
        f'lw:budget(0, "other.example.com", "{TOOL}", "calls", 5, 0);'), amount,
        "Likewise six terms, even naming another server.", "denied")
    add("other_server_declaration", hand_written(
        declaration('"calls"', 0, server="other.example.com")), amount,
        "A declaration of another server's tool is no entry of this call.", "allowed")
    add("looser_limit_for_earlier_block", with_blocks(
        get_grant([get_policy([calls(3)])]), {"source": declaration('"calls"', 100)}),
        amount, "A holder's block stating the grant's block and a looser limit: one entry, "
        "the grant's key and the smallest limit. A block naming another can only tighten.",
        "allowed")
    add("tighter_limit_for_earlier_block", with_blocks(
        get_grant([get_policy([calls(3)])]), {"source": declaration('"calls"', 1)}),
        amount, "A holder's block stating the grant's block and a tighter limit: the grant's "
        "count, with the holder's limit, for the tokens that carry the holder's block.",
        "denied", spent=[1])
    holder_declaration = with_blocks(get_grant([get_policy()]), {
        "source": declaration('"calls"', 1, block=1)})
    add("declaration_without_presence_check", holder_declaration, amount, "A declaration "
        "is an entry where a ledger is kept, with or without a presence check.", "allowed")
    add("declaration_without_presence_check_no_ledger", holder_declaration, amount,
        "Without a ledger, no entry: only the presence check refuses budgeted calls.",
        "allowed", ledger=False)

    # ECDSA signatures
    add("ecdsa_signed_block", ECDSA_SIGNED_TOKEN, amount, "A holder's budget in block 2, "
        "signed with a P-256 key (block 1 names a P-256 next key): its key holds block 2's "
        "signature in its low-s form, whichever form the token carries.", "allowed")
    add("ecdsa_signature_flipped", {**ECDSA_SIGNED_TOKEN, "flip_signature": True}, amount,
        "The same token, block 2's signature replaced by its other valid form (r, n - s), "
        "which anyone holding the token can write without a key: the entry has the key of "
        "the original's, so both copies count against one total.", "allowed")
    case_list[-1]["same_as"] = ("ecdsa_signed_block", "entries")
    return case_list


# ---------------------------------------------------------------- verification


def get_verification_case_list():
    """Return the cases of what a resource server reads from a token before any call."""
    case_list = []
    grant = get_grant([get_policy()])
    right = f'right("{SERVER}", "{TOOL}");'
    verified = "verified"
    outdated = rs.OUTDATED_COMPILER_TEXT
    expired = "token expired"

    def add(name, token, notes, operation, expect, **input_dict):
        case_list.append({"name": name, "notes": notes, "token": token, "expect": expect,
                          "input": {"operation": operation, **input_dict}})

    def add_verify(name, token, notes, reason, time=NOW, resource=RESOURCE, **input_dict):
        # reason None: malformed_or_untrusted, whose text is not the profile's
        if reason == verified:
            expect = {"outcome": "verified"}
        elif reason is None:
            expect = {"outcome": "token_error", "class": rs.MALFORMED_OR_UNTRUSTED}
        else:
            expect = {"outcome": "token_error", "reason": reason}
        add(name, token, notes, "verify_token", expect, time=time, resource=resource,
            **input_dict)

    def source(text, *block_text_list):
        return {"grant_source": text, "blocks": [{"source": block_text}
                                                 for block_text in block_text_list]}

    def unrecognized(index):
        return rs.UNRECOGNIZED_BLOCK_TEXT.replace("{block}", str(index))

    # the expression length, before the checks are read: a chain of k lazy
    # comparisons holds 5k - 2 operations, its closures and their bodies
    # included; parentheses add one each
    count = (rs.MAX_EXPRESSION_OPS + 2) // 5
    padding = rs.MAX_EXPRESSION_OPS - (5 * count - 2)
    chain = " || ".join(f"$a == {index}" for index in range(count))

    def long_check(paren_count):
        return (f'check if mcp:arg(["amount"], $a), {"(" * paren_count}{chain}'
                f'{")" * paren_count};')

    add_verify("expression_at_cap", with_blocks(grant, {"source": long_check(padding)}),
               f"An appended check whose expression holds MAX_EXPRESSION_OPS "
               f"({rs.MAX_EXPRESSION_OPS}) operations, each || counting with its closure and "
               "the closure's body: within the cap, then refused as a block that is not "
               "compiler output.", unrecognized(1))
    add_verify("expression_past_cap", with_blocks(grant, {"source": long_check(padding + 1)}),
               "One operation more (parentheses): a token error, before any check is "
               f"evaluated. Without the closures' bodies, it holds {2 * count + padding + 2} "
               "operations.", rs.TOO_COSTLY_TEXT)
    add_verify("expired_and_expression_past_cap",
               with_blocks(grant, {"source": long_check(padding + 1)}),
               "The expression length is checked before the expiry.", rs.TOO_COSTLY_TEXT,
               time=AFTER_EXPIRY)

    # rules, symbols and size, read with the token, before any authorizer
    rule = 'b($x) <- mcp:arg(["amount"], $x);'
    add_verify("rule_appended", with_blocks(grant, {"source": rule}),
               "A rule in an appended block: a token error, before any check is evaluated. "
               "The compiler writes no rule.", rs.TOO_COSTLY_TEXT)
    add_verify("expired_and_rule_appended", with_blocks(grant, {"source": rule}),
               "Rules are refused before the expiry is checked.", rs.TOO_COSTLY_TEXT,
               time=AFTER_EXPIRY)
    # hand-written blocks that would run long, refused before anything runs
    match = '"user@foo.com".matches("^[a-z0-9]+@(foo|bar|baz|qux)[.](com|org|net)$")'
    add_verify("pattern_bomb_appended",
               with_blocks(grant, {"source": f"check if {', '.join([match] * 20)};"}),
               "An appended check of 20 matches of one pattern on a literal, each "
               "compiling its pattern in one step of the evaluation: not compiler output, "
               "refused before any authorizer evaluates it.", unrecognized(1))
    join_facts = "".join(f"a({index});\n" for index in range(100))
    add_verify("join_bomb_appended",
               with_blocks(grant, {"source": f"{join_facts}check if a($x), a($y), a($z), "
                                             "$x < 0;"}),
               "An appended block of 100 facts and a check joining them three times, a "
               "million bindings: not compiler output, refused before any authorizer "
               "evaluates it.", unrecognized(1))
    fact_count = get_symbol_padding(grant)
    add_verify("symbols_at_cap", with_blocks(grant, {"source": string_facts(fact_count)}),
               f"An appended block of {fact_count} facts with distinct strings: with the "
               f"grant's, the token holds MAX_TOKEN_SYMBOLS ({rs.MAX_TOKEN_SYMBOLS}) "
               "symbols over its blocks: within the cap, then refused as a block that is not "
               "compiler output.", unrecognized(1))
    add_verify("symbols_past_cap", with_blocks(grant, {"source": string_facts(fact_count + 1)}),
               "One distinct string more: a token error, before any authorizer is built on "
               "the token.", rs.TOO_COSTLY_TEXT)
    # the block limit of the deployment, read before the signature
    caveat = get_caveat([get_policy()])
    add_verify("blocks_at_limit", with_blocks(grant, caveat, caveat, caveat),
               "A grant and three caveat blocks, for a resource server that accepts tokens of "
               "at most 4 blocks: verified.", verified, max_blocks=4)
    add_verify("blocks_past_limit", with_blocks(grant, caveat, caveat, caveat, caveat),
               "One caveat block more: 5 blocks, past the limit of 4. A token error, read "
               "before the signature is verified; each block is one more signature to "
               "verify, and any holder can append blocks.", rs.TOO_COSTLY_TEXT, max_blocks=4)
    add_verify("blocks_past_limit_unknown_key",
               {**with_blocks(grant, caveat, caveat, caveat, caveat), "other_key": True},
               "The same blocks signed with a key the resource server does not trust: still "
               "too_costly, not malformed_or_untrusted, since the block count is read before "
               "any signature.", rs.TOO_COSTLY_TEXT, max_blocks=4)
    long_string = "x" * compression.MAX_TOKEN_BYTES
    add_verify("plain_past_cap", with_blocks(grant, {"source": f'note("{long_string}");'}),
               f"A plain token past MAX_TOKEN_BYTES ({compression.MAX_TOKEN_BYTES} bytes "
               "serialized), by one fact holding a long string: malformed_or_untrusted, as a "
               "compressed one past the cap.", None)

    # verification: the compiler version and the expiry, as token errors
    add_verify("compiled_grant", grant, "A grant of the current compiler, before its expiry.",
               verified)
    add_verify("outdated_compiler", source(f"lw:compiler(2);\n{right}"),
               "An authority block naming only older compilers is a token error: the holder "
               "must get a new token.", outdated)
    add_verify("without_compiler", source(f'catalog("{SERVER}");'),
               "A token without lw:compiler passes verification (e.g. a catalog token); its "
               "calls and listings are denied by the authorizer's compiler check.", verified)
    add_verify("recent_among_versions", source(f"lw:compiler(2);\nlw:compiler(3);\n{right}"),
               "One version at or above the minimum is enough.", verified)
    # blocks that are not compiler output, refused whole (section 7.1, step 5)

    def grant_stating(text):
        return source(f"lw:compiler(3);\n{right}\n{text}")

    add_verify("ledger_fact_in_grant", grant_stating("lw:ledger(true);"),
               "An authority block stating lw:ledger, which would pass the presence check of "
               "every budget at an authorizer that keeps no ledger: a fact no issuer writes, "
               "so the block is not compiler output, a token error.", unrecognized(0))
    add_verify("ledger_rule_in_grant", grant_stating("lw:ledger(true) <- right($s, $t);"),
               "A rule deriving lw:ledger in the authority block: a rule, refused before the "
               "facts only the authorizer states are read.", rs.TOO_COSTLY_TEXT)
    add_verify("ledger_fact_appended", with_blocks(grant, {"source": "lw:ledger(true);"}),
               "In an appended block, lw:ledger would only weaken that block's own checks; "
               "the block is not compiler output all the same: a token error naming block 1.",
               unrecognized(1))
    schema_hash = "hex:" + "00" * 16
    for name, fact, predicate, effect in [
        ("server", 'mcp:server("other");', "mcp:server",
         "a check of an appended block on the called server"),
        ("tool", 'mcp:tool("other");', "mcp:tool",
         "the compiled constraint checks of an appended block, which pass on another tool"),
        ("time", "time(2026-01-01T00:00:00Z);", "time", "the expiry check of an appended block"),
        ("projection", "mcp:projection(2);", "mcp:projection",
         "the projection check of every block at an authorizer of an older projection"),
        ("schema", f'mcp:schema("{SERVER}", "{TOOL}", {schema_hash});', "mcp:schema",
         "the schema binding of an appended block"),
        ("resource", f'mcp:resource("{OTHER_RESOURCE}");', "mcp:resource",
         "the audience check of an appended block"),
        ("arg", 'mcp:arg(["amount"], 1);', "mcp:arg", "a bound of an appended block"),
        ("arg_container", 'mcp:arg_container(["filter"], "object");', "mcp:arg_container",
         "a check of an appended block on the arguments' shape"),
        ("listing", "mcp:listing(true);", "mcp:listing",
         "the compiled constraint checks of an appended block, which pass at a listing"),
    ]:
        add_verify(f"{name}_fact_in_grant", grant_stating(fact),
                   f"Only the authorizer states {predicate}: stated by the authority block, "
                   f"visible to every block, it would pass {effect}. Not a fact an issuer "
                   "writes: a token error, as for lw:ledger.", unrecognized(0))

    add_verify("listing_rule_in_grant",
               grant_stating(f'mcp:listing(true) <- mcp:tool("{TOOL}");'),
               "A rule deriving mcp:listing on calls of one tool: a rule, refused before the "
               "facts only the authorizer states are read.", rs.TOO_COSTLY_TEXT)
    add_verify("line_break_in_grant_string", grant_stating('note("a\\nmcp:tool(\\"x\\")");'),
               "A string holding a line break could render as two statements: a block whose "
               "symbols hold a line break or a quote is not compiler output, whatever its "
               "text (the compiler refuses both in strings).", unrecognized(0))
    add_verify("quote_in_grant_string", source(f'lw:compiler(3);\nright("{SERVER}\\", '
                                               f'\\"{TOOL}");'),
               "right of one string holding quotes renders as the right of two, since Biscuit "
               "renders strings unescaped: refused by its symbols, before its text is read.",
               unrecognized(0))
    add_verify("hand_written_check_appended", with_blocks(grant, {"source": "check if true;"}),
               "A check no compiler writes, in an appended block: a token error naming the "
               "block, though it costs nothing. Holders attenuate with a compiler.",
               unrecognized(1))
    add_verify("pattern_outside_grammars", with_blocks(grant, {
        "source": 'check if mcp:arg(["recipient"], $v), $v.matches("\\\\w{500}");'}),
               "A pattern no grammar of section 5.5 writes, seven bytes that take about 100 "
               "ms to compile: not compiler output, refused before any authorizer runs it.",
               unrecognized(1))
    add_verify("budgeted_grant", get_grant([get_policy([{"type": "max_calls", "max": 3}])]),
               "A budgeted grant holds check if lw:ledger(true): a check, not a fact or a "
               "rule's head, so the token verifies.", verified)
    add_verify("appended_outdated_compiler", with_blocks(grant, {"source": "lw:compiler(2);"}),
               "lw:compiler is read from the authority block only: an appended one is not "
               "compiler output, and the token is refused for it, not as outdated.",
               unrecognized(1))
    add_verify("appended_compiler_does_not_renew", source(f"lw:compiler(2);\n{right}",
                                                          "lw:compiler(3);"),
               "An appended lw:compiler(3) does not renew an outdated token.", outdated)
    add_verify("expired", grant, "After the expiry of the grant: a token error, not a "
               "denial.", expired, time=AFTER_EXPIRY)
    add_verify("at_expiry", grant, "At the expiry instant: the check is inclusive.", verified,
               time=EXPIRES_AT)
    add_verify("caveat_expired", with_blocks(get_grant([get_policy()], expires_at=None),
                                             get_caveat([get_policy()], expires_at=NOW)),
               "An appended block may shorten the lifetime: its expiry is a token error too.",
               expired, time=AFTER_EXPIRY)
    add_verify("expiry_other_shape", with_blocks(grant, {
        "source": "check if time($t), $t < 2026-01-01T00:00:00Z;"}),
        "A time check in another shape (strict comparison) that fails is not an expiry: "
        "the token is refused as holding a block that is not compiler output.",
        unrecognized(1))
    expiry_check = get_grant_statement_list()[-2]
    add_verify("expired_and_outdated", source(f"lw:compiler(2);\n{right}\n{expiry_check};"),
               "Expiry is checked before the compiler version.", expired, time=AFTER_EXPIRY)

    # the audience, as a token error
    other_audience = "token is for another server"
    audience_check = get_grant_statement_list()[-1]
    add_verify("same_audience", grant, "The grant's audience check names the endpoint: "
               "verified.", verified)
    add_verify("other_audience", grant, "The grant is bound to another endpoint: a token "
               "error (HTTP 401), so that the client gets a token for this one.",
               other_audience, resource=OTHER_RESOURCE)
    add_verify("appended_other_audience", with_blocks(grant, {
        "source": f'check if mcp:resource("{OTHER_RESOURCE}");'}),
        "An audience check of the same shape in an appended block counts too: a holder can "
        "bind a delegated token to fewer endpoints, and only gets their own token refused.",
        other_audience)
    add_verify("audience_other_shape", with_blocks(grant, {
        "source": f'check if mcp:resource($u), $u == "{OTHER_RESOURCE}";'}),
        "A check on mcp:resource in another shape that fails is not an audience check: "
        "the token is refused as holding a block that is not compiler output.",
        unrecognized(1))
    add_verify("expired_and_other_audience", grant, "Expiry is checked before the audience.",
               expired, time=AFTER_EXPIRY, resource=OTHER_RESOURCE)
    add_verify("other_audience_and_outdated",
               source(f"lw:compiler(2);\n{right}\n{audience_check};"),
               "The audience is checked before the compiler version.", other_audience,
               resource=OTHER_RESOURCE)

    # the compressed form (section 6.7), as the token's text
    def add_compressed(name, token, compressed, notes, outcome):
        expect = {"outcome": outcome}
        if outcome == malformed:
            expect["class"] = rs.MALFORMED_OR_UNTRUSTED
        input_dict = {"compressed": compressed, "operation": "verify_token", "time": NOW,
                      "resource": RESOURCE}
        case = {"name": name, "notes": notes, "expect": expect, "input": input_dict}
        if token is not None:
            case["token"] = token
        case_list.append(case)

    malformed = "token_error"
    add_compressed("compressed_grant", grant, {"kind": "compressed"},
                   "The grant of compiled_grant in compressed form verifies as its plain form "
                   "(`token`).", verified)
    add_compressed("compressed_appended_block", with_blocks(grant, get_caveat([get_policy()])),
                   {"kind": "compressed"},
                   "A token with an appended caveat block, compressed after the append, "
                   "verifies.", verified)
    add_compressed("compressed_without_dictionary", grant, {"kind": "no_dictionary"},
                   "A stream compressed without the dictionary never refers to it, so it "
                   "decompresses to the same bytes and verifies: which matches a compressor "
                   "looks for is not normative.", verified)
    add_compressed("compressed_other_dictionary", grant, {"kind": "other_dictionary"},
                   "A stream compressed with another dictionary (the bytes of dictionary 2 "
                   "reversed) decompresses to other bytes, or not at all: malformed_or_untrusted, "
                   "never a token that verifies falsely.", malformed)
    add_compressed("compressed_corrupt", grant, {"kind": "corrupt"},
                   "The stream's first block has the reserved block type (BTYPE 11): the "
                   "stream does not decompress, malformed_or_untrusted.", malformed)
    add_compressed("compressed_truncated", grant, {"kind": "truncated"},
                   "The stream without its last 8 bytes does not end: malformed_or_untrusted.",
                   malformed)
    add_compressed("compressed_unknown_version", grant, {"kind": "unknown_version"},
                   "The prefix names version 3 of the compressed form, which this profile does "
                   "not define: malformed_or_untrusted, whatever follows.", malformed)
    add_compressed("compressed_past_cap", None, {"kind": "past_cap"},
                   f"A stream of {compression.MAX_TOKEN_BYTES + 1} zero bytes, one past "
                   "MAX_TOKEN_BYTES: a reader stops at the cap, malformed_or_untrusted. No "
                   "`token`: the bytes are not one.", malformed)

    # catalog facts count from the authority block only
    for name, token, server, allowed, notes in [
        ("catalog_granted", source(f'catalog("{SERVER}");'), SERVER, True,
         "catalog(server) in the authority block: the holder may list every tool."),
        ("catalog_other_server", source(f'catalog("{SERVER}");'), "elsewhere", False,
         "Only for the server it names."),
        ("catalog_absent", grant, SERVER, False, "A grant without catalog."),
        ("catalog_appended", with_blocks(grant, {"source": f'catalog("{SERVER}");'}), SERVER,
         False, "catalog in an appended block counts for nothing."),
    ]:
        add(name, token, notes, "has_catalog_access", {"allowed": allowed}, server=server)
    for name, token, allowed, notes in [
        ("catalog_index_granted", source("catalog_index(true);"), True,
         "catalog_index(true) in the authority block lets the holder list the servers."),
        ("catalog_index_false", source("catalog_index(false);"), False,
         "false grants nothing."),
        ("catalog_index_string", source('catalog_index("true");'), False,
         "Only the boolean true counts, not the string."),
        ("catalog_index_appended", with_blocks(grant, {"source": "catalog_index(true);"}),
         False, "catalog_index in an appended block counts for nothing."),
    ]:
        add(name, token, notes, "has_catalog_index_access", {"allowed": allowed})

    # the user of the authority block
    for name, token, user, notes in [
        ("user_compiled", get_grant([get_policy()], user="alice@example.com"),
         "alice@example.com", "The user(...) fact the compiler writes."),
        ("user_absent", source(right), None, "No user fact: none."),
        ("user_two", source(f'user("alice");\nuser("bob");\n{right}'), None,
         "Two users: none (not exactly one)."),
        ("user_not_string", source(f"user(5);\n{right}"), None,
         "A user that is not a string: none."),
        ("user_appended_ignored", with_blocks(grant, {"source": 'user("mallory");'}), "alice",
         "An appended user fact neither replaces nor adds to the authority block's."),
        ("user_appended_only", source(right, 'user("mallory");'), None,
         "An appended user fact alone gives no user."),
    ]:
        add(name, token, notes, "get_user", {"user": user})
    return case_list


# ---------------------------------------------------------------- machinery


# ---------------------------------------------------------------- audit

AUDIT_TIME = "2026-06-01T00:00:00.123456Z"
GATEWAY_EMITTER = {"kind": "gateway", "name": "https://mcp.example.com"}
SERVER_EMITTER = {"kind": "server", "name": RESOURCE}
ISSUER_EMITTER = {"kind": "issuer", "name": "https://issuer.example.com"}
HARNESS_EMITTER = {"kind": "harness", "name": "planner"}
ISSUER_KEY_ID = 7


def get_audit_case_list():
    """Return the cases of the audit events built for issuances, blocks, listings and calls."""
    case_list = []
    at_most_10 = get_policy([get_constraint("at_most", ["count"], max=10)])
    grant = get_grant([get_policy([get_constraint("at_most", ["count"], max=100)])])
    free_grant = get_grant([get_policy()])
    two_tool_grant = get_grant([get_policy(), get_policy(tool=OTHER_TOOL)])

    def add(name, notes, operation, emitter, token=None, expect=None, hash_of=None,
            **input_dict):
        case = {"name": name, "notes": notes, "audit_expect": expect or {},
                "input": {"operation": operation, "emitter": emitter, "time": AUDIT_TIME,
                          "issuer_key_id": ISSUER_KEY_ID, **input_dict}}
        if token is not None:
            case["token"] = token
        if hash_of is not None:
            case["hash_of"] = hash_of
        case_list.append(case)

    def add_call(name, notes, token, arguments=None, expect=None, tool=TOOL, schema=SCHEMA,
                 emitter=GATEWAY_EMITTER, audit_arguments=False, arguments_text=None,
                 hash_of=None, ledger=False, spent=None):
        input_dict = {"server": SERVER, "tool": tool, "schema": schema, "resource": RESOURCE,
                      "audit_arguments": audit_arguments}
        if ledger:
            input_dict["ledger"] = True
        if spent is not None:
            input_dict["spent"] = spent
        if arguments_text is not None:
            input_dict["arguments_text"] = arguments_text
        else:
            input_dict["arguments"] = arguments
        add(name, notes, "call", emitter, token, expect, hash_of, **input_dict)

    # call_decided: decisions and causes
    add_call("call_allowed", "An allowed call: the call's server, tool, endpoint and the hash "
             "of its arguments, decision allow, nothing else.", grant, {"count": 5},
             {"decision": "allow"}, hash_of='{"count":5}')
    add_call("call_denied_by_caveat", "A call a caveat block refuses: cause checks, the reason "
             "the agent got, and each failed check with its origin, type, path and own "
             "message.", with_blocks(grant, get_caveat([at_most_10])), {"count": 50},
             {"decision": "deny", "cause": "checks"})
    add_call("call_denied_by_two_blocks", "Two failed checks, one per block, in the order "
             "Biscuit reports them; the reason joins their messages.",
             with_blocks(get_grant([get_policy([get_constraint("at_most", ["count"], max=20)])]),
                         get_caveat([at_most_10])), {"count": 50}, {"cause": "checks"})
    budget = get_grant([get_policy([get_constraint("total_at_most", ["amount"], max=500)])])
    add_call("call_budget_without_ledger", "A budgeted tool at an emitter without ledger: "
             "cause checks, the failed presence check of type ledger.", budget, {"amount": 5},
             {"cause": "checks"})
    add_call("call_budget_allowed", "With a ledger that spends the call's budgets: allowed, "
             "as any call.", budget, {"amount": 5}, {"decision": "allow"}, ledger=True,
             hash_of='{"amount":5}')
    add_call("call_budget_exhausted", "The ledger refuses: cause budget, the reason naming "
             "the budget, no failed check.", budget, {"amount": 5}, {"cause": "budget"},
             ledger=True, spent=[496000000])
    add_call("call_budget_negative", "A negative budgeted argument, refused before the "
             "ledger: cause budget.", budget, {"amount": -5}, {"cause": "budget"}, ledger=True)
    add_call("call_ecdsa_signed_block", "A token whose block 2 is signed with a P-256 key: "
             "one revocation id per block, Biscuit's alternate id of the ECDSA signature "
             "left out.", ECDSA_SIGNED_TOKEN, {"amount": 5}, {"decision": "allow"},
             hash_of='{"amount":5}', ledger=True)
    add_call("call_unrecognized_check", "A failed check no compiled shape matches: type "
             "other, no path; its message quotes it.",
             with_blocks(grant, {"source": 'check if mcp:arg(["count"], $v), $v < 3 '
                                           'or mcp:listing(true);'}),
             {"count": 5}, {"cause": "checks"})
    add_call("forged_failed_check", "A failed check whose string literal reads as an "
             "expired authorizer check: one failed check, of block 1, type other, and the "
             "call denied with its reason, not a token error.",
             with_blocks(grant, {"source": FORGED_CHECK}),
             {"count": 5}, {"decision": "deny", "cause": "checks"})
    add_call("limit_text_in_check", "A failed check whose string literal is the text "
             "Biscuit gives a limit: cause checks, not limit.",
             with_blocks(grant, {"source": 'check if mcp:tool("Reached Datalog execution '
                                           'limits") or mcp:listing(true);'}),
             {"count": 5}, {"decision": "deny", "cause": "checks"})
    add_call("call_required_array", "A required array missing from the call: type "
             "required_array, with its path.", get_grant([get_policy([get_constraint(
                 "email_in_domain", ["strings"], domains=["example.com"])])]), {},
             {"cause": "checks"})
    add_call("call_schema_changed", "The tool's schema changed since the token was "
             "compiled (count became a number): cause schema_changed, the failed schema "
             "bindings, and the reason telling to get a new token.",
             with_blocks(grant, get_caveat([at_most_10])), {"count": 5},
             {"cause": "schema_changed"},
             schema={**SCHEMA, "properties": {**SCHEMA["properties"],
                                              "count": {"type": "number"}}})
    add_call("call_unknown_tool_not_granted", "A tool the token does not grant: cause "
             "unknown_tool, no reason (the agent is answered as for an unknown tool), no "
             "failed check.", grant, {}, {"cause": "unknown_tool", "failed_checks": []},
             tool=OTHER_TOOL, schema=OTHER_SCHEMA)
    add_call("call_unknown_tool_removed", "A granted tool a caveat block removes: "
             "unknown_tool for the agent, the failed check of the listing question kept for "
             "the operator.", with_blocks(get_grant([get_policy(), get_policy(tool=OTHER_TOOL)]),
                                          get_caveat([get_policy()])), {},
             {"cause": "unknown_tool"}, tool=OTHER_TOOL, schema=OTHER_SCHEMA)
    add_call("call_unknown_tool_not_on_server", "A tool the server does not have (no "
             "schema): unknown_tool.", grant, {}, {"cause": "unknown_tool"}, tool="missing",
             schema=None)
    add_call("call_unprojectable", "An unprojectable argument: cause unprojectable, with the "
             "code and path of the value reported, and its fixed reason.", grant,
             {"count": "5"}, {"cause": "unprojectable", "code": "wrong_type"})
    add_call("call_evaluation_error", "A check meets a value it cannot compare (null against "
             "a bound): cause evaluation_error, no failed check.",
             get_grant([get_policy([get_constraint("at_most", ["page"], max=50,
                                                   required=False)])]), {"page": None},
             {"cause": "evaluation_error", "failed_checks": []})
    add_call("call_past_cost_bound", "A call whose items cost more than "
             "MAX_AUTHORIZATION_COST under the token's pattern checks: cause cost, no failed "
             "check, priced before any check runs.",
             get_grant([get_policy([get_constraint("email_in_domain", ["strings"],
                                                   domains=["example.com"])])]),
             {"strings": [COST_ITEM] * get_call_cost_item_count()},
             {"cause": "cost", "failed_checks": []})
    add_call("call_arguments_copied", "The operator opted in for this server: the arguments "
             "are copied next to their hash.", grant, {"count": 5, "text": "hello"},
             {"decision": "allow"}, audit_arguments=True, emitter=SERVER_EMITTER)

    # call_decided: arguments_hash, RFC 8785
    add_call("hash_empty_arguments", "No arguments: the hash of {}.", free_grant, {},
             {"decision": "allow"}, hash_of="{}")
    add_call("hash_member_order", "Members sorted by name, whatever their order in the "
             "request.", free_grant, arguments_text='{"text": "a", "count": 1}',
             hash_of='{"count":1,"text":"a"}')
    add_call("hash_member_order_utf16", "Names compared by UTF-16 code units: U+1F600 (a "
             "surrogate pair, D83D DE00) sorts before U+FFFF, unlike in code point order.",
             free_grant, arguments_text='{"\\uffff": 1, "\\ud83d\\ude00": 2}',
             hash_of='{"\U0001f600":2,"￿":1}')
    add_call("hash_strings", "Strings as JSON.stringify writes them: non-ASCII as is, "
             "control characters escaped, U+2028 and DEL as is.", free_grant,
             arguments_text='{"text": "\\u00e9\\n\\u0001\\u2028\\u007f\\"\\\\/"}',
             hash_of='{"text":"é\\n\\u0001 \u007f\\"\\\\/"}')
    add_call("hash_numbers", "Numbers by their binary64 value, as ECMAScript writes it: 1.0 "
             "as 1, 1e2 as 100, -0 as 0, 1e21 with an exponent, 0.0000001 as 1e-7.",
             free_grant,
             arguments_text='{"amount": 1.0, "count": 1e2, "page": -0, "numbers": [1e21, '
                            '0.0000001, 0.000001, 123.456]}',
             hash_of='{"amount":1,"count":100,"numbers":[1e+21,1e-7,0.000001,123.456],'
                     '"page":0}')
    add_call("hash_integer_beyond_binary64", "An integer beyond 2^53 is hashed as the "
             "binary64 nearest to it (9007199254740993 as 9007199254740992); the call itself "
             "is out_of_range.", free_grant, arguments_text='{"count": 9007199254740993}',
             hash_of='{"count":9007199254740992}',
             expect={"cause": "unprojectable", "code": "out_of_range"})
    add_call("hash_number_beyond_binary64", "A number beyond binary64 (1e400) cannot be "
             "written by RFC 8785: the hash is null; the call is out_of_range.", free_grant,
             arguments_text='{"amount": 1e400}',
             expect={"cause": "unprojectable", "code": "out_of_range",
                     "call": {"server": SERVER, "tool": TOOL, "resource": RESOURCE,
                              "arguments_hash": None}})
    add_call("hash_nested", "Objects and arrays at any depth, members sorted in each object.",
             free_grant,
             arguments_text='{"filter": {"region": "eu", "limit": 2}, "strings": ["b", "a"]}',
             hash_of='{"filter":{"limit":2,"region":"eu"},"strings":["b","a"]}')

    # listing_served
    add("listing_served", "The tools a listing shows, in the server's order: a caveat block "
        "removed one.", "listing", GATEWAY_EMITTER,
        with_blocks(two_tool_grant, get_caveat([get_policy()])), {"tools": [TOOL]},
        server=SERVER, resource=RESOURCE,
        tools=[{"name": OTHER_TOOL, "schema": OTHER_SCHEMA}, {"name": TOOL, "schema": SCHEMA}])
    add("listing_catalog", "A catalog token lists every tool: catalog true; its token has no "
        "user.", "listing", GATEWAY_EMITTER,
        {"grant_source": f'catalog("{SERVER}");', "blocks": []}, {"catalog": True},
        server=SERVER, resource=RESOURCE,
        tools=[{"name": TOOL, "schema": SCHEMA}, {"name": OTHER_TOOL, "schema": OTHER_SCHEMA}])
    add("listing_empty", "A listing that shows nothing is still served: tools empty.",
        "listing", SERVER_EMITTER, grant, {"tools": []}, server=SERVER, resource=RESOURCE,
        tools=[{"name": TOOL, "schema": {**SCHEMA, "properties": {
            **SCHEMA["properties"], "count": {"type": "number"}}}}])

    # token_rejected
    def add_verify(name, notes, token, expect, time=AUDIT_TIME, resource=RESOURCE, server=SERVER,
                   trusted_servers=(SERVER,), **input_dict):
        add(name, notes, "verify", GATEWAY_EMITTER, token, expect, server=server,
            resource=resource, trusted_servers=list(trusted_servers), **input_dict)
        case_list[-1]["input"]["time"] = time

    add_verify("rejected_malformed", "A token that does not decode: malformed_or_untrusted, "
               "no token member (nothing about it is verified).", None,
               {"class": "malformed_or_untrusted"}, raw_token="not-a-token")
    add_verify("rejected_untrusted_issuer", "A verified token whose issuer is not trusted for "
               "the called server.", grant, {"class": "untrusted_issuer"},
               trusted_servers=["elsewhere"])
    add_verify("rejected_expired", "An expired token: its revocation ids and user are known.",
               grant, {"class": "expired"}, time=AFTER_EXPIRY)
    add_verify("rejected_other_audience", "A token bound to another endpoint.", grant,
               {"class": "other_audience"}, resource=OTHER_RESOURCE)
    add_verify("rejected_outdated_compiler", "A token of an outdated compiler.",
               {"grant_source": f'lw:compiler(2);\nright("{SERVER}", "{TOOL}");',
                "blocks": []}, {"class": "outdated_compiler"})
    caveat = get_caveat([get_policy()])
    add_verify("rejected_too_many_blocks", "A token of 3 blocks at a gateway that accepts at "
               "most 2: too_costly, no token member, since the block count is read before the "
               "signature is verified.", with_blocks(grant, caveat, caveat),
               {"class": "too_costly"}, max_blocks=2)
    add_verify("verified_no_event", "A token that verifies emits no event.", grant, {},
               no_event=True)

    # request_rejected
    def add_request(name, notes, params_text, expect, method="tools/call"):
        request = ('{"jsonrpc": "2.0", "id": 1, "method": "' + method + '", "params": '
                   + params_text + '}')
        add(name, notes, "request", GATEWAY_EMITTER, grant, expect, server=SERVER,
            resource=RESOURCE, request=request)

    add_request("request_duplicate_argument", "Two members of the same name in the "
                "arguments: duplicate_name; the body could not be read, so no method.",
                '{"name": "tool", "arguments": {"count": 1, "count": 500}}',
                {"class": "duplicate_name", "method": None})
    add_request("request_duplicate_tool_name", "Two tool names: duplicate_name.",
                '{"name": "tool", "name": "other", "arguments": {}}',
                {"class": "duplicate_name"})
    add_request("request_surrogate_value", "A lone surrogate in a value: surrogate.",
                '{"name": "tool", "arguments": {"text": "\\ud800"}}', {"class": "surrogate"})
    add_request("request_surrogate_tool_name", "A lone surrogate in the tool name: "
                "surrogate.", '{"name": "to\\udc00ol", "arguments": {}}',
                {"class": "surrogate"})
    add_request("request_surrogate_distinct_names", "Two names holding different lone "
                "surrogates are two names, although a reader replacing lone surrogates with "
                "U+FFFD reads them alike: surrogate, not duplicate_name.",
                '{"name": "tool", "arguments": {"\\ud800": 1, "\\udbff": 2}}',
                {"class": "surrogate", "method": None})
    add_request("request_too_deep", "A body nested deeper than MAX_DEPTH: too_deep; the body "
                "could not be read, so no method.",
                '{"name": "tool", "arguments": {"deep": ' + "[" * 62 + "]" * 62 + '}}',
                {"class": "too_deep", "method": None})
    add_request("request_arguments_null", "arguments null: invalid_params, the method "
                "known.", '{"name": "tool", "arguments": null}',
                {"class": "invalid_params", "method": "tools/call"})
    add_request("request_arguments_array", "arguments an array: invalid_params.",
                '{"name": "tool", "arguments": [1]}', {"class": "invalid_params"})
    add_request("request_name_not_string", "A tool name that is not a string: "
                "invalid_params.", '{"name": 7, "arguments": {}}', {"class": "invalid_params"})
    add_request("request_valid", "A request that reads: no request_rejected (it goes on "
                "to a decision).", '{"name": "tool", "arguments": {"count": 1}}', {})
    case_list[-1]["input"]["no_event"] = True

    # token_issued
    add("issued", "A token issued for a client: the grant's tools, the policies of the "
        "issuer's caveat block in their JSON form (defaults written), the expiry in UTC.",
        "issue", ISSUER_EMITTER, with_blocks(two_tool_grant, get_caveat([at_most_10])),
        {"client": "inspector"}, client="inspector", server=SERVER, resource=RESOURCE,
        tools=[TOOL, OTHER_TOOL], policies=[at_most_10],
        expires_at="2026-12-01T02:00:00.900+02:00")
    add("issued_catalog", "A catalog token: no client, no resource, no tools or policies, "
        "catalog true.", "issue", ISSUER_EMITTER,
        {"grant_source": f'catalog("{SERVER}");\ncheck if time($t), $t <= 2026-06-01T00:05:00Z;',
         "blocks": []}, {"catalog": True}, client=None, server=SERVER, resource=None,
        tools=[], policies=[], expires_at="2026-06-01T00:05:00Z", catalog=True)
    add("issued_catalog_index", "A token listing the issuer's servers: no server, "
        "catalog_index true.", "issue", ISSUER_EMITTER,
        {"grant_source": "catalog_index(true);\ncheck if time($t), $t <= 2026-06-01T00:05:00Z;",
         "blocks": []}, {"catalog_index": True}, client=None, server=None, resource=None,
        tools=[], policies=[], expires_at="2026-06-01T00:05:00Z", catalog_index=True)

    # block_appended
    add("appended", "A caveat block appended by a harness for a sub-agent: block 1 of the "
        "child token, whose revocation ids start with the parent's.", "append",
        HARNESS_EMITTER, with_blocks(grant, get_caveat([at_most_10])), {"block": 1},
        policies=[at_most_10], agent="reader")
    add("appended_with_expiry", "A second appended block, with its own expiry; no agent "
        "named.", "append", HARNESS_EMITTER,
        with_blocks(grant, get_caveat([get_policy()]),
                    get_caveat([at_most_10], expires_at="2026-06-01T01:00:00Z")),
        {"block": 2, "agent": None, "expires_at": "2026-06-01T01:00:00Z"},
        policies=[at_most_10], expires_at="2026-06-01T01:00:00Z")
    return case_list


def parse_time(text):
    """Return an RFC 3339 string as a datetime (aware when it has an offset)."""
    return datetime.fromisoformat(text)


def get_schema_dict(schema_list):
    """Return `(server, tool) -> schema` from the `schemas` list of an input."""
    return {(entry["server"], entry["tool"]): entry["schema"] for entry in schema_list}


def build_grant_builder(grant):
    """Return the BiscuitBuilder of a grant spec: compiled block, then the audience check."""
    builder = cv.compile_grant_block(
        json_form.tool_policy_list_from_json(grant["policies"]),
        get_schema_dict(grant["schemas"]),
        expires_at=parse_time(grant["expires_at"]) if grant.get("expires_at") else None,
        user=grant.get("user"))
    if grant.get("resource") is not None:
        builder.add_check(cv.get_resource_check(grant["resource"]))
    return builder


def build_caveat_block(caveat, block_index):
    """Return the BlockBuilder of a caveat spec, compiled for its index in its token."""
    return cv.compile_caveat_block(
        json_form.tool_policy_list_from_json(caveat["policies"]),
        get_schema_dict(caveat["schemas"]),
        expires_at=parse_time(caveat["expires_at"]) if caveat.get("expires_at") else None,
        block_index=block_index)


def build_token(spec):
    """Return a new token built from a token spec.

    The spec is a grant compiled from policies (`grant`), or a hand-written
    authority block (`grant_source`), then caveat blocks compiled from
    policies (`caveat`) or hand-written (`source`); signed with the test key,
    or with a new key with `other_key`.
    """
    private_key = PRIVATE_KEY
    if spec.get("other_key"):
        private_key = PrivateKey.from_bytes(secrets.token_bytes(32), Algorithm.Ed25519)
    if "grant_source" in spec:
        token = BiscuitBuilder(spec["grant_source"]).build(private_key)
    else:
        token = build_grant_builder(spec["grant"]).build(private_key)
    for block in spec["blocks"]:
        if "source" in block:
            builder = BlockBuilder(block["source"])
        else:
            builder = build_caveat_block(block["caveat"], token.block_count())
        if block.get("next_key") == "secp256r1":
            next_key = PrivateKey.from_bytes(secrets.token_bytes(32), Algorithm.Secp256r1)
            token = token.append_with_key(builder, next_key)
        else:
            token = token.append(builder)
    return token


def read_varint(data, offset):
    """Return the protobuf varint at `offset` and the offset past it."""
    value = shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            return value, offset


def write_varint(value):
    data = bytearray()
    while value >= 0x80:
        data.append(value & 0x7F | 0x80)
        value >>= 7
    data.append(value)
    return bytes(data)


def read_field_list(data):
    """Return the fields of a protobuf message: (number, wire type, value bytes).

    Only the wire types of Biscuit's messages: varints, kept as written, and
    length-delimited fields.
    """
    field_list = []
    offset = 0
    while offset < len(data):
        key, offset = read_varint(data, offset)
        number, wire_type = key >> 3, key & 7
        if wire_type == 0:
            start = offset
            _, offset = read_varint(data, offset)
            field_list.append((number, wire_type, data[start:offset]))
        elif wire_type == 2:
            length, offset = read_varint(data, offset)
            field_list.append((number, wire_type, data[offset:offset + length]))
            offset += length
        else:
            raise ValueError(f"wire type {wire_type}")

    return field_list


def write_field_list(field_list):
    data = bytearray()
    for number, wire_type, value in field_list:
        data += write_varint(number << 3 | wire_type)
        if wire_type == 2:
            data += write_varint(len(value))
        data += value

    return bytes(data)


def get_der_integer(value):
    data = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if data[0] & 0x80:
        data = b"\0" + data
    return b"\x02" + bytes([len(data)]) + data


def flip_signature(signature):
    """Return the other valid form `(r, n - s)` of a P-256 signature in DER."""
    if signature[0] != 0x30 or signature[1] != len(signature) - 2 or signature[2] != 0x02:
        raise ValueError("not a DER signature")
    r_length = signature[3]
    r_data = signature[2:4 + r_length]
    s = int.from_bytes(signature[6 + r_length:], "big")
    body = r_data + get_der_integer(P256_ORDER - s)
    return b"\x30" + bytes([len(body)]) + body


def flip_last_signature(token_b64):
    """Return the token with its last block's P-256 signature in the other form.

    Biscuit's protobuf form: the authority block is field 2 of the token,
    the other blocks field 3; the signature is field 3 of a block.
    """
    data = base64.urlsafe_b64decode(token_b64 + "=" * (-len(token_b64) % 4))
    field_list = read_field_list(data)
    index = max(index for index, (number, _, _) in enumerate(field_list) if number in (2, 3))
    number, wire_type, block_data = field_list[index]
    block_field_list = [(block_number, block_wire_type,
                         flip_signature(value) if block_number == 3 else value)
                        for block_number, block_wire_type, value in read_field_list(block_data)]
    field_list[index] = (number, wire_type, write_field_list(block_field_list))
    flipped = load_token(base64.urlsafe_b64encode(write_field_list(field_list)).decode())
    if flipped.revocation_ids[-1] == load_token(token_b64).revocation_ids[-1]:
        raise AssertionError("the flipped signature is the original")
    return flipped.to_base64()


def string_facts(count):
    """Return a block source of `count` facts `s("…")`, each with a distinct string."""
    return "".join(f's("{index:x}");\n' for index in range(count))


def get_symbol_padding(token_spec):
    """Return how many facts of `string_facts`, appended to a token spec, make
    its symbols reach `rs.MAX_TOKEN_SYMBOLS` over its blocks.

    Found by bisection on `rs.verify_token`, which counts them before it
    refuses the block of facts as not compiler output; the binding does not
    expose a block's symbols.
    """
    issuer = get_vector_issuer()

    def is_verified(count):
        token = build_token(with_blocks(token_spec, {"source": string_facts(count)}))
        try:
            rs.verify_token(token.to_base64(), {None: issuer}, resource_uri=RESOURCE,
                            now=parse_time(NOW))
        except rs.TokenError as error:
            return error.rejection_class != rs.TOO_COSTLY
        return True

    low, high = 0, rs.MAX_TOKEN_SYMBOLS
    while low < high:
        middle = (low + high + 1) // 2
        if is_verified(middle):
            low = middle
        else:
            high = middle - 1
    return low


def get_block_source_list(token):
    return [token.block_source(index) for index in range(token.block_count())]


class TokenStore:
    """Tokens of the cases: kept from the existing files when their blocks are unchanged.

    When the file of a case already holds a token whose blocks render the
    same text (`input.blocks`, every block's `block_source`) and that the
    test key signed, that token is kept.
    """

    def __init__(self):
        self.token_by_spec = {}

    def get(self, spec, old_input):
        """Return (token base64, block sources) for a spec."""
        if spec.get("flip_signature"):
            base_spec = {key: value for key, value in spec.items() if key != "flip_signature"}
            token_b64, source_list = self.get(base_spec, None)
            return flip_last_signature(token_b64), source_list

        key = json.dumps(spec, sort_keys=True)
        source_list = get_block_source_list(build_token(spec))
        old_token = (old_input or {}).get("token")
        if (old_token is not None and old_input.get("blocks") == source_list
                and is_signed_by_key(old_token) != bool(spec.get("other_key"))):
            self.token_by_spec.setdefault(key, old_token)
            check_recognized(spec, old_token)
            return old_token, source_list
        if key not in self.token_by_spec:
            self.token_by_spec[key] = build_token(spec).to_base64()
        check_recognized(spec, self.token_by_spec[key])
        return self.token_by_spec[key], source_list


def check_recognized(spec, token_b64):
    """Raise when a token built by the compilers alone is refused as not compiler output.

    Every block of a spec without `grant_source` or `source` is compiled, so
    verification must recognize it, in every family.
    """
    if "grant_source" in spec or any("source" in block for block in spec["blocks"]):
        return
    try:
        rs.verify_token(token_b64, {None: get_vector_issuer()}, now=parse_time(NOW))
    except rs.TokenError as error:
        if error.rejection_class == rs.UNRECOGNIZED_LW_BLOCK:
            raise AssertionError(f"compiled token unrecognized: {error}") from None


def load_token(token_b64):
    return Biscuit.from_base64(token_b64, PUBLIC_KEY)


def is_signed_by_key(token_b64):
    try:
        load_token(token_b64)
    except BiscuitValidationError:
        return False

    return True


def get_resource_fact(resource):
    return Fact("mcp:resource({uri})", {"uri": resource})


def deflate(data, dictionary):
    """Return the raw DEFLATE stream of data, with a dictionary or (None) without."""
    if dictionary is None:
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    else:
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=dictionary)
    return compressor.compress(data) + compressor.flush()


def encode_compressed(stream, version=compression.VERSION):
    return (f"leastward-deflate-{version}."
            + base64.urlsafe_b64encode(stream).rstrip(b"=").decode("ascii"))


def build_compressed_token(spec, token_b64, old_input):
    """Return the `compressed_token` of a compressed spec.

    By kind: the token compressed by `compression.compress_token`'s format
    (`compressed`), without the dictionary, with another one (the
    dictionary reversed), with a corrupt first block, cut short, under an
    unknown version, or a stream of zeros one byte past `MAX_TOKEN_BYTES`.
    A compressed form already in the file is kept while it has the prefix
    its kind writes (the current version, the next one for the unknown
    version) and the token is unchanged (and, for the plain compressed
    kind, while it still decompresses to the token).
    """
    kind = spec["kind"]
    version = compression.VERSION + 1 if kind == "unknown_version" else compression.VERSION
    old_text = (old_input or {}).get("compressed_token")
    if (old_text is not None and old_text.startswith(f"leastward-deflate-{version}.")
            and old_input.get("token") == token_b64
            and (kind != "compressed"
                 or compression.decompress_token(old_text) == load_token(token_b64).to_bytes())):
        return old_text

    dictionary = compression.get_dictionary(compression.VERSION)
    if kind == "past_cap":
        return encode_compressed(deflate(bytes(compression.MAX_TOKEN_BYTES + 1), dictionary))
    data = load_token(token_b64).to_bytes()
    if kind == "no_dictionary":
        return encode_compressed(deflate(data, None))
    if kind == "other_dictionary":
        return encode_compressed(deflate(data, bytes(reversed(dictionary))))

    stream = deflate(data, dictionary)
    if kind == "corrupt":
        # the first block's BTYPE (bits 1 and 2) set to 11, which is reserved
        stream = bytes([stream[0] | 0x06]) + stream[1:]
    elif kind == "truncated":
        stream = stream[:-8]
    return encode_compressed(stream, version)


def compute_normalization(case_input, case):
    """Return the normalized schema, the argument summary and the schema hash.

    `ts.normalize_schema`, `ts.get_argument_summary`, `ts.get_schema_hash`
    (in lower-case hex); only the hash for the expansion budget case (its
    summary has over a thousand entries); for an edit case, both hashes and
    whether they are equal.
    """
    schema = case_input["schema"]
    if "edited_schema" in case_input:
        schema_hash = ts.get_schema_hash(schema)
        edited_hash = ts.get_schema_hash(case_input["edited_schema"])
        return {"schema_hash": schema_hash.hex(), "edited_schema_hash": edited_hash.hex(),
                "same_hash": schema_hash == edited_hash}
    if case.get("hash_only"):
        return {"schema_hash": ts.get_schema_hash(schema).hex()}
    if case.get("summary_only"):
        return {"summary": ts.get_argument_summary(schema),
                "schema_hash": ts.get_schema_hash(schema).hex()}
    return {"normalized": ts.normalize_schema(schema),
            "summary": ts.get_argument_summary(schema),
            "schema_hash": ts.get_schema_hash(schema).hex()}


def compute_projection(case_input, _):
    """Return the facts of a call, or the refusal of its projection.

    The facts (`ts.get_fact_list`), rendered, sorted (order is not
    normative), or `error: "unprojectable"`, the `code` of the refusal
    (`ts.PROJECTION_ERROR_CODE_LIST`) and the `path` of the value reported.
    A case whose input is the raw text of a `tools/call` request
    (`request`: duplicate member names, `1e400` and escaped surrogates do
    not survive a parsed value) is read with `ts.parse_request_body` and
    `ts.read_call_params` first, and gives `error: "invalid_request"` when
    the request is refused.
    """
    try:
        if "request" in case_input:
            body = ts.parse_request_body(case_input["request"])
            tool, arguments = ts.read_call_params(body["params"])
        else:
            tool, arguments = case_input["tool"], case_input["arguments"]
        fact_list = ts.get_fact_list(case_input["server"], tool, arguments,
                                     case_input["schema"], now=parse_time(case_input["time"]))
    except ts.InvalidRequestError:
        return {"error": "invalid_request"}
    except ts.ProjectionError as error:
        return {"error": "unprojectable", "code": error.code, "path": error.path}
    return {"facts": sorted(str(fact) for fact in fact_list)}


def compute_compilation(case_input, _):
    """Return `block_source` of the compiled block and what it reads back as.

    A grant block as the authority block, a caveat block appended to a
    token with an empty authority block, compiled for its index (1);
    `recognized` is what each of its statements reads back as in that block
    (as for decompilation).
    """
    if case_input["block"] == "grant":
        token = build_grant_builder(case_input).build(PRIVATE_KEY)
        index = 0
    else:
        token = BiscuitBuilder().build(PRIVATE_KEY).append(build_caveat_block(case_input, 1))
        index = 1
    schema_dict = get_schema_dict(case_input["schemas"])
    recognized_list = [get_recognized_json(dc.recognize_check(statement, schema_dict, index))
                       for statement in ts.get_block_statement_list(token)[index]]
    return {"block_source": token.block_source(index), "recognized": recognized_list}


def compute_rejection(case_input, case):
    """Return the stage that refuses a policy and the class of the refusal.

    Stages: `policy` (the JSON form and the constraints' own parameter
    checks), `resource` (the audience check), `compile` (compiling against
    the schemas). The class is the `code` of its `errors.PolicyError`
    (`errors.CODE_LIST`); a refusal of another class, or another message
    than the case expects, fails the generation. A caveat block is compiled
    for its index (1), or for none when `block_index` is `null`.
    """
    stage = "policy"
    try:
        policy_list = json_form.tool_policy_list_from_json(case_input["policies"])
        stage = "resource"
        if case_input.get("resource") is not None:
            cv.get_resource_check(case_input["resource"])
        stage = "compile"
        schema_dict = get_schema_dict(case_input["schemas"])
        expires_at = parse_time(case_input["expires_at"]) if "expires_at" in case_input \
            else None
        if case_input["block"] == "grant":
            cv.compile_grant_block(policy_list, schema_dict, expires_at=expires_at,
                                   user=case_input.get("user"))
        else:
            cv.compile_caveat_block(policy_list, schema_dict, expires_at=expires_at,
                                    block_index=case_input.get("block_index", 1))
    except er.PolicyError as error:
        if case["message"] not in str(error) or error.code != case["class"]:
            raise AssertionError(f"{case['name']}: refused for another reason: "
                                 f"{error.code}: {error}") from None
        return {"stage": stage, "class": error.code}
    raise AssertionError(f"{case['name']}: not refused")


def get_ledger_fact():
    """Return the fact of an authorizer that keeps a budget ledger."""
    return Fact("lw:ledger(true)")


def compute_authorization(case_input, _):
    """Return `allow` or `deny`, with the failed checks, sorted.

    Each failed check is its block index or `authorizer`, and its source.
    A denied call also has what `rs.authorize_call` tells its caller:
    `reason` (the text of `CallDeniedError`) or `token_error` (an expired
    token). With `ledger`, the authorizer states `lw:ledger(true)`.
    """
    token = load_token(case_input["token"])
    fact_list = [get_resource_fact(case_input["resource"])]
    if case_input.get("ledger"):
        fact_list.append(get_ledger_fact())
    argument_dict = {"extra_fact_list": fact_list, "now": parse_time(case_input["time"])}
    try:
        if case_input.get("listing"):
            ts.authorize_listing(token, case_input["server"], case_input["tool"],
                                 case_input["schema"], **argument_dict)
        else:
            ts.authorize_call(token, case_input["server"], case_input["tool"],
                              case_input["arguments"], case_input["schema"], **argument_dict)
    except AuthorizationError as error:
        failed_list = [{"origin": origin, "check": source}
                       for origin, source in ts.get_failed_check_detail_list(
                           error, token, ts.get_authorizer_check_list())]
        failed_list.sort(key=lambda failed: (str(failed["origin"]), failed["check"]))
        return {"decision": "deny", "failed_checks": failed_list,
                **get_call_refusal(case_input)}
    if not case_input.get("listing") and get_call_refusal(case_input):
        raise AssertionError(f"allowed by ts.authorize_call, refused by rs: {case_input!r}")
    return {"decision": "allow", "failed_checks": []}


def get_call_refusal(case_input):
    """Return what a resource server says of a call: `reason` or `token_error`, or {}.

    Empty for a listing (a hidden tool has no reason) and an allowed call.
    """
    if case_input.get("listing"):
        return {}
    try:
        rs.authorize_call(load_token(case_input["token"]), case_input["server"],
                          case_input["tool"], case_input["arguments"], case_input["schema"],
                          case_input["resource"], now=parse_time(case_input["time"]),
                          has_ledger=case_input.get("ledger", False))
    except rs.CallDeniedError as error:
        return {"reason": str(error)}
    except rs.TokenError as error:
        return {"token_error": str(error)}
    return {}


def get_recognized_json(recognized):
    """Return what recognize_check read, as JSON (fields that are set only)."""
    if recognized is None:
        return None
    result = {"kind": recognized.kind}
    if recognized.server is not None:
        result["server"] = recognized.server
        result["tool"] = recognized.tool
    if recognized.path is not None:
        result["path"] = recognized.path
    if recognized.constraint is not None:
        result["constraint"] = json_form.constraint_to_json(recognized.constraint)
    if recognized.binding_list is not None:
        result["bindings"] = [[server, tool, schema_hash.hex()]
                              for server, tool, schema_hash in recognized.binding_list]
    return result


def compute_decompilation(case_input, _):
    """Return what `decompiler.recognize_check` reads in one check, or None.

    The constraint in its JSON form, or `null`, for checks no compilation
    case holds; for a `statements` case, `ts.get_block_statement_list` of a
    token.
    """
    if "token" in case_input:
        return {"statements": ts.get_block_statement_list(load_token(case_input["token"]))}
    recognized = dc.recognize_check(case_input["check"], get_schema_dict(case_input["schemas"]),
                                    case_input.get("block_index", 0))
    return {"recognized": get_recognized_json(recognized)}


def compute_listing(case_input, _):
    """Return the tools a token lists, as the listing shows them.

    The tools of `rs.get_listed_tool_set`, as `listing.annotate_tool_list`
    shows them.
    """
    token = load_token(case_input["token"])
    schema_dict = {tool["name"]: tool["inputSchema"] for tool in case_input["tools"]}
    listed_set = rs.get_listed_tool_set(token, case_input["server"], schema_dict,
                                        case_input["resource"],
                                        now=parse_time(case_input["time"]))
    tool_list = [tool for tool in case_input["tools"] if tool["name"] in listed_set]
    option_dict = {key: case_input[key] for key in ("description", "keywords",
                                                    "description_max_length")
                   if key in case_input}
    return {"tools": listing.annotate_tool_list(token, case_input["server"], tool_list,
                                                **option_dict)}


def compute_refusal(case_input, _):
    """Return the outcome of a call and its reason text.

    The outcome of `rs.authorize_call` (or `rs.is_tool_listed`).
    """
    token = load_token(case_input["token"])
    argument_list = [token, case_input["server"], case_input["tool"]]
    now = parse_time(case_input["time"])
    try:
        if case_input["operation"] == "is_tool_listed":
            listed = rs.is_tool_listed(*argument_list, case_input["schema"],
                                       case_input["resource"], now=now)
            return {"outcome": "listed" if listed else "unknown_tool"}
        rs.authorize_call(*argument_list, case_input["arguments"], case_input["schema"],
                          case_input["resource"], now=now)
    except rs.CallDeniedError as error:
        return {"outcome": "denied", "reason": str(error)}
    except rs.TokenError as error:
        return {"outcome": "token_error", "reason": str(error)}
    return {"outcome": "allowed"}


def get_exhausted(entry_list, spent_list):
    """Return `(entry, spent)` of the first entry a ledger at `spent_list` refuses, or None.

    The ledger of the vectors: totals before the call, one per entry in chain order (0 when
    the list is shorter); it adds every amount, or none when a total would pass its limit.
    """
    spent_list = list(spent_list or [])
    for index, entry in enumerate(entry_list):
        spent = spent_list[index] if index < len(spent_list) else 0
        if spent + entry.amount > entry.limit:
            return entry, spent
    return None


def get_entry_json(entry):
    """Return a budget entry as the vectors write it."""
    expires_at = None if entry.expires_at is None else \
        entry.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"block": entry.block, "key": entry.key, "amount": entry.amount,
            "limit": entry.limit, "expires_at": expires_at}


def decide_with_ledger(token, case_input, now):
    """Return the decision on a call by a resource server with the vectors' ledger."""
    decision = rs.decide_call(token, case_input["server"], case_input["tool"],
                              case_input["arguments"], case_input["schema"],
                              case_input["resource"], now=now,
                              has_ledger=case_input.get("ledger", False))
    exhausted = get_exhausted(decision.budget_entry_list, case_input.get("spent"))
    if decision.is_allowed and exhausted is not None:
        return decision, rs.CallDecision.from_denial(rs.get_budget_denial(*exhausted))
    return decision, decision


def compute_budget(case_input, _):
    """Return the final decision on a call with a ledger at the case's totals.

    `rs.decide_call` with `has_ledger` as `ledger`, then a ledger whose
    totals before the call are `spent` (`get_exhausted`,
    `rs.get_budget_denial`): `outcome`, `cause` and `reason` of the final
    decision, and the `entries` of a call the core allowed.
    """
    token = load_token(case_input["token"])
    decision, final = decide_with_ledger(token, case_input, parse_time(case_input["time"]))
    expected = {"outcome": "allowed" if final.is_allowed else "denied"}
    if not final.is_allowed:
        expected["cause"] = final.cause
        expected["reason"] = final.reason
    if decision.is_allowed:
        expected["entries"] = [get_entry_json(entry) for entry in decision.budget_entry_list]
    return expected


def get_vector_issuer():
    """Return the issuer the vectors trust: the test key, for any server, with catalog facts.

    Which key is trusted for which server is deployment configuration, not
    profile: verification runs without a server, so the trust check is
    skipped. Tokens carry no root key id (None).
    """
    return rs.TrustedIssuer("vectors", None, PUBLIC_KEY, frozenset(), catalog=True)


def compute_verification(case_input, _):
    """Return the outcome of a verification `operation`.

    `rs.verify_token` at `time` for the endpoint `resource`, with the block
    limit `max_blocks` when the case gives one (`verified`, or
    `token_error` with its `class` and, except for
    `malformed_or_untrusted`, whose text is not the profile's, its text),
    of `compressed_token` when the case has one, else of `token`;
    `rs.has_catalog_access` or `rs.has_catalog_index_access` (`allowed`),
    or `rs.get_user` (`user`). The issuer is `get_vector_issuer`.
    """
    issuer = get_vector_issuer()
    operation = case_input["operation"]
    if operation == "verify_token":
        text = case_input.get("compressed_token", case_input.get("token"))
        try:
            rs.verify_token(text, {None: issuer}, resource_uri=case_input["resource"],
                            now=parse_time(case_input["time"]),
                            max_blocks=case_input.get("max_blocks"))
        except rs.TokenError as error:
            # the text of a token that does not decode is not the profile's
            if error.rejection_class == rs.MALFORMED_OR_UNTRUSTED:
                return {"outcome": "token_error", "class": error.rejection_class}
            return {"outcome": "token_error", "class": error.rejection_class,
                    "reason": str(error)}
        return {"outcome": "verified"}

    token = load_token(case_input["token"])
    if operation == "has_catalog_access":
        return {"allowed": rs.has_catalog_access(token, issuer, case_input["server"])}
    if operation == "has_catalog_index_access":
        return {"allowed": rs.has_catalog_index_access(token, issuer)}
    return {"user": rs.get_user(token)}


def compute_audit(case_input, case):
    """Return `event`, the audit event of an `operation` at `time`.

    Built by `leastward.audit.build_*`, by an `emitter`, with
    `issuer_key_id`. Operations: `call` (`rs.decide_call` and, with
    `ledger`, the ledger of the budget family, then `call_decided`;
    arguments as JSON, or as raw text, `arguments_text`, for numbers a
    parsed value cannot hold), `listing` (`listing_served` of the tools a
    token lists, in input order, every tool for a catalog token), `verify`
    (`rs.verify_token` with an issuer trusted for `trusted_servers`, and
    `max_blocks` when given:
    `token_rejected`, or no event, `null`), `request` (a raw request,
    `request`, read by `ts.parse_request_body` and, for `tools/call`,
    `ts.read_call_params`: `request_rejected` with the code of their
    `ts.InvalidRequestError`, or `null`), `issue` (`token_issued` of a
    stored token) and `append` (`block_appended` of a stored child token).
    `audit_expect` (not written) is the part of the event the case is
    meant to show, and `hash_of` (not written) the canonical text whose
    SHA-256 the arguments hash must be.
    """
    emitter_dict = audit.get_emitter_dict(case_input["emitter"]["kind"],
                                          case_input["emitter"]["name"])
    now = parse_time(case_input["time"])
    key_id = case_input["issuer_key_id"]
    operation = case_input["operation"]
    event = None
    if operation == "verify":
        issuer = rs.TrustedIssuer("vectors", key_id, PUBLIC_KEY,
                                  frozenset(case_input["trusted_servers"]))
        try:
            rs.verify_token(case_input.get("raw_token", case_input.get("token")),
                            {None: issuer}, case_input["server"], case_input["resource"], now,
                            max_blocks=case_input.get("max_blocks"))
        except rs.TokenError as error:
            event = audit.build_token_rejected(
                emitter_dict, now, error.rejection_class, case_input["server"],
                case_input["resource"], error.token,
                None if error.issuer is None else error.issuer.root_key_id)
    elif operation == "call":
        token = load_token(case_input["token"])
        arguments = (ts.parse_request_body(case_input["arguments_text"])
                     if "arguments_text" in case_input else case_input["arguments"])
        _, decision = decide_with_ledger(token, {**case_input, "arguments": arguments}, now)
        event = audit.build_call_decided(emitter_dict, now, token, key_id, case_input["server"],
                                         case_input["tool"], case_input["resource"], arguments,
                                         decision, case_input["audit_arguments"])
    elif operation == "request":
        token = load_token(case_input["token"])
        event = get_request_rejected(emitter_dict, now, token, key_id, case_input)
    elif operation == "listing":
        token = load_token(case_input["token"])
        server = case_input["server"]
        schema_by_name = {tool["name"]: tool["schema"] for tool in case_input["tools"]}
        is_catalog = rs.has_catalog_access(token, get_vector_issuer(), server)
        listed_set = (set(schema_by_name) if is_catalog else
                      rs.get_listed_tool_set(token, server, schema_by_name,
                                             case_input["resource"], now=now))
        event = audit.build_listing_served(
            emitter_dict, now, token, key_id, server, case_input["resource"],
            [tool["name"] for tool in case_input["tools"] if tool["name"] in listed_set],
            catalog=is_catalog)
    elif operation == "issue":
        event = audit.build_token_issued(
            emitter_dict, now, load_token(case_input["token"]), key_id, case_input["client"],
            case_input["server"], case_input["resource"], case_input["tools"],
            json_form.tool_policy_list_from_json(case_input["policies"]),
            parse_time(case_input["expires_at"]), catalog=case_input.get("catalog", False),
            catalog_index=case_input.get("catalog_index", False))
    else:
        expires_at = case_input.get("expires_at")
        event = audit.build_block_appended(
            emitter_dict, now, load_token(case_input["token"]), key_id,
            json_form.tool_policy_list_from_json(case_input["policies"]),
            agent=case_input.get("agent"),
            expires_at=parse_time(expires_at) if expires_at else None)

    name = case["name"]
    if case_input.get("no_event"):
        if event is not None:
            raise AssertionError(f"audit/{name}: an event was emitted")
    elif event is None:
        raise AssertionError(f"audit/{name}: no event")
    for key, value in case.get("audit_expect", {}).items():
        if event.get(key) != value:
            raise AssertionError(f"audit/{name}: {key} is {event.get(key)!r}, "
                                 f"expected {value!r}")
    if "hash_of" in case:
        digest = hashlib.sha256(case["hash_of"].encode("utf-8")).hexdigest()
        if event["call"]["arguments_hash"] != digest:
            raise AssertionError(f"audit/{name}: the hash is not that of {case['hash_of']}")
    return {"event": event}


def get_request_rejected(emitter_dict, now, token, key_id, case_input):
    """Return the request_rejected event of a raw request, or None when it reads."""
    method = None
    try:
        body = ts.parse_request_body(case_input["request"])
        method = body["method"]
        if method == "tools/call":
            ts.read_call_params(body["params"])
    except ts.InvalidRequestError as error:
        return audit.build_request_rejected(emitter_dict, now, token, key_id, error.code,
                                            case_input["server"], case_input["resource"],
                                            method)
    return None


CASE_LIST_BY_FAMILY = {
    "normalization": get_normalization_case_list,
    "projection": get_projection_case_list,
    "compilation": get_compilation_case_list,
    "authorization": get_authorization_case_list,
    "decompilation": get_decompilation_case_list,
    "listing": get_listing_case_list,
    "refusal": get_refusal_case_list,
    "budget": get_budget_case_list,
    "verification": get_verification_case_list,
    "rejection": get_rejection_case_list,
    "audit": get_audit_case_list,
}
COMPUTE_BY_FAMILY = {
    "normalization": compute_normalization,
    "projection": compute_projection,
    "compilation": compute_compilation,
    "authorization": compute_authorization,
    "decompilation": compute_decompilation,
    "listing": compute_listing,
    "refusal": compute_refusal,
    "budget": compute_budget,
    "verification": compute_verification,
    "rejection": compute_rejection,
    "audit": compute_audit,
}


def to_text(value):
    """Return the text of a vector file: indented JSON, non-ASCII as is.

    A lone UTF-16 surrogate (in a case that must be refused) is not
    Unicode text: it is written as its `\\uXXXX` escape, which JSON
    parsers read back as that surrogate.
    """
    text = json.dumps(value, indent=2, ensure_ascii=False)
    return re.sub("[\ud800-\udfff]", lambda match: f"\\u{ord(match.group()):04x}", text) + "\n"


def get_key_text():
    return to_text({
        "algorithm": "ed25519",
        "private_key": PRIVATE_KEY.to_bytes().hex(),
        "public_key": PUBLIC_KEY.to_bytes().hex(),
        "notes": "Test key pair of the vectors, derived from SHA-256 of the text "
                 f"\"{KEY_SEED_TEXT}\". Public: never trust it outside tests.",
    })


def generate_file_text_by_path():
    """Return the text of every vector file, by path."""
    text_by_path = {VECTOR_DIR / "keys.json": get_key_text()}
    token_store = TokenStore()
    for family in FAMILY_LIST:
        name_set = set()
        expected_by_name = {}
        for case in CASE_LIST_BY_FAMILY[family]():
            name = case["name"]
            if name in name_set:
                raise AssertionError(f"{family}/{name}: duplicate case name")
            name_set.add(name)
            path = VECTOR_DIR / family / f"{name}.json"
            old_input = json.loads(path.read_text(encoding="utf-8"))["input"] if path.exists() else None

            case_input = dict(case["input"])
            compressed_spec = case_input.pop("compressed", None)
            if "token" in case:
                token_b64, source_list = token_store.get(case["token"], old_input)
                case_input = {"token": token_b64, "blocks": source_list, **case_input}
            if compressed_spec is not None:
                compressed_token = build_compressed_token(compressed_spec,
                                                          case_input.get("token"), old_input)
                head_dict = {key: case_input.pop(key) for key in ("token", "blocks")
                             if key in case_input}
                case_input = {**head_dict, "compressed_token": compressed_token, **case_input}
            expected = COMPUTE_BY_FAMILY[family](case_input, case)
            for key, value in case.get("expect", {}).items():
                if expected.get(key) != value:
                    raise AssertionError(f"{family}/{name}: {key} is {expected.get(key)!r}, "
                                         f"expected {value!r}")
            if "same_as" in case:
                other_name, key = case["same_as"]
                if expected.get(key) != expected_by_name[other_name].get(key):
                    raise AssertionError(f"{family}/{name}: {key} is not that of {other_name}")
            expected_by_name[name] = expected

            text_by_path[path] = to_text({"name": name, "input": case_input,
                                          "expected": expected, "notes": case["notes"]})
    return text_by_path


def read_case_dict_at(ref):
    """Return `{(family, name): case}` of the vector files at a git ref."""
    listing_text = subprocess.run(
        ["git", "-C", str(REPOSITORY_DIR), "ls-tree", "-r", "--name-only", ref, "--",
         str(VECTOR_DIR.relative_to(REPOSITORY_DIR))],
        capture_output=True, text=True, check=True).stdout
    path_list = [path for path in listing_text.splitlines()
                 if path.endswith(".json") and Path(path).parent.name in FAMILY_LIST]
    batch = subprocess.run(
        ["git", "-C", str(REPOSITORY_DIR), "cat-file", "--batch"],
        input="".join(f"{ref}:{path}\n" for path in path_list).encode(),
        capture_output=True, check=True).stdout

    case_dict = {}
    position = 0
    for path in path_list:
        header_end = batch.index(b"\n", position)
        size = int(batch[position:header_end].split()[2])
        content = batch[header_end + 1:header_end + 1 + size]
        position = header_end + 1 + size + 1
        case_dict[(Path(path).parent.name, Path(path).stem)] = json.loads(content)
    return case_dict


def read_case_dict():
    """Return `{(family, name): case}` of the vector files in the working tree."""
    return {(family, path.stem): json.loads(path.read_text(encoding="utf-8"))
            for family in FAMILY_LIST for path in sorted((VECTOR_DIR / family).glob("*.json"))}


def remove_paths(value, path_list):
    """Return a copy of value without the fields at path_list (`[]`: every item)."""
    value = copy.deepcopy(value)
    for path in path_list:
        _remove_path(value, list(path))
    return value


def _remove_path(value, path):
    if not path:
        return
    step, rest = path[0], path[1:]
    if step == "[]":
        for item in value if isinstance(value, list) else []:
            _remove_path(item, rest)
    elif isinstance(value, dict) and step in value:
        if rest:
            _remove_path(value[step], rest)
        else:
            del value[step]


def get_change_list(old, new, path=""):
    """Return `(path, old, new)` per changed leaf of two JSON values.

    Lists of the same length are compared item by item; others give one
    entry, the items removed and the items added (as JSON text).
    """
    if old == new:
        return []
    if isinstance(old, dict) and isinstance(new, dict):
        change_list = []
        for key in sorted(old.keys() | new.keys()):
            change_list += get_change_list(old.get(key), new.get(key), f"{path}.{key}")
        return change_list
    if isinstance(old, list) and isinstance(new, list):
        if len(old) == len(new):
            change_list = []
            for index, (old_item, new_item) in enumerate(zip(old, new, strict=True)):
                change_list += get_change_list(old_item, new_item, f"{path}[{index}]")
            return change_list
        old_text_list = [json.dumps(item, ensure_ascii=False) for item in old]
        new_text_list = [json.dumps(item, ensure_ascii=False) for item in new]
        return [(path, [text for text in old_text_list if text not in new_text_list],
                 [text for text in new_text_list if text not in old_text_list])]
    return [(path, old, new)]


def strip_input(case):
    """Return a case's input without its tokens and block text."""
    return {key: value for key, value in case.get("input", {}).items()
            if key not in MECHANICAL_INPUT_KEY_LIST}


def shorten(value):
    """Return a value as JSON, cut to COMPARE_VALUE_LENGTH characters."""
    if value is None:
        return "absent"
    # items removed or added, already JSON text
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        text = "[" + ", ".join(value) + "]"
    else:
        text = json.dumps(value, ensure_ascii=False)
    if len(text) > COMPARE_VALUE_LENGTH:
        return text[:COMPARE_VALUE_LENGTH - 3] + "..."
    return text


def compare_vectors(ref):
    """Return the Markdown summary of the vector changes since ref (`--compare`).

    Compares the vector files with those at a git ref (read with `git
    cat-file`, no checkout), for pull request descriptions; writes nothing
    and ignores the case list. Cases are matched by family and name; a
    removed and an added case of one family with the same `input`, its
    tokens and block text aside (`MECHANICAL_INPUT_KEY_LIST`), are a
    rename. A changed `expected` is split in two kinds:

    - mechanical: the fields of `MECHANICAL_PATH_DICT`, which follow the
      compiled text and the tokens (`block_source`, `statements`, the
      failed check texts of authorization, the audit events' revocation
      ids, block text and `emitter.profile`); only counted;
    - meaning: any other field, the ones readers and authorizers act on
      (decisions, reasons, outcomes, listings, recognised checks, facts,
      hashes); each changed case is listed with its changed leaves, old
      and new (lists of the same length item by item, others by the items
      removed and added), up to `COMPARE_CASE_LIMIT` per family.

    A changed `input` alone (a new token, new block text) is counted.
    """
    old_dict = read_case_dict_at(ref)
    new_dict = read_case_dict()
    line_list = [f"Vectors: {len(old_dict)} cases at `{ref}`, {len(new_dict)} now.", "",
                 ("| Family | Cases | Added | Removed | Renamed | Input only | "
                  "Mechanical only | Meaning |"),
                 "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    rename_list, added_list, removed_list, meaning_list = [], [], [], []
    for family in FAMILY_LIST:
        old_name_set = {name for name_family, name in old_dict if name_family == family}
        new_name_set = {name for name_family, name in new_dict if name_family == family}
        added_set = new_name_set - old_name_set
        removed_set = old_name_set - new_name_set
        family_rename_list = []
        for old_name in sorted(removed_set):
            old_input = strip_input(old_dict[(family, old_name)])
            match = next((name for name in sorted(added_set)
                          if strip_input(new_dict[(family, name)]) == old_input), None)
            if match is not None:
                family_rename_list.append((old_name, match))
                added_set.discard(match)
        removed_set -= {old_name for old_name, _ in family_rename_list}

        input_count = mechanical_count = 0
        family_meaning_list = []
        pair_list = [(name, name) for name in sorted(old_name_set & new_name_set)]
        for old_name, new_name in pair_list + family_rename_list:
            old_case, new_case = old_dict[(family, old_name)], new_dict[(family, new_name)]
            path_list = MECHANICAL_PATH_DICT.get(family, [])
            old_expected = remove_paths(old_case.get("expected"), path_list)
            new_expected = remove_paths(new_case.get("expected"), path_list)
            if old_expected != new_expected:
                family_meaning_list.append(
                    (new_name, get_change_list(old_expected, new_expected)))
            elif old_case.get("expected") != new_case.get("expected"):
                mechanical_count += 1
            elif old_case.get("input") != new_case.get("input"):
                input_count += 1

        line_list.append(f"| `{family}` | {len(new_name_set)} | {len(added_set)} | "
                         f"{len(removed_set)} | {len(family_rename_list)} | {input_count} | "
                         f"{mechanical_count} | {len(family_meaning_list)} |")
        rename_list += [f"`{family}/{old_name}` to `{new_name}`"
                        for old_name, new_name in family_rename_list]
        added_list += [f"`{family}/{name}`" for name in sorted(added_set)]
        removed_list += [f"`{family}/{name}`" for name in sorted(removed_set)]
        meaning_list += [(family, case) for case in family_meaning_list]

    for title, item_list in [("Renamed", rename_list), ("Added", added_list),
                             ("Removed", removed_list)]:
        if item_list:
            line_list += ["", f"{title}: " + ", ".join(item_list) + "."]

    if meaning_list:
        line_list += ["", "Changes of meaning (`expected` without its mechanical fields):"]
    for family in FAMILY_LIST:
        family_list = [case for case_family, case in meaning_list if case_family == family]
        for name, change_list in family_list[:COMPARE_CASE_LIMIT]:
            line_list.append(f"- `{family}/{name}`:")
            for path, old_value, new_value in change_list:
                line_list.append(f"  - `{path.lstrip('.') or 'expected'}`: {shorten(old_value)} "
                                 f"to {shorten(new_value)}")
        if len(family_list) > COMPARE_CASE_LIMIT:
            line_list.append(f"- `{family}`: {len(family_list) - COMPARE_CASE_LIMIT} more "
                             f"cases")
    return "\n".join(line_list)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true",
                        help="compare the files with the case list, write nothing")
    parser.add_argument("--compare", metavar="REF",
                        help="summarise how the vector files differ from those at a git "
                             "ref, in Markdown, write nothing")
    args = parser.parse_args()

    if args.compare is not None:
        print(compare_vectors(args.compare))
        return 0

    text_by_path = generate_file_text_by_path()
    existing_set = {path for family in FAMILY_LIST
                    for path in (VECTOR_DIR / family).glob("*.json")}
    stale_set = existing_set - text_by_path.keys()
    changed_list = [path for path, text in text_by_path.items()
                    if not path.exists() or path.read_text(encoding="utf-8") != text]
    if args.check:
        for path in sorted(changed_list):
            print(f"differs: {path.relative_to(VECTOR_DIR)}")
        for path in sorted(stale_set):
            print(f"not in the case list: {path.relative_to(VECTOR_DIR)}")
        return 1 if changed_list or stale_set else 0

    for path in changed_list:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text_by_path[path], encoding="utf-8")
    for path in stale_set:
        path.unlink()
    print(f"{len(text_by_path)} files, {len(changed_list)} written, {len(stale_set)} deleted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
