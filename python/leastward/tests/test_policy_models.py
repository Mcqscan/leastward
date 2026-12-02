"""Tests for the constraint classes as typed models (`ToolPolicy`, `ToolConstraints`).

Intention:
    Check that the classes generated from the core's JSON Schema validate
    input as models (`model_validate`), reject malformed input (unknown
    fields included, which `json_form` refuses too), keep exact decimal
    strings, dump to a JSON form that `json_form` parses (the typed string
    constraints included), and produce a JSON schema with a discriminated
    union of constraints whose models describe what they accept and refuse.

Implementation details:
    - the classes are generated from the core's model, so their types and
      fields cannot drift from the JSON form (`test_generated_models.py`
      fails when the generated module is out of date).
    - `model_validate` wraps a refusal of the core in pydantic's
      `ValidationError`; the constructor raises the core's `PolicyError`.
    - a date bound without an offset is kept as its text: the compiler
      refuses it with its code (`unprojectable_value`), as for the JSON
      form.
    - the JSON Schema of each class (shown to models as a function
      declaration) is compared with its definition in the core's schema,
      both in one canonical form: references resolved, titles and
      discriminators dropped, `oneOf` read as `anyOf`, a nullable `type`
      list as an `anyOf` with `null`. Two differences are left out: Rust's
      integer formats (`uint16`, `uint64`; not JSON Schema formats), and the
      constraints of a policy, compared class by class.

Usage tips:
    uv run pytest tests/test_policy_models.py -v
"""

import json
import typing
from decimal import Decimal
from pathlib import Path

import pytest
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form
from pydantic import TypeAdapter, ValidationError

CORE_SCHEMA_PATH = (Path(__file__).resolve().parents[3] / "rust" / "agentdiet" / "schema"
                    / "policy.schema.json")

def make_policy(constraint):
    return {"server": "s", "tool": "t", "constraints": [constraint]}


def canonical(schema, definition_dict):
    """Return a JSON Schema in the canonical form of the comparison."""
    if isinstance(schema, list):
        return [canonical(item, definition_dict) for item in schema]
    if not isinstance(schema, dict):
        return schema

    while "$ref" in schema:
        sibling_dict = {key: value for key, value in schema.items() if key != "$ref"}
        schema = {**definition_dict[schema["$ref"].rsplit("/", 1)[1]], **sibling_dict}

    result = {key: canonical(value, definition_dict) for key, value in schema.items()
              if key not in ("title", "discriminator", "$defs")}
    if str(result.get("format", "")).startswith("uint"):
        del result["format"]
    if "oneOf" in result:
        result["anyOf"] = result.pop("oneOf")
    if "required" in result:
        result["required"] = sorted(result["required"])
    if isinstance(result.get("type"), list):
        type_list = result.pop("type")
        annotation_dict = {key: result.pop(key) for key in ("description", "default")
                           if key in result}
        branch_list = [{**result, "type": item} for item in type_list if item != "null"]
        result = {"anyOf": [*branch_list, {"type": "null"}], **annotation_dict}
    properties = result.get("properties", {})
    if "constraints" in properties:
        properties["constraints"] = {key: value for key, value in properties["constraints"].items()
                                     if key != "items"}

    return result


def get_core_definition_by_title():
    schema = json.loads(CORE_SCHEMA_PATH.read_text(encoding="utf-8"))
    definition_dict = schema["$defs"]
    by_title = {definition["title"]: canonical(definition, definition_dict)
                for definition in definition_dict["Constraint"]["oneOf"]}
    for title in ("ToolPolicy", "ToolConstraints"):
        by_title[title] = canonical(definition_dict[title], definition_dict)
    return by_title


CORE_DEFINITION_BY_TITLE = get_core_definition_by_title()


def test_constraint_union_covers_every_type():
    union = typing.get_args(cv.Constraint.__value__)[0]
    type_set = {model.model_fields["type"].default for model in typing.get_args(union)}
    assert type_set == set(json_form.CONSTRAINT_KEY_SET_BY_TYPE)


@pytest.mark.parametrize("policy", [
    pytest.param({"server": "s", "tool": "t", "constriants": []}, id="policy-typo"),
    pytest.param(make_policy({"type": "at_most", "path": ["amount"], "max": 5, "maximum": 1}),
                 id="constraint-typo"),
    pytest.param(make_policy({"type": "max_items", "path": ["to"], "max": 5,
                              "required": True}), id="key-of-another-type"),
])
def test_json_form_refuses_unknown_keys(policy):
    with pytest.raises(json_form.PolicyFormatError, match="unknown keys"):
        json_form.tool_policy_from_json(policy)
    with pytest.raises(ValidationError):
        cv.ToolPolicy.model_validate(policy)


@pytest.mark.parametrize(
    "constraint",
    [
        pytest.param({"type": "at_most", "path": ["amount"], "max": True}, id="bool-bound"),
        pytest.param({"type": "at_most", "path": ["amount"], "maximum": 5}, id="typo-field"),
        pytest.param({"type": "at_most", "path": ["amount"], "max": 5, "extra": 1},
                     id="extra-field"),
        pytest.param({"type": "equals", "path": [], "value": "x"}, id="empty-path"),
        pytest.param({"type": "one_of", "path": ["reason"], "values": []}, id="empty-values"),
        pytest.param({"type": "equals", "path": ["reason"], "value": None}, id="null-value"),
        pytest.param({"type": "nope", "path": ["x"]}, id="unknown-type"),
    ],
)
def test_malformed_constraint_is_rejected(constraint):
    with pytest.raises(ValidationError):
        cv.ToolPolicy.model_validate(make_policy(constraint))


def test_misspelled_constraints_field_is_rejected():
    # a reader ignoring unknown keys would see a policy without constraints
    with pytest.raises(ValidationError):
        cv.ToolPolicy.model_validate({"server": "s", "tool": "t", "constriants": []})


def test_tool_constraints_rejects_server():
    with pytest.raises(ValidationError):
        cv.ToolConstraints.model_validate({"server": "s", "tool": "t"})


def test_exact_decimal_string_is_kept():
    policy = cv.ToolPolicy.model_validate(
        make_policy({"type": "at_most", "path": ["amount"], "max": "0.1"}))
    assert json_form.tool_policy_to_json(policy)["constraints"][0]["max"] == "0.1"


def test_dump_parses_with_json_form():
    policy = cv.ToolPolicy.model_validate(make_policy(
        {"type": "between", "path": ["amount"], "min": 1, "max": "2.5", "required": False}))
    [tool_policy] = json_form.tool_policy_list_from_json([json_form.tool_policy_to_json(policy)])
    assert tool_policy == cv.ToolPolicy(server="s", tool="t", constraints=[
        cv.Between(path=["amount"], min=Decimal(1), max=Decimal("2.5"), required=False)])


def test_json_schema_has_discriminated_constraints():
    schema_dict = cv.ToolPolicy.model_json_schema()
    discriminator = schema_dict["$defs"]["Constraint"]["discriminator"]
    assert discriminator["propertyName"] == "type"
    assert set(discriminator["mapping"]) == {
        "equals", "one_of", "at_most", "at_least", "between", "date_range",
        "all_items_in", "forbid", "email_in_domain", "email_list_in_domain", "url_host_in",
        "path_beneath", "name_prefix", "max_length", "max_items", "absent", "total_at_most",
        "max_calls",
    }


@pytest.mark.parametrize(("constraint", "expected"), [
    ({"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"]},
     cv.EmailInDomain(path=["to"], domains=["foo.com"])),
    ({"type": "email_list_in_domain", "path": ["to"], "domains": ["foo.com"],
      "include_subdomains": True},
     cv.EmailListInDomain(path=["to"], domains=["foo.com"], include_subdomains=True)),
    ({"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"], "ports": [8443]},
     cv.UrlHostIn(path=["url"], hosts=["foo.com"], ports=[8443])),
    ({"type": "path_beneath", "path": ["file"], "root": "/data"},
     cv.PathBeneath(path=["file"], root="/data")),
    ({"type": "name_prefix", "path": ["branch"], "prefix": "agent/", "required": False},
     cv.NamePrefix(path=["branch"], prefix="agent/", required=False)),
    ({"type": "max_length", "path": ["body"], "max": 10}, cv.MaxLength(path=["body"], max=10)),
    ({"type": "max_items", "path": ["to"], "max": 3}, cv.MaxItems(path=["to"], max=3)),
])
def test_typed_constraint_dump_parses_with_json_form(constraint, expected):
    policy = cv.ToolPolicy.model_validate(make_policy(constraint))
    (parsed,) = json_form.tool_policy_list_from_json([json_form.tool_policy_to_json(policy)])
    assert parsed.constraints == [expected]


@pytest.mark.parametrize("constraint", [
    {"type": "email_in_domain", "path": ["to"], "domains": []},
    {"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"],
     "include_subdomains": "yes"},
    {"type": "url_host_in", "path": ["url"], "hosts": ["foo.com"], "ports": ["443"]},
    {"type": "path_beneath", "path": ["file"]},
    {"type": "max_length", "path": ["body"], "max": -1},
    {"type": "max_items", "path": ["to"], "max": 1.5},
    {"type": "max_items", "path": ["to"], "max": 3, "required": True},
])
def test_malformed_typed_constraint_is_rejected(constraint):
    with pytest.raises(ValidationError):
        cv.ToolPolicy.model_validate(make_policy(constraint))


@pytest.mark.parametrize("title", sorted(CORE_DEFINITION_BY_TITLE))
def test_json_schema_says_what_the_core_says(title):
    schema = getattr(cv, title).model_json_schema()
    assert canonical(schema, schema.get("$defs", {})) == CORE_DEFINITION_BY_TITLE[title]


def test_function_declaration_requires_the_constraint_type():
    schema = TypeAdapter(list[cv.ToolConstraints]).json_schema()
    equals = schema["$defs"]["Equals"]
    assert "type" in equals["required"]
    assert "default" not in equals["properties"]["type"]
    with pytest.raises(ValidationError, match="unknown constraint type"):
        TypeAdapter(list[cv.ToolConstraints]).validate_python(
            [{"tool": "t", "constraints": [{"path": ["a"], "value": 1}]}])


def test_constraint_type_defaults_in_keyword_construction():
    assert cv.Equals(path=["a"], value=1).type == "equals"


def test_typed_models_describe_themselves():
    schema_dict = cv.ToolPolicy.model_json_schema()
    assert "display names" in schema_dict["$defs"]["EmailInDomain"]["description"]
    assert "symlinks" in schema_dict["$defs"]["PathBeneath"]["description"]
