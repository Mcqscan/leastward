"""Tests for the typed policy models (`agentdiet.caveats.policy_models`).

Intention:
    Check that the models cover exactly the framework's constraint types,
    reject malformed input (including unknown fields, which `json_form`
    ignores), keep exact decimal strings, dump to a JSON form that
    `json_form` parses, and produce a JSON schema with a discriminated
    union of constraints.

Implementation details:
    - the drift test compares the models' `type` literals with the types
      offered by `json_form.CONSTRAINT_TYPES_BY_KIND`.

Usage tips:
    uv run pytest tests/test_policy_models.py -v
"""

import typing
from decimal import Decimal

import pytest
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form
from agentdiet.caveats.policy_models import (
    Constraint,
    ToolConstraintsModel,
    ToolPolicyModel,
    policy_list_to_json,
)
from pydantic import ValidationError


def make_policy(constraint):
    return {"server": "s", "tool": "t", "constraints": [constraint]}


def test_model_types_match_framework():
    union = typing.get_args(typing.get_args(Constraint)[0])
    model_type_set = {model.model_fields["type"].annotation.__args__[0] for model in union}
    framework_type_set = {
        constraint_type
        for type_list in json_form.CONSTRAINT_TYPES_BY_KIND.values()
        for constraint_type in type_list
    }
    assert model_type_set == framework_type_set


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
        pytest.param({"type": "date_range", "path": ["x"], "after": "2026-01-01T00:00:00"},
                     id="naive-date"),
        pytest.param({"type": "nope", "path": ["x"]}, id="unknown-type"),
    ],
)
def test_malformed_constraint_is_rejected(constraint):
    with pytest.raises(ValidationError):
        ToolPolicyModel.model_validate(make_policy(constraint))


def test_misspelled_constraints_field_is_rejected():
    # json_form would read this as a policy without constraints
    with pytest.raises(ValidationError):
        ToolPolicyModel.model_validate({"server": "s", "tool": "t", "constriants": []})


def test_constraints_model_rejects_server():
    with pytest.raises(ValidationError):
        ToolConstraintsModel.model_validate({"server": "s", "tool": "t"})


def test_exact_decimal_string_is_kept():
    policy = ToolPolicyModel.model_validate(
        make_policy({"type": "at_most", "path": ["amount"], "max": "0.1"}))
    assert policy_list_to_json([policy])[0]["constraints"][0]["max"] == "0.1"


def test_dump_parses_with_json_form():
    policy = ToolPolicyModel.model_validate(make_policy(
        {"type": "between", "path": ["amount"], "min": 1, "max": "2.5", "required": False}))
    [tool_policy] = json_form.tool_policy_list_from_json(policy_list_to_json([policy]))
    assert tool_policy == cv.ToolPolicy("s", "t", [
        cv.Between(["amount"], Decimal(1), Decimal("2.5"), required=False)])


def test_json_schema_has_discriminated_constraints():
    schema_dict = ToolPolicyModel.model_json_schema()
    discriminator = schema_dict["properties"]["constraints"]["items"]["discriminator"]
    assert discriminator["propertyName"] == "type"
    assert set(discriminator["mapping"]) == {
        "equals", "one_of", "at_most", "at_least", "between", "date_range",
        "all_items_in", "forbid", "email_in_domain", "email_list_in_domain", "url_host_in",
        "path_beneath", "name_prefix", "max_length", "max_items",
    }
