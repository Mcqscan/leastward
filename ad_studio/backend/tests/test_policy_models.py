"""
Intention:
    Tests for the typed policy models (`ad_studio_backend.policy_models`):
    they cover exactly the framework's constraint types, reject malformed
    input with a 422 before the framework sees it, keep exact decimal
    strings, and show up in the OpenAPI spec as a discriminated union.

Implementation details:
    - the drift test compares the models' `type` literals with the types
      offered by `agentdiet.caveats.json_form.CONSTRAINT_TYPES_BY_KIND`.
    - API-level cases go through `/caveats/compile` with the sample tools
      file, like `tests/test_app.py`.

Usage tips:
    uv run pytest tests/test_policy_models.py -v
"""

import typing

import pytest
from agentdiet.caveats import json_form
from fastapi.testclient import TestClient

from ad_studio_backend.app import app, get_tool_catalog
from ad_studio_backend.policy_models import (
    Constraint,
    ToolPolicyModel,
    policy_list_to_json,
)
from ad_studio_backend.tool_catalog import DEFAULT_TOOLS_FILE, load_tool_catalog


@pytest.fixture
def client():
    app.dependency_overrides[get_tool_catalog] = lambda: load_tool_catalog(DEFAULT_TOOLS_FILE)
    yield TestClient(app)
    app.dependency_overrides.clear()


def compile_constraint(client, constraint):
    return client.post("/caveats/compile", json={"policies": [{
        "server": "orders.b.com", "tool": "refund_order", "constraints": [constraint],
    }]})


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
def test_malformed_constraint_is_422(client, constraint):
    response = compile_constraint(client, constraint)
    assert response.status_code == 422
    # shape errors come from pydantic as a list of located messages
    assert isinstance(response.json()["detail"], list)


def test_exact_decimal_string_is_kept():
    policy = ToolPolicyModel.model_validate({
        "server": "s", "tool": "t",
        "constraints": [{"type": "at_most", "path": ["amount"], "max": "0.1"}],
    })
    assert policy_list_to_json([policy])[0]["constraints"][0]["max"] == "0.1"


def test_number_bound_compiles(client):
    response = compile_constraint(client, {"type": "at_most", "path": ["amount"], "max": 0.1})
    assert response.status_code == 200
    assert "$v <= 100000" in response.json()["datalog"]


def test_openapi_has_discriminated_constraints(client):
    schema_dict = client.get("/openapi.json").json()["components"]["schemas"]
    constraint_list_schema = schema_dict["ToolPolicyModel"]["properties"]["constraints"]
    discriminator = constraint_list_schema["items"]["discriminator"]
    assert discriminator["propertyName"] == "type"
    assert set(discriminator["mapping"]) == {
        "equals", "one_of", "at_most", "at_least", "between", "date_range",
        "all_items_in", "forbid",
    }
