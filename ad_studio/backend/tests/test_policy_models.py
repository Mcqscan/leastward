"""
Intention:
    API-level tests for the typed policy models
    (`agentdiet.caveats.policy_models`, tested themselves in the framework):
    malformed input gets a 422 before the framework sees it, numeric bounds
    compile, and the OpenAPI spec shows constraints as a discriminated
    union.

Implementation details:
    - cases go through `/caveats/compile` with the sample tools file
      (`client` fixture from `tests/conftest.py`).

Usage tips:
    uv run pytest tests/test_policy_models.py -v
"""

import pytest


def compile_constraint(client, constraint):
    return client.post("/caveats/compile", json={"policies": [{
        "server": "orders.b.com", "tool": "refund_order", "constraints": [constraint],
    }]})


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
