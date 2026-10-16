"""
Intention:
    Tests for the ad_studio HTTP API against the sample tools file
    (`examples/mcp_tools.json`): tool listing, caveat compilation and dry
    runs (allowed call, denied call, tool without policy, projection error),
    plus 422 responses for invalid input and 500 for a broken tools file.

Implementation details:
    - FastAPI `TestClient`, no server process.
    - the catalog dependency is overridden to load the sample file
      explicitly, so `AD_STUDIO_TOOLS_FILE` in the environment cannot
      change test results.

Usage tips:
    uv run pytest -v
"""

import pytest
from fastapi.testclient import TestClient

from ad_studio_backend.app import app, get_tool_catalog
from ad_studio_backend.tool_catalog import DEFAULT_TOOLS_FILE, load_tool_catalog

REFUND_POLICY = {
    "server": "orders.b.com",
    "tool": "refund_order",
    "constraints": [{"type": "at_most", "path": ["amount"], "max": "50"}],
}


@pytest.fixture
def client():
    app.dependency_overrides[get_tool_catalog] = lambda: load_tool_catalog(DEFAULT_TOOLS_FILE)
    yield TestClient(app)
    app.dependency_overrides.clear()


def dry_run(client, policy_list, tool, arguments_dict, server="orders.b.com"):
    response = client.post("/caveats/dry-run", json={
        "policies": policy_list,
        "call": {"server": server, "tool": tool, "arguments": arguments_dict},
    })
    assert response.status_code == 200, response.text
    return response.json()


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_tools(client):
    server_list = client.get("/tools").json()["servers"]
    assert [server["server"] for server in server_list] == ["orders.b.com", "mail.b.com"]
    query_tool = server_list[0]["tools"][0]
    assert query_tool["name"] == "query_orders"
    kind_by_path = {tuple(a["path"]): a["kind"] for a in query_tool["arguments"]}
    assert kind_by_path[("since",)] == "date-time"
    assert kind_by_path[("min_total",)] == "number"


def test_compile(client):
    response = client.post("/caveats/compile", json={"policies": [REFUND_POLICY]})
    assert response.status_code == 200
    # 50 EUR in NUMBER_SCALE units
    assert "$v <= 50000000" in response.json()["datalog"]


@pytest.mark.parametrize(
    "policy_list",
    [
        pytest.param([], id="no-policy"),
        pytest.param([{"server": "orders.b.com", "tool": "nope"}], id="unknown-tool"),
        pytest.param([{**REFUND_POLICY, "constraints": [
            {"type": "at_most", "path": ["reason"], "max": 1}]}], id="bound-on-string"),
        pytest.param([{**REFUND_POLICY, "constraints": [{"type": "nope"}]}], id="bad-type"),
    ],
)
def test_compile_rejects_invalid_policies(client, policy_list):
    response = client.post("/caveats/compile", json={"policies": policy_list})
    assert response.status_code == 422


@pytest.mark.parametrize(("amount", "expected"), [(50, True), (50.01, False)])
def test_dry_run_amount_cap(client, amount, expected):
    result = dry_run(client, [REFUND_POLICY], "refund_order",
                     {"order_id": "o1", "amount": amount})
    assert result["allowed"] is expected
    assert (result["reason"] is None) is expected


def test_dry_run_tool_without_policy_is_denied(client):
    result = dry_run(client, [REFUND_POLICY], "delete_order", {"order_id": "o1"})
    assert not result["allowed"]


def test_dry_run_projection_error_is_denied(client):
    result = dry_run(client, [REFUND_POLICY], "refund_order",
                     {"order_id": "o1", "amount": 0.0000001})
    assert not result["allowed"]
    assert result["reason"].startswith("argument projection failed")
    assert result["authorizer_datalog"] is None


def test_dry_run_unknown_tool_is_rejected(client):
    response = client.post("/caveats/dry-run", json={
        "policies": [REFUND_POLICY],
        "call": {"server": "orders.b.com", "tool": "nope", "arguments": {}},
    })
    assert response.status_code == 422


def test_broken_tools_file_is_500(tmp_path, monkeypatch):
    tools_file = tmp_path / "tools.json"
    tools_file.write_text('{"s": {"tools": [{"name": "t"}]}}')
    monkeypatch.setenv("AD_STUDIO_TOOLS_FILE", str(tools_file))
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "inputSchema" in response.json()["detail"]
