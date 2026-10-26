"""
Intention:
    Tests for the ad_studio HTTP API against the sample tools file
    (`examples/mcp_tools.json`): tool listing, caveat compilation and dry
    runs (allowed call, denied call, tool without policy, projection error),
    grant compilation and dry runs (incl. expiry), capabilities per key
    configuration (key file, public key variable, config file; 500 on a
    config whose keys do not match), issuing (token verifies and authorizes; 503 without key,
    422 on past or naive expiry; carries the configured root key id, 500
    on an invalid one), attenuation of an issued token (restricts it; 503
    without key, 422 on garbage or foreign tokens), catalog tokens for
    ad_gateway (content, key id, expiry; 500 without a key id), tool
    sources (gateway URL alone skips the sample file; 500 without keys, 502
    for an unreachable gateway), plus 422
    responses for invalid input, 500 for a broken tools file or an unset
    token variable, and 502 for an unreachable MCP server.

Implementation details:
    - FastAPI `TestClient`, no server process; no live MCP server either,
      the unreachable one is a closed local port.
    - `client` and `sample_catalog` come from `tests/conftest.py` (catalog
      dependencies overridden with the sample file). Tests of tool-source
      errors use their own client without overrides and clear the cached
      catalog. No gateway runs here: gateway tests cover configuration and
      failures only (a closed local port).
    - keys are configured per test through the environment: a throwaway key
      file (`root_key_pair` fixture), a config file (`config_file`) or no
      keys at all (`no_keys`).

Usage tips:
    uv run pytest -v
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import (
    AuthorizationError,
    AuthorizerBuilder,
    Biscuit,
    BiscuitBuilder,
    KeyPair,
    Rule,
)
from fastapi.testclient import TestClient

from ad_studio_backend.app import app
from ad_studio_backend.tool_catalog import (
    CATALOG_TOKEN_LIFETIME,
    DEFAULT_TOOLS_FILE,
    get_tool_sources,
    make_catalog_index_token,
    make_catalog_token,
)

REFUND_POLICY = {
    "server": "orders.b.com",
    "tool": "refund_order",
    "constraints": [{"type": "at_most", "path": ["amount"], "max": "50"}],
}


@pytest.fixture
def tools_file(tmp_path, monkeypatch):
    """return a writer of a tools file that the app will load uncached."""
    tools_file = tmp_path / "tools.json"
    monkeypatch.setenv("AD_STUDIO_TOOLS_FILE", str(tools_file))
    monkeypatch.delenv("AD_STUDIO_GATEWAY_URL", raising=False)
    monkeypatch.setattr(app.state, "tool_catalog", None, raising=False)
    return lambda data: tools_file.write_text(json.dumps(data))


@pytest.fixture
def gateway_source(monkeypatch):
    """configure a gateway as the only tool source, at a closed port."""
    monkeypatch.setenv("AD_STUDIO_GATEWAY_URL", "http://127.0.0.1:1/")
    monkeypatch.delenv("AD_STUDIO_TOOLS_FILE", raising=False)
    monkeypatch.setattr(app.state, "tool_catalog", None, raising=False)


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


FUTURE = (datetime.now(tz=UTC) + timedelta(days=1)).isoformat()
PAST = (datetime.now(tz=UTC) - timedelta(days=1)).isoformat()


@pytest.fixture
def root_key_pair(tmp_path, monkeypatch):
    """configure a root key file; return the key pair."""
    key_pair = KeyPair()
    key_file = tmp_path / "root.key"
    key_file.write_text(repr(key_pair.private_key))
    monkeypatch.setenv("AD_STUDIO_ROOT_KEY_FILE", str(key_file))
    monkeypatch.delenv("AD_STUDIO_ROOT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("AD_STUDIO_ROOT_KEY_ID", raising=False)
    monkeypatch.delenv("AD_STUDIO_CONFIG", raising=False)
    return key_pair


@pytest.fixture
def no_keys(monkeypatch):
    monkeypatch.delenv("AD_STUDIO_ROOT_KEY_FILE", raising=False)
    monkeypatch.delenv("AD_STUDIO_ROOT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("AD_STUDIO_ROOT_KEY_ID", raising=False)
    monkeypatch.delenv("AD_STUDIO_CONFIG", raising=False)


def get_root_key_id(token_b64, public_key):
    """verify a token and return the root key id it was signed with."""
    key_id_list = []

    def get_public_key(root_key_id):
        key_id_list.append(root_key_id)
        return public_key

    Biscuit.from_base64(token_b64, get_public_key)
    return key_id_list[-1]


@pytest.fixture
def config_file(tmp_path, monkeypatch, no_keys):
    """return a writer of a config file that the app will read keys from."""
    config_file = tmp_path / "config.json"
    monkeypatch.setenv("AD_STUDIO_CONFIG", str(config_file))
    return lambda data: config_file.write_text(json.dumps(data))


def issue(client, policy_list, expires_at=FUTURE):
    return client.post("/grants/issue", json={"policies": policy_list, "expires_at": expires_at})


def test_capabilities_without_keys(client, no_keys):
    assert client.get("/capabilities").json() == {
        "issue": False, "attenuate": False, "root_public_key": None,
    }


def test_capabilities_with_public_key_only(client, no_keys, monkeypatch):
    monkeypatch.setenv("AD_STUDIO_ROOT_PUBLIC_KEY", repr(KeyPair().public_key))
    capabilities = client.get("/capabilities").json()
    assert capabilities["attenuate"] and not capabilities["issue"]


def test_capabilities_with_private_key(client, root_key_pair):
    capabilities = client.get("/capabilities").json()
    assert capabilities["issue"] and capabilities["attenuate"]
    assert capabilities["root_public_key"] == repr(root_key_pair.public_key)


def test_capabilities_with_config_key_pair(client, config_file):
    key_pair = KeyPair()
    config_file({"root_private_key": repr(key_pair.private_key),
                 "root_public_key": repr(key_pair.public_key)})
    capabilities = client.get("/capabilities").json()
    assert capabilities["issue"] and capabilities["attenuate"]
    assert capabilities["root_public_key"] == repr(key_pair.public_key)


def test_capabilities_with_config_public_key_only(client, config_file):
    config_file({"root_public_key": repr(KeyPair().public_key)})
    capabilities = client.get("/capabilities").json()
    assert capabilities["attenuate"] and not capabilities["issue"]


def test_config_with_mismatched_keys_is_500(client, config_file):
    config_file({"root_private_key": repr(KeyPair().private_key),
                 "root_public_key": repr(KeyPair().public_key)})
    response = client.post("/caveats/attenuate",
                           json={"token": "x", "policies": [REFUND_POLICY]})
    assert response.status_code == 500
    assert "does not match" in response.json()["detail"]


def test_grant_compile(client):
    response = client.post("/grants/compile",
                           json={"policies": [REFUND_POLICY], "expires_at": FUTURE})
    assert response.status_code == 200
    datalog = response.json()["datalog"]
    assert 'right("orders.b.com", "refund_order")' in datalog
    assert "time($t)" in datalog


@pytest.mark.parametrize(
    ("tool", "arguments_dict", "expires_at", "expected"),
    [
        ("refund_order", {"order_id": "o1", "amount": 50}, FUTURE, True),
        ("refund_order", {"order_id": "o1", "amount": 51}, FUTURE, False),
        ("refund_order", {"order_id": "o1", "amount": 50}, PAST, False),
        ("delete_order", {"order_id": "o1"}, FUTURE, False),
    ],
)
def test_grant_dry_run(client, tool, arguments_dict, expires_at, expected):
    response = client.post("/grants/dry-run", json={
        "policies": [REFUND_POLICY], "expires_at": expires_at,
        "call": {"server": "orders.b.com", "tool": tool, "arguments": arguments_dict},
    })
    assert response.status_code == 200, response.text
    assert response.json()["allowed"] is expected


def test_issue_without_key_is_503(client, no_keys):
    assert issue(client, [REFUND_POLICY]).status_code == 503


@pytest.mark.parametrize("expires_at", [PAST, "2030-01-01T00:00:00"])
def test_issue_rejects_bad_expiry(client, root_key_pair, expires_at):
    assert issue(client, [REFUND_POLICY], expires_at).status_code == 422


def test_issued_token_is_valid(client, root_key_pair, sample_catalog):
    response = issue(client, [REFUND_POLICY])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["block_count"] == 1 and len(body["revocation_ids"]) == 1
    token = Biscuit.from_base64(body["token"], root_key_pair.public_key)
    schema_dict = sample_catalog.schema_by_tool_dict[("orders.b.com", "refund_order")]
    ts.authorize_call(token, "orders.b.com", "refund_order",
                      {"order_id": "o1", "amount": 20}, schema_dict)


def test_issued_token_carries_root_key_id(client, root_key_pair, monkeypatch):
    monkeypatch.setenv("AD_STUDIO_ROOT_KEY_ID", "7")
    token_b64 = issue(client, [REFUND_POLICY]).json()["token"]
    assert get_root_key_id(token_b64, root_key_pair.public_key) == 7


@pytest.mark.parametrize("root_key_id", ["1", -1, 2**32, True])
def test_invalid_root_key_id_is_500(client, config_file, root_key_id):
    config_file({"root_private_key": repr(KeyPair().private_key), "root_key_id": root_key_id})
    response = issue(client, [REFUND_POLICY])
    assert response.status_code == 500
    assert "root_key_id" in response.json()["detail"]


def test_catalog_token():
    key_pair = KeyPair()
    now = datetime.now(tz=UTC)
    token_b64 = make_catalog_token("orders", key_pair.private_key, 3, now=now)
    assert get_root_key_id(token_b64, key_pair.public_key) == 3

    token = Biscuit.from_base64(token_b64, key_pair.public_key)
    fact_list = AuthorizerBuilder().build(token).query(Rule("granted($s) <- catalog($s)"))
    assert [fact.terms[0] for fact in fact_list] == ["orders"]
    assert "right(" not in token.block_source(0)

    def authorize_at(time):
        AuthorizerBuilder("time({time}); allow if true;", {"time": time}).build(token).authorize()

    authorize_at(now + CATALOG_TOKEN_LIFETIME)
    with pytest.raises(AuthorizationError):
        authorize_at(now + CATALOG_TOKEN_LIFETIME + timedelta(seconds=1))


def test_catalog_index_token():
    key_pair = KeyPair()
    token_b64 = make_catalog_index_token(key_pair.private_key, 4)
    assert get_root_key_id(token_b64, key_pair.public_key) == 4
    token = Biscuit.from_base64(token_b64, key_pair.public_key)
    fact_list = AuthorizerBuilder().build(token).query(Rule("granted($v) <- catalog_index($v)"))
    assert [fact.terms[0] for fact in fact_list] == [True]


@pytest.mark.parametrize(
    ("tools_file_env", "gateway_url_env", "expected"),
    [
        (None, None, (DEFAULT_TOOLS_FILE, None)),
        (None, "http://gw:8100", (None, "http://gw:8100")),
        ("t.json", None, (Path("t.json"), None)),
        ("t.json", "http://gw:8100", (Path("t.json"), "http://gw:8100")),
    ],
)
def test_tool_sources(monkeypatch, tools_file_env, gateway_url_env, expected):
    for name, value in [("AD_STUDIO_TOOLS_FILE", tools_file_env),
                        ("AD_STUDIO_GATEWAY_URL", gateway_url_env)]:
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    assert get_tool_sources() == expected


def test_gateway_source_without_keys_is_500(gateway_source, no_keys):
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "root_key_id" in response.json()["detail"]


def test_unreachable_gateway_is_502(gateway_source, root_key_pair, monkeypatch):
    monkeypatch.setenv("AD_STUDIO_ROOT_KEY_ID", "1")
    response = TestClient(app).get("/tools")
    assert response.status_code == 502
    assert "cannot list servers" in response.json()["detail"]


def test_catalog_without_root_key_id_is_500(tools_file, root_key_pair):
    tools_file({"s": {"url": "http://127.0.0.1:1/mcp", "catalog": True}})
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "root_key_id" in response.json()["detail"]


def test_catalog_with_bearer_token_env_is_500(tools_file, root_key_pair):
    tools_file({"s": {"url": "http://127.0.0.1:1/mcp", "catalog": True,
                      "bearer_token_env": "AD_STUDIO_TEST_TOKEN"}})
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "not both" in response.json()["detail"]


def test_catalog_with_keys_queries_server(tools_file, root_key_pair, monkeypatch):
    # the token is signed, so the failure is the closed port
    monkeypatch.setenv("AD_STUDIO_ROOT_KEY_ID", "1")
    tools_file({"s": {"url": "http://127.0.0.1:1/mcp", "catalog": True}})
    response = TestClient(app).get("/tools")
    assert response.status_code == 502
    assert "cannot list tools" in response.json()["detail"]


def test_attenuate_without_key_is_503(client, no_keys):
    response = client.post("/caveats/attenuate",
                           json={"policies": [REFUND_POLICY], "token": "x"})
    assert response.status_code == 503


def test_attenuate_issued_token(client, root_key_pair, sample_catalog):
    grant_policy = {"server": "orders.b.com", "tool": "refund_order"}
    token_b64 = issue(client, [grant_policy]).json()["token"]
    response = client.post("/caveats/attenuate",
                           json={"policies": [REFUND_POLICY], "token": token_b64})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["block_count"] == 2 and len(body["revocation_ids"]) == 2

    token = Biscuit.from_base64(body["token"], root_key_pair.public_key)
    schema_dict = sample_catalog.schema_by_tool_dict[("orders.b.com", "refund_order")]
    ts.authorize_call(token, "orders.b.com", "refund_order",
                      {"order_id": "o1", "amount": 50}, schema_dict)
    with pytest.raises(AuthorizationError):
        ts.authorize_call(token, "orders.b.com", "refund_order",
                          {"order_id": "o1", "amount": 80}, schema_dict)


def test_attenuate_rejects_foreign_token(client, root_key_pair):
    foreign_token = BiscuitBuilder('right("orders.b.com", "refund_order")').build(
        KeyPair().private_key
    ).to_base64()
    for token_b64 in [foreign_token, "garbage"]:
        response = client.post("/caveats/attenuate",
                               json={"policies": [REFUND_POLICY], "token": token_b64})
        assert response.status_code == 422


def test_broken_tools_file_is_500(tools_file):
    tools_file({"s": {"tools": [{"name": "t"}]}})
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "inputSchema" in response.json()["detail"]


def test_unset_token_variable_is_500(tools_file, monkeypatch):
    monkeypatch.delenv("AD_STUDIO_TEST_TOKEN", raising=False)
    tools_file({"s": {"url": "http://127.0.0.1:1/mcp", "bearer_token_env": "AD_STUDIO_TEST_TOKEN"}})
    response = TestClient(app).get("/tools")
    assert response.status_code == 500
    assert "AD_STUDIO_TEST_TOKEN" in response.json()["detail"]


def test_unreachable_server_is_502(tools_file):
    tools_file({"s": {"url": "http://127.0.0.1:1/mcp"}})
    response = TestClient(app).post("/caveats/compile", json={"policies": []})
    assert response.status_code == 502
    assert "cannot list tools" in response.json()["detail"]
