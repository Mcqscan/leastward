"""
Intention:
    Tests of the consent API: request details (client, server, user, the
    user's rights with their constraint targets, formats and suggested
    types, CSRF token), compile (with notices for sensitive arguments left
    unconstrained), dry run against the real rights plus the caveat block
    (typed constraints, the agent's reason, budgets counted as for a first
    call), approve (code
    redeemable at `/token`) and deny, and the protections: login session
    required, request bound to its user, same origin only, CSRF token and
    JSON body required on POSTs, invalid input answered with 422 / 400.

Implementation details:
    - fixtures and helpers come from `tests/conftest.py`: `issuer`,
      `fake_idp`, `log_in`, `start_authorization`, `make_pkce_pair`.
    - `open_consent` runs the flow until the consent page would load and
      returns the request id, the PKCE verifier and the GET answer.
    - the tools file grants `query_orders(customer, amount, notify_email)`
      and `refund_order(order_id, amount)` on `orders`.

Usage tips:
    uv run pytest tests/test_consent_api.py -v
"""

import pytest
from conftest import (
    ISSUER_URL,
    REDIRECT_URI,
    get_query_dict,
    log_in,
    make_pkce_pair,
    start_authorization,
)
from starlette.testclient import TestClient

QUERY_ALICE_JSON = {"server": "orders", "tool": "query_orders", "constraints": [
    {"type": "equals", "path": ["customer"], "value": "alice"}]}


def get_path(request_id, action=None):
    path = f"/consent/api/requests/{request_id}"
    return path if action is None else f"{path}/{action}"


def open_consent(client):
    """Authorize and log in; return (request id, verifier, GET answer)."""
    code_verifier, code_challenge = make_pkce_pair()
    request_id = log_in(client, start_authorization(client, code_challenge))
    response = client.get(get_path(request_id))
    assert response.status_code == 200
    return request_id, code_verifier, response.json()


def post(client, request_id, action, body_dict, csrf_token, origin=ISSUER_URL):
    header_dict = {}
    if csrf_token is not None:
        header_dict["X-CSRF-Token"] = csrf_token
    if origin is not None:
        header_dict["Origin"] = origin
    return client.post(get_path(request_id, action), json=body_dict, headers=header_dict)


def test_request_details(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    assert detail_dict["request_id"] == request_id
    assert detail_dict["client"] == {"client_id": "inspector", "name": "MCP Inspector",
                                     "redirect_uri": REDIRECT_URI, "metadata_document": False}
    assert detail_dict["server"] == "orders"
    assert detail_dict["resource"] == "https://gateway.example/orders/mcp"
    assert detail_dict["user"] == "alice"
    assert detail_dict["max_lifetime_seconds"] == 3600
    assert detail_dict["csrf_token"]
    tool_by_name_dict = {tool["name"]: tool for tool in detail_dict["tools"]}
    assert set(tool_by_name_dict) == {"query_orders", "refund_order"}
    argument_list = tool_by_name_dict["query_orders"]["arguments"]
    argument_by_path = {tuple(argument["path"]): argument for argument in argument_list}
    assert set(argument_by_path) == {("customer",), ("amount",), ("notify_email",)}
    email_argument = argument_by_path[("notify_email",)]
    assert email_argument["format"] == "email"
    assert email_argument["suggested_types"][0] == {"type": "email_in_domain",
                                                    "reason": "format"}
    assert "email_in_domain" in email_argument["constraint_types"]
    assert "total_at_most" in argument_by_path[("amount",)]["constraint_types"]
    assert "properties" in tool_by_name_dict["query_orders"]["input_schema"]


def test_compile(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "compile", {"policies": [QUERY_ALICE_JSON]},
                    detail_dict["csrf_token"])
    assert response.status_code == 200
    assert 'mcp:arg(["customer"], $v), $v == "alice"' in response.json()["datalog"]
    assert response.json()["notices"] == [{
        "server": "orders", "tool": "query_orders", "path": ["notify_email"],
        # the name suggests the same types: kept once, with the first reason
        "suggested_types": [{"type": "email_in_domain", "reason": "format"},
                            {"type": "email_list_in_domain", "reason": "format"}],
    }]


def test_compile_without_notice_once_constrained(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    policy_dict = {"server": "orders", "tool": "query_orders", "constraints": [
        {"type": "email_in_domain", "path": ["notify_email"], "domains": ["foo.com"],
         "required": False}]}
    response = post(issuer, request_id, "compile", {"policies": [policy_dict]},
                    detail_dict["csrf_token"])
    assert response.status_code == 200
    assert response.json()["notices"] == []
    assert "$v.matches(" in response.json()["datalog"]


def test_typed_constraint_with_bad_parameter_is_422(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    policy_dict = {"server": "orders", "tool": "query_orders", "constraints": [
        {"type": "email_in_domain", "path": ["notify_email"], "domains": ["bücher.de"]}]}
    response = post(issuer, request_id, "compile", {"policies": [policy_dict]},
                    detail_dict["csrf_token"])
    assert response.status_code == 422
    assert "email_in_domain" in response.json()["detail"]


def test_dry_run_gives_the_agent_reason(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    policy_dict = {"server": "orders", "tool": "query_orders", "constraints": [
        {"type": "email_in_domain", "path": ["notify_email"], "domains": ["foo.com"],
         "required": False}]}
    response = post(issuer, request_id, "dry-run", {
        "policies": [policy_dict],
        "call": {"tool": "query_orders",
                 "arguments": {"customer": "alice", "notify_email": "x@foo.com, y@evil.com"}},
    }, detail_dict["csrf_token"])
    result_dict = response.json()
    assert result_dict["allowed"] is False
    assert result_dict["reason"] == (
        'attenuation block 1: `notify_email` = "x@foo.com, y@evil.com" is not one bare email '
        "address in foo.com; send one bare address per item or argument, e.g. name@foo.com")


@pytest.mark.parametrize(("call_dict", "allowed"), [
    ({"tool": "query_orders", "arguments": {"customer": "alice"}}, True),
    ({"tool": "query_orders", "arguments": {"customer": "bob"}}, False),
    ({"tool": "refund_order", "arguments": {"order_id": "o1", "amount": 5}}, False),
    ({"tool": "query_orders", "arguments": {"customer": "alice", "amount": 0.0000001}},
     False),
])
def test_dry_run(issuer, call_dict, allowed):
    request_id, _, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "dry-run",
                    {"policies": [QUERY_ALICE_JSON], "call": call_dict},
                    detail_dict["csrf_token"])
    assert response.status_code == 200
    result_dict = response.json()
    assert result_dict["allowed"] is allowed
    assert (result_dict["reason"] is None) is allowed
    assert "check if" in result_dict["policy_datalog"]


@pytest.mark.parametrize(("constraint_dict", "amount", "allowed"), [
    ({"type": "total_at_most", "path": ["amount"], "max": "100"}, 40, True),
    ({"type": "total_at_most", "path": ["amount"], "max": "100"}, 150, False),
    ({"type": "max_calls", "max": 1}, 40, True),
])
def test_dry_run_counts_budgets_as_a_first_call(issuer, constraint_dict, amount, allowed):
    request_id, _, detail_dict = open_consent(issuer)
    policy_dict = {"server": "orders", "tool": "query_orders",
                   "constraints": [constraint_dict]}
    response = post(issuer, request_id, "dry-run", {
        "policies": [policy_dict],
        "call": {"tool": "query_orders", "arguments": {"customer": "alice", "amount": amount}},
    }, detail_dict["csrf_token"])
    result_dict = response.json()
    assert result_dict["allowed"] is allowed
    if not allowed:
        assert "budget" in result_dict["reason"]


def test_dry_run_of_unknown_tool_is_422(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "dry-run",
                    {"policies": [QUERY_ALICE_JSON], "call": {"tool": "drop_tables"}},
                    detail_dict["csrf_token"])
    assert response.status_code == 422


def test_approve_gives_redeemable_code(issuer):
    request_id, code_verifier, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "approve",
                    {"policies": [QUERY_ALICE_JSON], "lifetime_seconds": 900},
                    detail_dict["csrf_token"])
    assert response.status_code == 200
    redirect_uri = response.json()["redirect_uri"]
    assert redirect_uri.startswith(f"{REDIRECT_URI}?")
    query_dict = get_query_dict(redirect_uri)
    assert query_dict["state"] == "client-state"
    assert query_dict["iss"] == ISSUER_URL
    token_response = issuer.post("/token", data={
        "grant_type": "authorization_code", "code": query_dict["code"],
        "client_id": "inspector", "code_verifier": code_verifier,
    })
    assert token_response.status_code == 200
    assert token_response.json()["expires_in"] == 900
    # the request is closed
    assert issuer.get(get_path(request_id)).status_code == 404


def test_deny(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "deny", {}, detail_dict["csrf_token"])
    assert response.status_code == 200
    assert get_query_dict(response.json()["redirect_uri"])["error"] == "access_denied"
    assert issuer.get(get_path(request_id)).status_code == 404


@pytest.mark.parametrize("body_dict", [
    {"policies": [QUERY_ALICE_JSON], "lifetime_seconds": 7200},
    {"policies": [QUERY_ALICE_JSON]},
    {"policies": [], "lifetime_seconds": 600},
    {"policies": "all", "lifetime_seconds": 600},
    {"policies": [{"server": "orders", "tool": "delete_orders"}], "lifetime_seconds": 600},
    {"policies": [{"server": "orders", "tool": "query_orders", "constraints": [
        {"type": "at_most", "path": ["customer"], "max": 5}]}], "lifetime_seconds": 600},
])
def test_invalid_approval_is_422(issuer, body_dict):
    request_id, _, detail_dict = open_consent(issuer)
    response = post(issuer, request_id, "approve", body_dict, detail_dict["csrf_token"])
    assert response.status_code == 422
    assert response.json()["detail"]
    assert issuer.get(get_path(request_id)).status_code == 200


def test_malformed_json_is_400(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    response = issuer.post(get_path(request_id, "compile"), content="{not json",
                           headers={"Content-Type": "application/json",
                                    "X-CSRF-Token": detail_dict["csrf_token"],
                                    "Origin": ISSUER_URL})
    assert response.status_code == 400


# protections

@pytest.mark.parametrize(("csrf_token", "origin"), [
    (None, ISSUER_URL),
    ("wrong", ISSUER_URL),
    ("valid", None),
    ("valid", "https://evil.example"),
])
def test_post_without_csrf_or_same_origin_is_403(issuer, csrf_token, origin):
    request_id, _, detail_dict = open_consent(issuer)
    if csrf_token == "valid":
        csrf_token = detail_dict["csrf_token"]
    response = post(issuer, request_id, "deny", {}, csrf_token, origin=origin)
    assert response.status_code == 403
    # the request is still open
    assert issuer.get(get_path(request_id)).status_code == 200


def test_form_post_is_403(issuer):
    request_id, _, detail_dict = open_consent(issuer)
    response = issuer.post(get_path(request_id, "deny"), data={"x": "1"}, headers={
        "X-CSRF-Token": detail_dict["csrf_token"], "Origin": ISSUER_URL})
    assert response.status_code == 403


def test_cross_origin_get_is_403(issuer):
    request_id, _, _ = open_consent(issuer)
    response = issuer.get(get_path(request_id), headers={"Origin": "https://evil.example"})
    assert response.status_code == 403
    assert "access-control-allow-origin" not in response.headers


def test_without_session_is_401(issuer, config_dict):
    request_id, _, _ = open_consent(issuer)
    with TestClient(issuer.app, base_url=ISSUER_URL) as other_client:
        assert other_client.get(get_path(request_id)).status_code == 401


def test_request_of_other_user_is_404(issuer, fake_idp):
    request_id, _, _ = open_consent(issuer)
    fake_idp.user = "mallory"
    with TestClient(issuer.app, base_url=ISSUER_URL) as other_client:
        open_consent(other_client)
        assert other_client.get(get_path(request_id)).status_code == 404


def test_unknown_request_is_404(issuer):
    open_consent(issuer)
    assert issuer.get(get_path("nope")).status_code == 404
