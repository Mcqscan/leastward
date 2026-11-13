"""
Intention:
    Tests for token issuance: the issued token verifies with the active key
    and carries its root key id, holds the `user` fact, works only on the
    server its resource URI names, allows calls within the user's approved
    choices and denies the rest, lists only the approved tools, expires,
    and refuses inconsistent input (no rights, approvals outside the
    rights, nothing approved, past or naive expiry).

Implementation details:
    - calls are authorized as the gateway does: `ts.authorize_call` /
      `ts.authorize_listing` with an extra `mcp:resource(<uri>)` fact.
    - schemas come from `tests/conftest.py` (`SCHEMA_BY_TOOL_DICT`).

Usage tips:
    uv run pytest tests/test_issuance.py -v
"""

import logging
from datetime import UTC, datetime, timedelta

import pytest
from agentdiet.caveats import caveats as cv
from agentdiet.tool_schema import tool_schema as ts
from agentdiet_issuer.config_loader import load_config
from agentdiet_issuer.issuance import issue_token
from agentdiet_issuer.policy import get_rights
from biscuit_auth import AuthorizationError, AuthorizerBuilder, Fact, Rule
from conftest import SCHEMA_BY_TOOL_DICT, verify

RESOURCE_URI = "https://gateway.example/orders/mcp"
RIGHT_LIST = get_rights(None, [], "orders", ["query_orders", "refund_order"])
QUERY_ALICE = cv.ToolPolicy("orders", "query_orders", [cv.Equals(["customer"], "alice")])


@pytest.fixture
def config(config_dict, write_config):
    return load_config(write_config(config_dict))


def issue(config, approved_policy_list, right_list=RIGHT_LIST, expires_at=None):
    if expires_at is None:
        expires_at = datetime.now(tz=UTC) + timedelta(hours=1)
    return issue_token(config.get_active_signing_key(), "inspector", "alice", "orders",
                       config.get_resource_uri("orders"), right_list, approved_policy_list,
                       SCHEMA_BY_TOOL_DICT, expires_at)


def is_allowed(token, tool_name, arguments_dict, resource_uri=RESOURCE_URI):
    try:
        ts.authorize_call(token, "orders", tool_name, arguments_dict,
                          SCHEMA_BY_TOOL_DICT[("orders", tool_name)],
                          extra_fact_list=[Fact("mcp:resource({uri})", {"uri": resource_uri})])
    except AuthorizationError:
        return False
    return True


def is_listed(token, tool_name, resource_uri=RESOURCE_URI):
    try:
        ts.authorize_listing(token, "orders", tool_name,
                             SCHEMA_BY_TOOL_DICT[("orders", tool_name)], extra_fact_list=[
                                 Fact("mcp:resource({uri})", {"uri": resource_uri})])
    except AuthorizationError:
        return False
    return True


def test_token_verifies_and_carries_user(config, signing_key_pair):
    token = issue(config, [QUERY_ALICE])
    verified, root_key_id = verify(token.to_base64(), signing_key_pair)
    assert root_key_id == 1
    assert verified.block_count() == 2
    authorizer = ts.authorize_listing(verified, "orders", "query_orders",
                                      SCHEMA_BY_TOOL_DICT[("orders", "query_orders")],
                                      extra_fact_list=[
                                          Fact("mcp:resource({uri})", {"uri": RESOURCE_URI})])
    assert [fact.terms[0] for fact in authorizer.query(Rule("u($u) <- user($u)"))] == ["alice"]


def test_approved_choices_restrict_calls(config):
    token = issue(config, [QUERY_ALICE])
    assert is_allowed(token, "query_orders", {"customer": "alice"})
    assert not is_allowed(token, "query_orders", {"customer": "bob"})
    assert not is_allowed(token, "refund_order", {"order_id": "o1", "amount": 5})


def test_only_approved_tools_are_listed(config):
    token = issue(config, [QUERY_ALICE])
    assert is_listed(token, "query_orders")
    assert not is_listed(token, "refund_order")


def test_token_is_bound_to_its_server(config):
    token = issue(config, [QUERY_ALICE])
    other_uri = "https://gateway.example/billing/mcp"
    assert not is_allowed(token, "query_orders", {"customer": "alice"}, other_uri)
    assert not is_listed(token, "query_orders", other_uri)


def test_token_expires(config):
    token = issue(config, [QUERY_ALICE])
    authorizer_source = ("time({now}); mcp:server(\"orders\"); mcp:tool(\"query_orders\"); "
                         "mcp:listing(true); mcp:resource({uri}); allow if true;")
    with pytest.raises(AuthorizationError) as error_info:
        AuthorizerBuilder(authorizer_source, {
            "now": datetime.now(tz=UTC) + timedelta(hours=2), "uri": RESOURCE_URI,
        }).build(token).authorize()
    assert any(cv.is_expiry_check(check)
               for check in ts.get_failed_check_list(error_info.value))


def test_issuance_is_logged(config, caplog):
    caplog.set_level(logging.INFO, logger="agentdiet_issuer.issuance")
    token = issue(config, [QUERY_ALICE])
    message = caplog.records[-1].getMessage()
    assert "user='alice' client='inspector' server='orders' tools=['query_orders']" in message
    assert token.revocation_ids[0] in message


@pytest.mark.parametrize(("right_list", "approved_policy_list", "match"), [
    ([], [QUERY_ALICE], "no rights"),
    (RIGHT_LIST[1:], [QUERY_ALICE], "not granted to the user"),
    (RIGHT_LIST, [cv.ToolPolicy("billing", "query_orders")], "not granted to the user"),
    (RIGHT_LIST, [], "at least one ToolPolicy"),
])
def test_inconsistent_input_is_rejected(config, right_list, approved_policy_list, match):
    with pytest.raises(ValueError, match=match):
        issue(config, approved_policy_list, right_list=right_list)


@pytest.mark.parametrize("expires_at", [
    datetime.now(tz=UTC) - timedelta(minutes=1),
    datetime(2030, 1, 1),  # noqa: DTZ001 - naive on purpose
])
def test_invalid_expiry_is_rejected(config, expires_at):
    with pytest.raises(ValueError, match="expires_at"):
        issue(config, [QUERY_ALICE], expires_at=expires_at)
