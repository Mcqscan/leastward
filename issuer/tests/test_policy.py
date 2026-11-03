"""
Intention:
    Tests for the operator rights policy: every tool without a policy file,
    the union of `default` and the user's groups, tools the server does not
    have, and the `RightsPolicyError`s for a malformed file and for entries
    with argument constraints (not in v1).

Implementation details:
    - policy files are written to the pytest `tmp_path`.

Usage tips:
    uv run pytest tests/test_policy.py -v
"""

import json

import pytest

from agentdiet_issuer.policy import RightsPolicyError, get_rights, load_rights_policy

TOOL_NAME_LIST = ["query_orders", "refund_order", "delete_orders"]


def write_policy(tmp_path, data):
    path = tmp_path / "rights.json"
    path.write_text(json.dumps(data))
    return path


def get_tool_name_list(right_list):
    return [right.tool_name for right in right_list]


def test_no_policy_grants_every_tool():
    right_list = get_rights(None, [], "orders", TOOL_NAME_LIST)
    assert get_tool_name_list(right_list) == TOOL_NAME_LIST
    assert all(right.server_name == "orders" and not right.constraint_list
               for right in right_list)


def test_default_and_group_rights_are_united(tmp_path):
    rights_policy = load_rights_policy(write_policy(tmp_path, {
        "default": [{"server": "orders", "tool": "query_orders"}],
        "groups": {
            "support": [{"server": "orders", "tool": "refund_order"}],
            "admin": [{"server": "orders", "tool": "delete_orders"}],
            "billing": [{"server": "billing", "tool": "refund_order"}],
        },
    }))
    assert get_tool_name_list(get_rights(rights_policy, [], "orders", TOOL_NAME_LIST)) == [
        "query_orders"]
    assert get_tool_name_list(get_rights(rights_policy, ["support", "unknown"], "orders",
                                         TOOL_NAME_LIST)) == ["query_orders", "refund_order"]
    assert get_tool_name_list(get_rights(rights_policy, ["billing"], "orders",
                                         TOOL_NAME_LIST)) == ["query_orders"]


def test_tools_missing_on_server_are_ignored(tmp_path):
    rights_policy = load_rights_policy(write_policy(tmp_path, {
        "default": [{"server": "orders", "tool": "export_orders"},
                    {"server": "orders", "tool": "query_orders"}],
    }))
    assert get_tool_name_list(get_rights(rights_policy, [], "orders", TOOL_NAME_LIST)) == [
        "query_orders"]


@pytest.mark.parametrize(("data", "match"), [
    ([], "must be an object"),
    ({"everyone": []}, "unknown keys"),
    ({"groups": []}, "'groups' must be an object"),
    ({"default": [{"server": "orders"}]}, "'tool' must be a non-empty string"),
    ({"default": [{"server": "orders", "tool": "query_orders", "constraints": [
        {"type": "equals", "path": ["customer"], "value": "alice"}]}]},
     "argument constraints are not supported"),
])
def test_invalid_policy(tmp_path, data, match):
    with pytest.raises(RightsPolicyError, match=match):
        load_rights_policy(write_policy(tmp_path, data))
