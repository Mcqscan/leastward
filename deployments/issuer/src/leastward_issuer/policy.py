"""
Intention:
    The operator's rights policy: which tools of which gateway server a
    signed-in user may be granted, from their identity provider (IdP)
    groups. The issuer keeps no user database: users and their groups stay
    in the IdP.

Implementation details:
    - JSON file, entries in the JSON form of the framework
      (`leastward.caveats.json_form` tool policies):
        {"default": [{"server": "orders", "tool": "query_orders"}, ...],
         "groups": {"<group>": [{"server": "orders", "tool": "refund_order"}]}}
      Both keys are optional; unknown keys are rejected. A user gets the
      union of `default` and the entries of their groups.
    - v1 grants rights only (tool level): an entry with argument constraints
      is rejected when the file is loaded.
    - without a policy file (`rights_policy` None), every signed-in user gets
      every tool of the requested server, as existing MCP servers behave.

Usage tips:
    rights_policy = load_rights_policy(Path("rights.json"))
    get_rights(rights_policy, ["support"], "orders", ["query_orders", "refund_order"])
    # [ToolPolicy("orders", "query_orders", []), ...]
    get_rights(None, [], "orders", ["query_orders"])   # every tool
"""

import json
from dataclasses import dataclass

from leastward.caveats import caveats as cv
from leastward.caveats import json_form


class RightsPolicyError(ValueError):
    """The rights policy file does not have the expected structure (a `ValueError`)."""


@dataclass(frozen=True)
class RightsPolicy:
    """Granted (server, tool) pairs, for everyone and per IdP group."""

    default_tool_set: frozenset
    tool_set_by_group_dict: dict


def load_rights_policy(path):
    """Read and validate a rights policy file.

    Args:
        path (Path): Path to the JSON policy file.

    Returns:
        RightsPolicy: The validated policy.

    Raises:
        RightsPolicyError: The file does not have the expected structure, or
            an entry carries argument constraints.
        json.JSONDecodeError: The file is not valid JSON.
        OSError: The file cannot be read.
    """
    with path.open(encoding="utf-8") as policy_file:
        data_dict = json.load(policy_file)
    if not isinstance(data_dict, dict):
        raise RightsPolicyError(f"{path}: must be an object")
    unknown_list = sorted(data_dict.keys() - {"default", "groups"})
    if unknown_list:
        raise RightsPolicyError(f"{path}: unknown keys {unknown_list!r}")
    default_tool_set = _load_tool_set(data_dict.get("default", []), f"{path}: default")
    group_dict = data_dict.get("groups", {})
    if not isinstance(group_dict, dict):
        raise RightsPolicyError(f"{path}: 'groups' must be an object")
    tool_set_by_group_dict = {
        group: _load_tool_set(entry_list, f"{path}: groups.{group}")
        for group, entry_list in group_dict.items()
    }
    return RightsPolicy(default_tool_set, tool_set_by_group_dict)


def get_rights(rights_policy, group_list, server_name, tool_name_list):
    """Return the tools of a server a user may be granted.

    A user gets the union of `default` and the entries of their groups.
    Entries naming tools the server does not have are ignored: rights are
    computed against the server's current tool list.

    Args:
        rights_policy (RightsPolicy | None): Operator policy; None grants
            every tool.
        group_list (list[str]): The user's IdP groups.
        server_name (str): Gateway name of the requested server.
        tool_name_list (list[str]): The server's current tools.

    Returns:
        list[ToolPolicy]: One policy without constraints per granted tool,
        in `tool_name_list` order.
    """
    if rights_policy is None:
        granted_tool_set = {(server_name, tool_name) for tool_name in tool_name_list}
    else:
        granted_tool_set = set(rights_policy.default_tool_set)
        for group in group_list:
            granted_tool_set |= rights_policy.tool_set_by_group_dict.get(group, frozenset())
    return [cv.ToolPolicy(server=server_name, tool=tool_name) for tool_name in tool_name_list
            if (server_name, tool_name) in granted_tool_set]


def _load_tool_set(entry_list, where):
    """Return the (server, tool) pairs of a list of rights entries."""
    try:
        tool_policy_list = json_form.tool_policy_list_from_json(entry_list)
    except ValueError as error:
        raise RightsPolicyError(f"{where}: {error}") from None
    for tool_policy in tool_policy_list:
        if tool_policy.constraints:
            raise RightsPolicyError(f"{where}: {tool_policy.server}/"
                                    f"{tool_policy.tool}: argument constraints are not "
                                    "supported in rights (v1)")
    return frozenset((tool_policy.server, tool_policy.tool)
                     for tool_policy in tool_policy_list)
