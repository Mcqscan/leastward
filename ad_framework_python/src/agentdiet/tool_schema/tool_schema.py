"""
Implementation details:
    - public API, defined first in decreasing order of expected use:
      `authorize_call`, `get_fact_list`, `get_policy_list`,
      `get_authorizer_source`, `build_authorizer_builder`; `_`-prefixed
      functions below them are internal helpers of the JSON-to-facts
      projection.
    - `mcp:arg` paths are arrays of keys / indexes (e.g. `["items", 0]`);
      JSON `null` is written as a literal `null` (biscuit_auth rejects None).
    - JSON numbers typed `number` (or python floats) become strings: biscuit
      has no float type (temporary choice).
    - strings with `format: date-time` become aware datetimes (Datalog dates).
    - sub-schemas come from `properties`, then `additionalProperties`, then
      `items`; a missing sub-schema is an empty dict.
    - default policies: allow when the token grants `right(server, tool)`,
      otherwise deny.
    - all dynamic values go through biscuit_auth parameters (no string
      formatting of Datalog).
    - `authorize_call()` takes an already verified `Biscuit`: key selection
      (root key id) and revocation checks belong to the request layer. It
      raises on deny, like `Authorizer.authorize()`, and returns the
      `Authorizer`; `policy_list` defaults to `get_policy_list()`.

Usage tips:
    from biscuit_auth import Biscuit
    from agentdiet.tool_schema import tool_schema as ts

    token = Biscuit.from_base64(token_b64, root_public_key)
    # raises on deny; treat any error as deny
    ts.authorize_call(token, "orders.b.com", "query_orders",
                      arguments_dict, input_schema_dict)

    # inspect the projected Datalog without authorizing
    fact_list = ts.get_fact_list("orders.b.com", "query_orders",
                                 arguments_dict, input_schema_dict)
    print(ts.get_authorizer_source(fact_list, ts.get_policy_list()))

    `arguments_dict` is `params.arguments` of the JSON-RPC request;
    `input_schema_dict` is the tool's `inputSchema` from `tools/list`.
    Runnable end-to-end example: `uv run python examples/tool_schema_demo.py`.
"""

from datetime import datetime, timezone

from biscuit_auth import AuthorizerBuilder, Fact, Policy


def authorize_call(token, server_name, tool_name, arguments_dict, schema_dict,
                   policy_list=None):
    """authorize one tools/call against a verified token; raise on deny.

    return the Authorizer, e.g. for queries or audit snapshots.
    """
    if policy_list is None:
        policy_list = get_policy_list()
    fact_list = get_fact_list(server_name, tool_name, arguments_dict, schema_dict)
    authorizer = build_authorizer_builder(fact_list, policy_list).build(token)
    authorizer.authorize()
    return authorizer


def get_fact_list(server_name, tool_name, arguments_dict, schema_dict):
    """return context facts and argument facts for one tools/call."""
    fact_list = [
        Fact("mcp:server({name})", {"name": server_name}),
        Fact("mcp:tool({name})", {"name": tool_name}),
        Fact("time({now})", {"now": datetime.now(tz=timezone.utc)}),
    ]
    for key, value in arguments_dict.items():
        child_schema_dict = _get_property_schema(schema_dict, key)
        _collect_arg_facts(value, child_schema_dict, [key], fact_list)
    return fact_list


def get_policy_list():
    """return the authorizer policies, most specific first."""
    return [
        Policy("allow if mcp:server($s), mcp:tool($t), right($s, $t)"),
        Policy("deny if true"),
    ]


def get_authorizer_source(fact_list, policy_list):
    """render facts and policies as Datalog source, for inspection only."""
    statement_list = [str(fact) for fact in fact_list]
    statement_list += [str(policy) for policy in policy_list]
    return "".join(statement + ";\n" for statement in statement_list)


def build_authorizer_builder(fact_list, policy_list):
    """return an AuthorizerBuilder holding the given facts and policies."""
    builder = AuthorizerBuilder()
    for fact in fact_list:
        builder.add_fact(fact)
    for policy in policy_list:
        builder.add_policy(policy)
    return builder


def _get_property_schema(schema_dict, key):
    """return the sub-schema of an object property, or an empty dict."""
    property_dict = schema_dict.get("properties", {})
    if key in property_dict:
        return property_dict[key]
    additional = schema_dict.get("additionalProperties")
    if isinstance(additional, dict):
        return additional
    return {}


def _get_item_schema(schema_dict):
    """return the sub-schema of array items, or an empty dict."""
    items = schema_dict.get("items")
    if isinstance(items, dict):
        return items
    return {}


def _parse_date_time(value):
    """parse an RFC 3339 string into an aware datetime."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError(f"date-time without timezone: {value!r}")
    return parsed


def _convert_leaf_value(value, schema_dict):
    """convert a JSON leaf into the python value sent to biscuit_auth."""
    # bool must be tested before int: bool is a subclass of int
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if schema_dict.get("type") == "number" or isinstance(value, float):
            # temporary choice: biscuit has no float type
            return str(value)
        return value
    if isinstance(value, str):
        if schema_dict.get("format") == "date-time":
            return _parse_date_time(value)
        return value
    raise TypeError(f"unsupported JSON leaf type: {type(value).__name__}")


def _collect_arg_facts(value, schema_dict, path_list, fact_list):
    """append one mcp:arg fact per leaf of value to fact_list."""
    if isinstance(value, dict):
        for key, child in value.items():
            child_schema_dict = _get_property_schema(schema_dict, key)
            _collect_arg_facts(child, child_schema_dict, path_list + [key], fact_list)
        return
    if isinstance(value, list):
        item_schema_dict = _get_item_schema(schema_dict)
        for index, child in enumerate(value):
            _collect_arg_facts(child, item_schema_dict, path_list + [index], fact_list)
        return
    if value is None:
        fact_list.append(Fact("mcp:arg({path}, null)", {"path": path_list}))
        return
    leaf = _convert_leaf_value(value, schema_dict)
    fact_list.append(Fact("mcp:arg({path}, {value})", {"path": path_list, "value": leaf}))
