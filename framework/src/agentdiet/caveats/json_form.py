"""JSON form of the caveat model, for APIs and UIs.

Intention:
    Define a JSON format for tool policies, so clients in any language can
    send them to a Python service (e.g. the ad_studio API), which parses
    them here; and tell those clients which constraints make sense for each
    argument of a tool's `inputSchema`.

Implementation details:
    - A tool policy is
      `{"server": str, "tool": str, "constraints": [constraint, ...]}`.
    - A constraint is an object with a `type` and type-specific fields;
      `path` is an `mcp:arg` path (list of keys / indexes) and `required`
      defaults to true where it applies:
        equals        {path, value, required?}
        one_of        {path, values, required?}
        at_most       {path, max, required?}
        at_least      {path, min, required?}
        between       {path, min, max, required?}
        date_range    {path, after?, before?, required?}   (RFC 3339)
        all_items_in  {path, values}
        forbid        {path, value}
    - Numeric bounds (`min`, `max`) are parsed as `Decimal` from a JSON
      number or a decimal string, so `"0.1"` stays exact. Other values are
      passed as decoded; unit conversion against the schema happens when
      the policy is compiled, as for Python-built constraints.
    - Malformed input raises `PolicyFormatError` (a `ValueError`: it is bad
      input data, not a programming error) with a message naming the field;
      schema-level validation still happens at compile time. This module is
      the authority on validity: services may describe the format with
      their own typed models (e.g. for OpenAPI), but must still parse here.
    - `get_argument_list()` flattens a tool's `inputSchema` into the
      argument paths a constraint can target, each with a `kind` and the
      constraint types offered for it (`CONSTRAINT_TYPES_BY_KIND`). Nested
      objects are walked; arrays of scalars are one `array` argument;
      arrays of objects and untyped arguments are skipped. The schema goes
      through `ts.normalize_schema` first, as for compiling, so optional
      arguments rendered as nullable unions (`int | None`) and fields of
      nested models (`$ref`) are offered.

Usage tips:
    from agentdiet.caveats import caveats as cv, json_form

    policy_list = json_form.tool_policy_list_from_json([
        {"server": "orders.b.com", "tool": "query_orders", "constraints": [
            {"type": "at_most", "path": ["amount"], "max": "100"},
        ]},
    ])
    block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)

    json_form.get_argument_list(input_schema_dict)
    # [{"path": ["amount"], "kind": "number",
    #   "constraint_types": ["equals", "one_of", "at_most", ...]}, ...]
"""

from decimal import Decimal, InvalidOperation

from agentdiet.caveats import caveats as cv
from agentdiet.tool_schema import tool_schema as ts


class PolicyFormatError(ValueError):
    """The JSON form of a tool policy is malformed."""


CONSTRAINT_TYPES_BY_KIND = {
    "string": ["equals", "one_of", "forbid"],
    "integer": ["equals", "one_of", "at_most", "at_least", "between", "forbid"],
    "number": ["equals", "one_of", "at_most", "at_least", "between", "forbid"],
    "boolean": ["equals"],
    "date-time": ["date_range"],
    "array": ["all_items_in"],
}


def tool_policy_list_from_json(json_list):
    """Return ToolPolicy objects from their JSON form."""
    if not isinstance(json_list, list):
        raise PolicyFormatError("tool policies must be a list")
    return [tool_policy_from_json(json_dict) for json_dict in json_list]


def tool_policy_from_json(json_dict):
    """Return one ToolPolicy from its JSON form."""
    _require_dict(json_dict, "tool policy")
    constraint_json_list = json_dict.get("constraints", [])
    if not isinstance(constraint_json_list, list):
        raise PolicyFormatError("'constraints' must be a list")
    return cv.ToolPolicy(
        _get_str(json_dict, "server"),
        _get_str(json_dict, "tool"),
        [constraint_from_json(constraint) for constraint in constraint_json_list],
    )


def constraint_from_json(json_dict):
    """Return one constraint object from its JSON form."""
    _require_dict(json_dict, "constraint")
    constraint_type = json_dict.get("type")
    if constraint_type not in _PARSER_BY_TYPE:
        raise PolicyFormatError(f"unknown constraint type: {constraint_type!r}")
    path_list = _get_path(json_dict)
    return _PARSER_BY_TYPE[constraint_type](json_dict, path_list)


def get_argument_list(schema_dict):
    """Return the constraint targets of a tool's inputSchema."""
    argument_list = []
    _collect_arguments(ts.normalize_schema(schema_dict), [], argument_list)
    return argument_list


def _collect_arguments(schema_dict, path_list, argument_list):
    for key, sub_schema_dict in schema_dict.get("properties", {}).items():
        if not isinstance(sub_schema_dict, dict):
            continue
        sub_path_list = path_list + [key]
        kind = _get_kind(sub_schema_dict)
        if kind == "object":
            _collect_arguments(sub_schema_dict, sub_path_list, argument_list)
            continue
        if kind is None:
            continue
        argument = {
            "path": sub_path_list,
            "kind": kind,
            "constraint_types": CONSTRAINT_TYPES_BY_KIND[kind],
        }
        if kind == "array":
            item_kind = _get_kind(ts.get_sub_schema(sub_schema_dict, [0]) or {})
            if item_kind not in ("string", "integer", "number", "boolean"):
                continue
            argument["item_kind"] = item_kind
        if "description" in sub_schema_dict:
            argument["description"] = sub_schema_dict["description"]
        argument_list.append(argument)


def _get_kind(schema_dict):
    """Return the argument kind of a sub-schema, or None if unsupported."""
    type_set = ts.get_type_set(schema_dict) - {"null"}
    if type_set == {"string"}:
        return "date-time" if schema_dict.get("format") == "date-time" else "string"
    if len(type_set) == 1:
        kind = next(iter(type_set))
        if kind in ("integer", "number", "boolean", "array", "object"):
            return kind
    if type_set == {"integer", "number"}:
        return "number"
    return None


def _require_dict(value, label):
    if not isinstance(value, dict):
        raise PolicyFormatError(f"{label} must be an object")


def _get_str(json_dict, key):
    value = json_dict.get(key)
    if not isinstance(value, str) or not value:
        raise PolicyFormatError(f"'{key}' must be a non-empty string")
    return value


def _get_path(json_dict):
    path_list = json_dict.get("path")
    is_valid = (
        isinstance(path_list, list) and path_list
        and all(isinstance(step, (str, int)) and not isinstance(step, bool)
                for step in path_list)
    )
    if not is_valid:
        raise PolicyFormatError("'path' must be a non-empty list of keys / indexes")
    return path_list


def _get_required(json_dict):
    required = json_dict.get("required", True)
    if not isinstance(required, bool):
        raise PolicyFormatError("'required' must be a boolean")
    return required


def _get_value(json_dict, key):
    if key not in json_dict:
        raise PolicyFormatError(f"missing '{key}'")
    value = json_dict[key]
    if isinstance(value, (dict, list)) or value is None:
        raise PolicyFormatError(f"'{key}' must be a string, number or boolean")
    return value


def _get_value_set(json_dict):
    value_list = json_dict.get("values")
    if not isinstance(value_list, list) or not value_list:
        raise PolicyFormatError("'values' must be a non-empty list")
    for value in value_list:
        if isinstance(value, (dict, list)) or value is None:
            raise PolicyFormatError("'values' items must be strings, numbers or booleans")
    return set(value_list)


def _get_decimal(json_dict, key, is_optional=False):
    if key not in json_dict or json_dict[key] is None:
        if is_optional:
            return None
        raise PolicyFormatError(f"missing '{key}'")
    value = json_dict[key]
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise PolicyFormatError(f"'{key}' must be a number or a decimal string")
    try:
        # str() keeps the shortest float repr, so 0.1 stays exactly 0.1
        return Decimal(str(value))
    except InvalidOperation:
        raise PolicyFormatError(f"'{key}' is not a decimal number: {value!r}") from None


def _get_date(json_dict, key):
    value = json_dict.get(key)
    if value is not None and not isinstance(value, str):
        raise PolicyFormatError(f"'{key}' must be an RFC 3339 string")
    return value


_PARSER_BY_TYPE = {
    "equals": lambda d, p: cv.Equals(p, _get_value(d, "value"), _get_required(d)),
    "one_of": lambda d, p: cv.OneOf(p, _get_value_set(d), _get_required(d)),
    "at_most": lambda d, p: cv.AtMost(p, _get_decimal(d, "max"), _get_required(d)),
    "at_least": lambda d, p: cv.AtLeast(p, _get_decimal(d, "min"), _get_required(d)),
    "between": lambda d, p: cv.Between(p, _get_decimal(d, "min"), _get_decimal(d, "max"),
                                       _get_required(d)),
    "date_range": lambda d, p: cv.DateRange(p, _get_date(d, "after"),
                                            _get_date(d, "before"), _get_required(d)),
    "all_items_in": lambda d, p: cv.AllItemsIn(p, _get_value_set(d)),
    "forbid": lambda d, p: cv.Forbid(p, _get_value(d, "value")),
}
