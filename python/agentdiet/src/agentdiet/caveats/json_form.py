"""JSON form of the caveat model, for APIs and UIs.

Intention:
    Define a JSON format for tool policies, so clients in any language can
    send them to a Python service (e.g. the Studio API), which parses
    them here; and tell those clients which constraints make sense for each
    argument of a tool's `inputSchema`, which ones are suggested, and which
    arguments look sensitive but are left unconstrained.

Implementation details:
    - A tool policy is
      `{"server": str, "tool": str, "constraints": [constraint, ...]}`.
    - A constraint is an object with a `type` and type-specific fields;
      `path` is an `mcp:arg` path (list of keys / indexes from 0 to
      2^53 - 1) and `required` defaults to true where it applies:
        equals                {path, value, required?}
        one_of                {path, values, required?}
        at_most               {path, max, required?}
        at_least              {path, min, required?}
        between               {path, min, max, required?}
        date_range            {path, after?, before?, required?}   (RFC 3339)
        all_items_in          {path, values}
        forbid                {path, value}
        email_in_domain       {path, domains, include_subdomains?, required?}
        email_list_in_domain  {path, domains, include_subdomains?, required?}
        url_host_in           {path, hosts, include_subdomains?, schemes?,
                               ports?, default_scheme?, required?}
        path_beneath          {path, root, required?}
        name_prefix           {path, prefix, required?}
        max_length            {path, max, required?}   (UTF-8 bytes)
        max_items             {path, max}
        absent                {path}
    - Numeric bounds (`min`, `max`) are parsed as `Decimal` from a JSON
      number or a decimal string, so `"0.1"` stays exact. A decimal string
      is ASCII digits with an optional leading `-` and an optional
      fraction (`.` then ASCII digits): no spaces, `_`, exponent, other
      digits, `NaN` or `Infinity`; it is read by its exact value
      (`"1.0000000"` is integral). Counts (the `max` of `max_length` and
      `max_items`, from 0 to 2^53 - 1), path indexes and ports are
      integral JSON numbers, read by value: `5.0` is 5, as a parser
      reading numbers as doubles sees it; booleans are refused. Other
      values are passed as decoded; unit conversion against the schema
      happens when the policy is compiled, as for Python-built
      constraints. `values` holding more than one kind of value (strings,
      numbers, booleans) is refused, before any schema is read: a Biscuit
      set holds one type of term, and a Python set would merge `true`
      with `1`.
    - Keys other than the ones above are refused
      (`TOOL_POLICY_KEY_SET`, `CONSTRAINT_KEY_SET_BY_TYPE`): a typo such as
      `"constriants"` or `"maximum"` would otherwise drop a restriction
      silently. `agentdiet.caveats.policy_models` describes the same keys.
    - Malformed input raises `PolicyFormatError` (an `errors.PolicyError`,
      so a `ValueError`: it is bad input data, not a programming error)
      with a message naming the field, also for parameters the constraints
      refuse (a domain that is not ASCII, a relative root). Its `code` is
      `json_form`, or the constraint's own code for a parameter it refuses
      (`parameter_rule`, `parameter_grammar`). Schema-level validation still
      happens at compile time. This module is the authority on validity:
      services may describe the format with their own typed models (e.g.
      for OpenAPI), but must still parse here.
    - `constraint_to_json()` is the inverse of `constraint_from_json()`, e.g.
      to show or compare a constraint read back from a block
      (`agentdiet.caveats.decompiler`): every key of its type, defaults
      included (`ports`, `default_scheme` and the bounds of `date_range`
      only when set);
      `values` in the order of refusals and listings (`cv.sort_values`:
      booleans, numbers by value, strings by code point, date-times by
      time); bounds (`min`, `max`) as an int
      when integral, otherwise as a canonical decimal string, exact
      (`"12.5"`, and `"7.5"` for `"007.50"`); values as JSON numbers (a
      decimal string would read as a string value: on a number argument,
      the compiler refuses it); dates as RFC 3339 strings, UTC ones with
      `Z`. `tool_policy_to_json()` does the same for a tool policy
      (`server`, `tool`, `constraints`), e.g. for audit events, and
      `get_constraint_type()` gives the `type` of a constraint object.
    - `get_argument_list()` lists the argument paths a constraint can
      target, each with a `kind`, its `format` (and `item_format` for
      arrays) when the schema declares one, the constraint types offered
      for it, the suggested ones, and its `description`. It is derived
      from the argument summary (`ts.get_argument_summary`, the paths the
      schema hash binds), keeping the paths of named properties whose
      parents are objects: nested objects are walked; arrays of scalars
      are one `array` argument; `additionalProperties` paths, items of
      arrays of objects and untyped arguments are left out. The summary
      reads the normalized schema, as for compiling, so optional
      arguments rendered as nullable unions (`int | None`) and fields of
      nested models (`$ref`) are offered.
    - offers depend on the kind only (`CONSTRAINT_TYPES_BY_KIND`; arrays of
      strings also get `ITEM_CONSTRAINT_TYPES_BY_KIND["string"]`, checked on
      every item). `forbid` is not offered for strings: it is bypassed by a
      variant of the value (letter case, spaces); it is still parsed.
      `absent` is not offered (no kind lists it): a grant
      writer that knows an argument must stay unset writes it directly.
    - `suggested_types` lists, in order and without duplicates, the types
      suggested by the argument's `format` (`email`, `idn-email`; `uri`,
      `iri`, `url`), by its name (`to`, `cc`, `bcc`, `recipient*`, `email`;
      `url`, `uri`, `link`, `endpoint`, `webhook*`; `path`, `file*`, `dir`,
      `directory`, `folder`; `branch`, `ref`, `head`, `base`), then by its
      kind. Names are split into words (`snake_case`, `camelCase`). Each
      entry is `{"type", "reason"}` with `reason` one of `format`, `name`,
      `kind`. Suggestions never apply a constraint by themselves.
    - `get_unconstrained_argument_list()` reports the arguments with a
      `format` or `name` suggestion and no constraint on their path but a
      size bound (`max_items`, `max_length`), for a notice before approval ("`cc` looks like a recipient and is not
      limited") or a planner's grant check.

Usage tips:
    from agentdiet.caveats import caveats as cv, json_form

    policy_list = json_form.tool_policy_list_from_json([
        {"server": "orders.b.com", "tool": "query_orders", "constraints": [
            {"type": "at_most", "path": ["amount"], "max": "100"},
        ]},
        {"server": "mail.b.com", "tool": "send_email", "constraints": [
            {"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"]},
        ]},
    ])
    block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)

    json_form.constraint_to_json(cv.AtMost(["amount"], Decimal("12.5")))
    # {"type": "at_most", "path": ["amount"], "max": 12.5, "required": True}

    json_form.get_argument_list(input_schema_dict)
    # [{"path": ["to"], "kind": "array", "item_kind": "string",
    #   "constraint_types": ["all_items_in", "max_items", "email_in_domain", ...],
    #   "suggested_types": [{"type": "email_in_domain", "reason": "name"},
    #                       {"type": "all_items_in", "reason": "kind"}, ...]}, ...]

    json_form.get_unconstrained_argument_list(policy_list, schema_by_tool_dict)
    # [{"server": "mail.b.com", "tool": "send_email", "path": ["cc"],
    #   "suggested_types": [{"type": "email_in_domain", "reason": "name"}]}]
"""

import math
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import errors as er
from agentdiet.tool_schema import tool_schema as ts


class PolicyFormatError(er.PolicyError):
    """The JSON form of a tool policy is malformed, or a constraint refuses a parameter.

    `code` is `json_form`, or the code of the constraint's own refusal
    (`parameter_rule`, `parameter_grammar`).
    """

    def __init__(self, message, code=er.JSON_FORM):
        super().__init__(code, message)


# keys of a tool policy, and of each constraint type besides `type` and
# `path`; any other key is refused
TOOL_POLICY_KEY_SET = frozenset({"server", "tool", "constraints"})
CONSTRAINT_KEY_SET_BY_TYPE = {
    constraint_type: frozenset({"type", "path", *key_list})
    for constraint_type, key_list in {
        "equals": ["value", "required"],
        "one_of": ["values", "required"],
        "at_most": ["max", "required"],
        "at_least": ["min", "required"],
        "between": ["min", "max", "required"],
        "date_range": ["after", "before", "required"],
        "all_items_in": ["values"],
        "forbid": ["value"],
        "email_in_domain": ["domains", "include_subdomains", "required"],
        "email_list_in_domain": ["domains", "include_subdomains", "required"],
        "url_host_in": ["hosts", "include_subdomains", "schemes", "ports", "default_scheme",
                        "required"],
        "path_beneath": ["root", "required"],
        "name_prefix": ["prefix", "required"],
        "max_length": ["max", "required"],
        "max_items": ["max"],
        "absent": [],
    }.items()
}
CONSTRAINT_TYPES_BY_KIND = {
    "string": ["equals", "one_of", "email_in_domain", "email_list_in_domain", "url_host_in",
               "path_beneath", "name_prefix", "max_length"],
    "integer": ["equals", "one_of", "at_most", "at_least", "between", "forbid"],
    "number": ["equals", "one_of", "at_most", "at_least", "between", "forbid"],
    "boolean": ["equals"],
    "date-time": ["date_range"],
    "array": ["all_items_in", "max_items"],
}
# types an array also gets for its items, by item kind
ITEM_CONSTRAINT_TYPES_BY_KIND = {
    "string": ["email_in_domain", "url_host_in", "path_beneath", "name_prefix"],
}

_EMAIL_FORMAT_SET = {"email", "idn-email"}
_URL_FORMAT_SET = {"uri", "iri", "url"}
_RECIPIENT_NAME_SET = {"to", "cc", "bcc"}
_EMAIL_WORD_SET = {"email", "emails"}
_URL_WORD_SET = {"url", "urls", "uri", "uris", "link", "links", "endpoint", "endpoints",
                 "href"}
_PATH_WORD_SET = {"path", "paths", "dir", "dirs", "directory", "directories", "folder",
                  "folders"}
_BRANCH_NAME_SET = {"branch", "ref", "head", "base"}
_BRANCH_WORD_SET = {"branch", "branches"}
_KIND_SUGGESTION_BY_KIND = {
    "string": ["one_of"],
    "integer": ["at_most"],
    "number": ["at_most"],
    "boolean": ["equals"],
    "date-time": ["date_range"],
    "array": ["all_items_in", "max_items"],
}
_WORD_PATTERN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+")
# a decimal string: ASCII digits, an optional sign and fraction, nothing else
_DECIMAL_PATTERN = re.compile(r"-?[0-9]+(?:\.[0-9]+)?")


def tool_policy_list_from_json(json_list):
    """Return ToolPolicy objects from their JSON form."""
    if not isinstance(json_list, list):
        raise PolicyFormatError("tool policies must be a list")
    return [tool_policy_from_json(json_dict) for json_dict in json_list]


def tool_policy_from_json(json_dict):
    """Return one ToolPolicy from its JSON form."""
    _require_dict(json_dict, "tool policy")
    _require_known_keys(json_dict, TOOL_POLICY_KEY_SET, "tool policy")
    constraint_json_list = json_dict.get("constraints", [])
    if not isinstance(constraint_json_list, list):
        raise PolicyFormatError("'constraints' must be a list")
    server_name = _get_str(json_dict, "server")
    tool_name = _get_str(json_dict, "tool")
    constraint_list = [constraint_from_json(constraint) for constraint in constraint_json_list]
    try:
        return cv.ToolPolicy(server_name, tool_name, constraint_list)
    # names refused by the policy's own validation
    except ValueError as error:
        raise PolicyFormatError(str(error), _get_code(error)) from None


def constraint_from_json(json_dict):
    """Return one constraint object from its JSON form."""
    _require_dict(json_dict, "constraint")
    constraint_type = json_dict.get("type")
    # a list or an object is unhashable: test the type before the lookup
    if not isinstance(constraint_type, str) or constraint_type not in _PARSER_BY_TYPE:
        raise PolicyFormatError(f"unknown constraint type: {constraint_type!r}")
    _require_known_keys(json_dict, CONSTRAINT_KEY_SET_BY_TYPE[constraint_type],
                        constraint_type)
    path_list = _get_path(json_dict)
    try:
        return _PARSER_BY_TYPE[constraint_type](json_dict, path_list)
    except PolicyFormatError:
        raise
    # parameters refused by a constraint's own validation
    except ValueError as error:
        raise PolicyFormatError(f"{constraint_type}: {error}", _get_code(error)) from None


def tool_policy_to_json(tool_policy):
    """Return the JSON form of one ToolPolicy (see the module docstring)."""
    return {"server": tool_policy.server_name, "tool": tool_policy.tool_name,
            "constraints": [constraint_to_json(constraint)
                            for constraint in tool_policy.constraint_list]}


def get_constraint_type(constraint):
    """Return the `type` of a constraint object in the JSON form, e.g. `at_most`."""
    for constraint_type, (constraint_class, _) in _FIELD_BY_TYPE.items():
        if type(constraint) is constraint_class:
            return constraint_type
    raise TypeError(f"not a constraint: {constraint!r}")


def constraint_to_json(constraint):
    """Return the JSON form of one constraint object (see the module docstring)."""
    constraint_type = get_constraint_type(constraint)
    json_dict = {"type": constraint_type, "path": list(constraint.path_list)}
    for key, attribute in _FIELD_BY_TYPE[constraint_type][1]:
        value = getattr(constraint, attribute)
        if value is None and key in ("after", "before", "ports", "default_scheme"):
            continue
        if key in ("min", "max") and isinstance(value, Decimal):
            json_dict[key] = _decimal_to_json(value)
        else:
            json_dict[key] = _value_to_json(value, sort=key == "values")
    return json_dict


def get_argument_list(schema_dict):
    """Return the constraint targets of a tool's inputSchema (see the module docstring)."""
    summary_list = ts.get_argument_summary(schema_dict)
    entry_by_path = {tuple(entry["path"]): entry for entry in summary_list}
    normalized_dict = ts.normalize_schema(schema_dict)
    argument_list = []
    for entry in summary_list:
        argument = _get_argument(entry, entry_by_path, normalized_dict)
        if argument is not None:
            argument_list.append(argument)

    return argument_list


def get_unconstrained_argument_list(tool_policy_list, schema_by_tool_dict):
    """Return the arguments that look sensitive and have no constraint.

    Args:
        tool_policy_list (list[ToolPolicy]): Policies to check.
        schema_by_tool_dict (dict): Maps `(server_name, tool_name)` to the
            tool's `inputSchema`; tools without a schema are skipped.

    Returns:
        list[dict]: `{"server", "tool", "path", "suggested_types"}` per
        argument with a `format` or `name` suggestion and no constraint on
        exactly its path other than `MaxItems` or `MaxLength` (a size bound
        does not limit what it holds); `suggested_types` keeps those
        suggestions only.
    """
    result_list = []
    for tool_policy in tool_policy_list:
        key = (tool_policy.server_name, tool_policy.tool_name)
        if key not in schema_by_tool_dict:
            continue
        # a size bound does not limit what the argument holds
        constrained_path_set = {tuple(constraint.path_list)
                                for constraint in tool_policy.constraint_list
                                if not isinstance(constraint, (cv.MaxItems, cv.MaxLength))}
        for argument in get_argument_list(schema_by_tool_dict[key]):
            suggestion_list = [suggestion for suggestion in argument["suggested_types"]
                               if suggestion["reason"] != "kind"]
            if suggestion_list and tuple(argument["path"]) not in constrained_path_set:
                result_list.append({
                    "server": tool_policy.server_name,
                    "tool": tool_policy.tool_name,
                    "path": argument["path"],
                    "suggested_types": suggestion_list,
                })

    return result_list


def _get_argument(entry, entry_by_path, schema_dict):
    """Return the argument of one summary entry, or None if not offered.

    Offered: paths of named properties only, every parent an object;
    objects themselves (their properties are offered), untyped arguments
    and arrays of other than scalars are not.
    """
    path_list = entry["path"]
    if not all(isinstance(step, str) for step in path_list):
        return None
    for length in range(1, len(path_list)):
        if _get_kind(entry_by_path[tuple(path_list[:length])]) != "object":
            return None
    kind = _get_kind(entry)
    if kind in (None, "object"):
        return None

    argument = {"path": list(path_list), "kind": kind}
    constraint_type_list = list(CONSTRAINT_TYPES_BY_KIND[kind])
    item_kind = None
    item_format = None
    if kind == "array":
        item_entry = entry_by_path.get((*path_list, 0))
        item_kind = None if item_entry is None else _get_kind(item_entry)
        if item_kind not in ("string", "integer", "number", "boolean"):
            return None
        argument["item_kind"] = item_kind
        constraint_type_list += ITEM_CONSTRAINT_TYPES_BY_KIND.get(item_kind, [])
        item_format = item_entry.get("format")
        if item_format is not None:
            argument["item_format"] = item_format

    argument_format = entry.get("format")
    if argument_format is not None:
        argument["format"] = argument_format
    argument["constraint_types"] = constraint_type_list
    argument["suggested_types"] = _get_suggestion_list(
        path_list[-1], kind, item_kind, argument_format if kind == "string" else item_format)
    sub_schema_dict = ts.get_sub_schema(schema_dict, path_list)
    if "description" in sub_schema_dict:
        argument["description"] = sub_schema_dict["description"]
    return argument


def _get_kind(entry):
    """Return the argument kind of a summary entry, or None if unsupported."""
    type_set = set(entry["type"]) - {"null"}
    if type_set == {"string"}:
        return "date-time" if entry.get("format") == "date-time" else "string"
    if len(type_set) == 1:
        kind = next(iter(type_set))
        if kind in ("integer", "number", "boolean", "array", "object"):
            return kind
    if type_set == {"integer", "number"}:
        return "number"
    return None


def _get_suggestion_list(name, kind, item_kind, string_format):
    """Return the suggested types of an argument, by format, name, then kind.

    string_format: the format of the string itself, or of the items of an
    array of strings; None otherwise.
    """
    is_string_like = kind == "string" or item_kind == "string"
    suggestion_list = []
    if is_string_like:
        for constraint_type in _get_format_type_list(string_format):
            suggestion_list.append({"type": constraint_type, "reason": "format"})
        for constraint_type in _get_name_type_list(name):
            suggestion_list.append({"type": constraint_type, "reason": "name"})
    for constraint_type in _KIND_SUGGESTION_BY_KIND[kind]:
        suggestion_list.append({"type": constraint_type, "reason": "kind"})

    # an array checks its items: only the item types it is offered
    if kind == "array":
        offered_set = set(CONSTRAINT_TYPES_BY_KIND["array"])
        offered_set |= set(ITEM_CONSTRAINT_TYPES_BY_KIND.get(item_kind, []))
        suggestion_list = [suggestion for suggestion in suggestion_list
                           if suggestion["type"] in offered_set]

    seen_set = set()
    result_list = []
    for suggestion in suggestion_list:
        if suggestion["type"] not in seen_set:
            seen_set.add(suggestion["type"])
            result_list.append(suggestion)
    return result_list


def _get_format_type_list(string_format):
    if string_format in _EMAIL_FORMAT_SET:
        return ["email_in_domain", "email_list_in_domain"]
    if string_format in _URL_FORMAT_SET:
        return ["url_host_in"]
    return []


def _get_name_type_list(name):
    word_list = [word.lower() for word in _WORD_PATTERN.findall(name)]
    lower_name = name.lower()
    type_list = []
    if (lower_name in _RECIPIENT_NAME_SET or set(word_list) & _EMAIL_WORD_SET
            or any(word.startswith("recipient") for word in word_list)):
        type_list += ["email_in_domain", "email_list_in_domain"]
    if set(word_list) & _URL_WORD_SET or any(word.startswith("webhook") for word in word_list):
        type_list.append("url_host_in")
    if set(word_list) & _PATH_WORD_SET or any(word.startswith("file") for word in word_list):
        type_list.append("path_beneath")
    if lower_name in _BRANCH_NAME_SET or set(word_list) & _BRANCH_WORD_SET:
        type_list.append("name_prefix")
    return type_list


def _get_code(error):
    """Return the code of a refusal raised by a constraint, `json_form` if it has none."""
    return error.code if isinstance(error, er.PolicyError) else er.JSON_FORM


def _require_dict(value, label):
    if not isinstance(value, dict):
        raise PolicyFormatError(f"{label} must be an object")


def _require_known_keys(json_dict, key_set, label):
    unknown_key_list = sorted(str(key) for key in json_dict.keys() - key_set)
    if unknown_key_list:
        raise PolicyFormatError(f"{label}: unknown keys {unknown_key_list}")


def _get_str(json_dict, key):
    value = json_dict.get(key)
    if not isinstance(value, str) or not value:
        raise PolicyFormatError(f"'{key}' must be a non-empty string")
    return value


def _get_optional_str(json_dict, key):
    if json_dict.get(key) is None:
        return None
    return _get_str(json_dict, key)


def _get_str_list(json_dict, key, default=None):
    if key not in json_dict and default is not None:
        return list(default)
    value_list = json_dict.get(key)
    is_valid = (isinstance(value_list, list) and value_list
                and all(isinstance(value, str) and value for value in value_list))
    if not is_valid:
        raise PolicyFormatError(f"'{key}' must be a non-empty list of non-empty strings")
    return value_list


def _get_bool(json_dict, key, default):
    value = json_dict.get(key, default)
    if not isinstance(value, bool):
        raise PolicyFormatError(f"'{key}' must be a boolean")
    return value


def _get_count(json_dict, key):
    value = _to_integer(json_dict.get(key))
    if value is None or not 0 <= value <= ts.MAX_SAFE_INTEGER:
        raise PolicyFormatError(f"'{key}' must be an integer from 0 to 2^53 - 1")
    return value


def _get_port_list(json_dict, key):
    if json_dict.get(key) is None:
        return None
    value_list = json_dict[key]
    is_valid = (isinstance(value_list, list) and value_list
                and all(_to_integer(value) is not None for value in value_list))
    if not is_valid:
        raise PolicyFormatError(f"'{key}' must be a non-empty list of integers")
    return [_to_integer(value) for value in value_list]


def _get_path(json_dict):
    path_list = json_dict.get("path")
    is_valid = (
        isinstance(path_list, list) and path_list
        and all(isinstance(step, str) or _is_index(step) for step in path_list)
    )
    if not is_valid:
        raise PolicyFormatError("'path' must be a non-empty list of keys / indexes "
                                "(integers from 0 to 2^53 - 1)")
    return [step if isinstance(step, str) else _to_integer(step) for step in path_list]


def _is_index(step):
    """Return whether a path step is an index the projection can emit."""
    index = _to_integer(step)
    return index is not None and 0 <= index <= ts.MAX_SAFE_INTEGER


def _to_integer(value):
    """Return an integral JSON number as an int (`5.0` is 5), or None.

    By value, as the projection reads numbers: a parser reading JSON
    numbers as doubles cannot tell `5.0` from `5`. Booleans are not
    numbers, although Python's `True` is an int.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def _get_required(json_dict):
    return _get_bool(json_dict, "required", True)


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

    # a Biscuit set holds one type of term; a Python set also merges true
    # with 1 and false with 0
    if cv.has_mixed_kinds(value_list):
        raise PolicyFormatError("'values' must be strings only, numbers only or booleans only")
    return set(value_list)


def _get_decimal(json_dict, key, is_optional=False):
    if key not in json_dict or json_dict[key] is None:
        if is_optional:
            return None
        raise PolicyFormatError(f"missing '{key}'")
    value = json_dict[key]
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise PolicyFormatError(f"'{key}' must be a number or a decimal string")
    if isinstance(value, str) and not _DECIMAL_PATTERN.fullmatch(value):
        raise PolicyFormatError(f"'{key}' is not a decimal number: {value!r}")
    try:
        # str() keeps the shortest float repr, so 0.1 stays exactly 0.1
        decimal_value = Decimal(str(value))
    except InvalidOperation:
        raise PolicyFormatError(f"'{key}' is not a decimal number: {value!r}") from None
    if not decimal_value.is_finite():
        raise PolicyFormatError(f"'{key}' is not a decimal number: {value!r}")
    return decimal_value


def _get_date(json_dict, key):
    value = json_dict.get(key)
    if value is not None and not isinstance(value, str):
        raise PolicyFormatError(f"'{key}' must be an RFC 3339 string")
    return value


def _decimal_to_json(value):
    """Return a bound as an int when integral, else as a canonical decimal string.

    Canonical: no exponent, no leading zero before the units, no trailing
    zero in the fraction (`Decimal("007.50")` -> `"7.5"`).
    """
    if value == value.to_integral_value():
        return int(value)
    # normalize() would round to the context's 28 digits; format() does not
    return format(value, "f").rstrip("0")


def _value_to_json(value, sort=False):
    """Return a constraint field as a JSON value (see the module docstring)."""
    if isinstance(value, (set, frozenset, list, tuple)):
        item_list = cv.sort_values(value) if sort else value
        return [_value_to_json(item) for item in item_list]
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, datetime):
        if value.utcoffset() is not None and not value.utcoffset():
            return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
        return value.isoformat()
    return value


# per type: the constraint class, then (JSON key, attribute) per field
_FIELD_BY_TYPE = {
    "equals": (cv.Equals, [("value", "value"), ("required", "required")]),
    "one_of": (cv.OneOf, [("values", "value_set"), ("required", "required")]),
    "at_most": (cv.AtMost, [("max", "max_value"), ("required", "required")]),
    "at_least": (cv.AtLeast, [("min", "min_value"), ("required", "required")]),
    "between": (cv.Between, [("min", "min_value"), ("max", "max_value"),
                             ("required", "required")]),
    "date_range": (cv.DateRange, [("after", "after"), ("before", "before"),
                                  ("required", "required")]),
    "all_items_in": (cv.AllItemsIn, [("values", "value_set")]),
    "forbid": (cv.Forbid, [("value", "value")]),
    "email_in_domain": (cv.EmailInDomain, [("domains", "domain_list"),
                                           ("include_subdomains", "include_subdomains"),
                                           ("required", "required")]),
    "email_list_in_domain": (cv.EmailListInDomain, [("domains", "domain_list"),
                                                    ("include_subdomains", "include_subdomains"),
                                                    ("required", "required")]),
    "url_host_in": (cv.UrlHostIn, [("hosts", "host_list"),
                                   ("include_subdomains", "include_subdomains"),
                                   ("schemes", "scheme_list"), ("ports", "port_list"),
                                   ("default_scheme", "default_scheme"),
                                   ("required", "required")]),
    "path_beneath": (cv.PathBeneath, [("root", "root"), ("required", "required")]),
    "name_prefix": (cv.NamePrefix, [("prefix", "prefix"), ("required", "required")]),
    "max_length": (cv.MaxLength, [("max", "max_length"), ("required", "required")]),
    "max_items": (cv.MaxItems, [("max", "max_count")]),
    "absent": (cv.Absent, []),
}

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
    "email_in_domain": lambda d, p: cv.EmailInDomain(
        p, _get_str_list(d, "domains"), _get_bool(d, "include_subdomains", False),
        _get_required(d)),
    "email_list_in_domain": lambda d, p: cv.EmailListInDomain(
        p, _get_str_list(d, "domains"), _get_bool(d, "include_subdomains", False),
        _get_required(d)),
    "url_host_in": lambda d, p: cv.UrlHostIn(
        p, _get_str_list(d, "hosts"), _get_bool(d, "include_subdomains", False),
        tuple(_get_str_list(d, "schemes", default=["https"])), _get_port_list(d, "ports"),
        _get_required(d), _get_optional_str(d, "default_scheme")),
    "path_beneath": lambda d, p: cv.PathBeneath(p, _get_str(d, "root"), _get_required(d)),
    "name_prefix": lambda d, p: cv.NamePrefix(p, _get_str(d, "prefix"), _get_required(d)),
    "max_length": lambda d, p: cv.MaxLength(p, _get_count(d, "max"), _get_required(d)),
    "max_items": lambda d, p: cv.MaxItems(p, _get_count(d, "max")),
    "absent": lambda d, p: cv.Absent(p),
}
