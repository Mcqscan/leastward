"""JSON form of the caveat model, for APIs and UIs.

Intention:
    Define a JSON format for tool policies, so clients in any language can
    send them to a Python service (e.g. the Studio API), which parses
    them here; and tell those clients which constraints make sense for each
    argument of a tool's `inputSchema`, which ones are suggested, and which
    arguments look sensitive but are left unconstrained.

Implementation details:
    - every function wraps the core library, in Rust (`leastward._core`,
      the crate's `model` and `json_form` modules): reading refuses
      exactly what the core refuses, and the classes are built from the
      core's normalised JSON form.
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
      silently. The generated classes (`leastward.caveats.models`) have the
      same keys.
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
      (`leastward.caveats.decompiler`): every key of its type, defaults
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
      nested models (`$ref`) are offered. A schema whose summary paths hold
      more than 4,000 steps in all lists no arguments.
    - offers depend on the kind only (`CONSTRAINT_TYPES_BY_KIND`; arrays of
      strings also get `ITEM_CONSTRAINT_TYPES_BY_KIND["string"]`, checked on
      every item). `forbid` is not offered for strings: it is bypassed by a
      variant of the value (letter case, spaces); it is still parsed.
      `absent` is not offered (no kind lists it): a grant
      writer that knows an argument must stay unset writes it directly.
      The budget `total_at_most` is offered on numbers; `max_calls` limits
      the tool, not an argument, and is offered on none.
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
    from leastward.caveats import caveats as cv, json_form

    policy_list = json_form.tool_policy_list_from_json([
        {"server": "orders.b.com", "tool": "query_orders", "constraints": [
            {"type": "at_most", "path": ["amount"], "max": "100"},
        ]},
        {"server": "mail.b.com", "tool": "send_email", "constraints": [
            {"type": "email_in_domain", "path": ["to"], "domains": ["foo.com"]},
        ]},
    ])
    block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)

    json_form.constraint_to_json(cv.AtMost(path=["amount"], max=Decimal("12.5")))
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

from pydantic import TypeAdapter

from leastward import _core
from leastward.caveats import errors as er
from leastward.caveats import models
from leastward.caveats.model_base import to_json_form


class PolicyFormatError(er.PolicyError):
    """The JSON form of a tool policy is malformed, or a constraint refuses a parameter.

    `code` is `json_form`, or the code of the constraint's own refusal
    (`parameter_rule`, `parameter_grammar`).
    """

    def __init__(self, message, code=er.JSON_FORM):
        super().__init__(code, message)


_CONSTRAINT_ADAPTER = TypeAdapter(models.Constraint)
_CLASS_BY_TYPE = {
    model.model_fields["type"].default: model
    for model in (models.Equals, models.OneOf, models.AtMost, models.AtLeast, models.Between,
                  models.DateRange, models.AllItemsIn, models.Forbid, models.EmailInDomain,
                  models.EmailListInDomain, models.UrlHostIn, models.PathBeneath,
                  models.NamePrefix, models.MaxLength, models.MaxItems, models.Absent,
                  models.TotalAtMost, models.MaxCalls)
}

# keys of a tool policy, and of each constraint type; any other key is
# refused
TOOL_POLICY_KEY_SET = frozenset({"server", "tool", "constraints"})
CONSTRAINT_KEY_SET_BY_TYPE = {constraint_type: frozenset(model.model_fields)
                              for constraint_type, model in _CLASS_BY_TYPE.items()}


def _build_constraint(json_dict):
    """Return the class of a normalised JSON form, built without validating it again."""
    return _CONSTRAINT_ADAPTER.validate_python(json_dict)


def _build_tool_policy(json_dict):
    """Return the ToolPolicy of a normalised JSON form."""
    return models.ToolPolicy(**json_dict)


def tool_policy_list_from_json(json_list):
    """Return the ToolPolicy list of a JSON form (see the module docstring).

    Raises:
        PolicyFormatError: The JSON form is malformed.
        PolicyError: A constraint refuses a parameter.
    """
    return [_build_tool_policy(item) for item in _core.read_tool_policy_list(json_list)]


def tool_policy_from_json(json_dict):
    """Return the ToolPolicy of one JSON tool policy."""
    return _build_tool_policy(_core.read_tool_policy(json_dict))


def constraint_from_json(json_dict):
    """Return the constraint of one JSON constraint."""
    return _build_constraint(_core.read_constraint(json_dict))


def tool_policy_to_json(tool_policy):
    """Return the JSON form of one ToolPolicy (see the module docstring)."""
    return _core.read_tool_policy(to_json_form(tool_policy))


def get_constraint_type(constraint):
    """Return the `type` of a constraint in the JSON form, e.g. `at_most`."""
    if not isinstance(constraint, tuple(_CLASS_BY_TYPE.values())):
        raise TypeError(f"not a constraint: {constraint!r}")
    return constraint.type


def constraint_to_json(constraint):
    """Return the JSON form of one constraint (see the module docstring)."""
    get_constraint_type(constraint)
    return _core.read_constraint(to_json_form(constraint))


def get_argument_list(schema_dict):
    """Return the constraint targets of a tool's inputSchema (see the module docstring)."""
    return _core.get_argument_list(schema_dict)


def get_unconstrained_argument_list(tool_policy_list, schema_by_tool_dict):
    """Return the arguments that look sensitive and have no constraint.

    Args:
        tool_policy_list (list[ToolPolicy]): Policies to check.
        schema_by_tool_dict (dict): Maps `(server, tool)` to the tool's
            `inputSchema`; tools without a schema are skipped.

    Returns:
        list[dict]: `{"server", "tool", "path", "suggested_types"}` per
        argument with a `format` or `name` suggestion and no constraint on
        exactly its path other than `MaxItems` or `MaxLength` (a size bound
        does not limit what it holds); `suggested_types` keeps those
        suggestions only.
    """
    return _core.get_unconstrained_argument_list(
        [to_json_form(policy) for policy in tool_policy_list], schema_by_tool_dict)


def sort_values(value_iterable):
    """Return values in the JSON form's order: by kind, then by value."""
    return _core.sort_values(list(value_iterable))
