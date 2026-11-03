"""
Intention:
    Caveat model: a typed Python vocabulary for restricting MCP (Model
    Context Protocol) tool calls, compiled into Biscuit Datalog blocks that
    work with the `mcp:*` facts projected by `agentdiet.tool_schema`.
    Constraints (`Equals`, `OneOf`, `AtMost`, `AtLeast`, `Between`,
    `DateRange`, `AllItemsIn`, `Forbid`) restrict one argument path; a
    `ToolPolicy` scopes constraints to one server + tool. The same policies
    compile either into an attenuation block (`compile_caveat_block`, no
    private key needed) or into an authority block that grants the tools
    (`compile_grant_block`, signed by the issuer).

Implementation details:
    - these classes are ours, not Biscuit's: only Datalog reaches the token,
      so any Biscuit implementation can authorize it as long as it projects
      the same `mcp:*` facts.
    - constraints are validated against the tool's `inputSchema` at compile
      time (unknown path, bound on a non-numeric argument, `AllItemsIn` on a
      non-array, ...) and raise `ValueError` instead of producing a check
      that would deny every call at runtime, or one whose meaning is
      unclear: every constraint except `AllItemsIn` compares one scalar,
      so it needs a path typed with scalar types only (`null` aside). An
      untyped path, or one that also allows `object` / `array` (e.g. a
      "one or many" `string | string[]`), is refused, as are the items of
      `AllItemsIn`. `json_form.get_argument_list` already leaves such
      paths out, so Studio never offers them. The schema first goes through
      `ts.normalize_schema`, as in the projection, so optional arguments
      rendered as nullable unions (`int | None`) and fields of nested models
      (`$ref`) can be constrained. An
      explicit `null` for a constrained argument denies the call (comparing
      `null` is a type error, and both `check if` and `reject if` fail
      closed on it); omitting the argument does not.
    - bounds and values go through `ts.convert_leaf_value` with the
      argument's sub-schema, so they use exactly the units of the projected
      arguments: `AtMost(["amount"], Decimal("100"))` compiles to
      `100000000` for a `number` argument and `AtMost(["limit"], 100)` to
      `100` for an `integer` one. Pass `Decimal`, not float, for decimals.
    - `DateRange` bounds must be whole seconds (biscuit dates have no
      sub-second part); a bound with microseconds raises `ValueError`
      instead of being truncated, which would loosen `after`. Call
      arguments are not checked: their sub-seconds are truncated.
    - numeric values and bounds need an `integer` / `number` argument:
      without that type, the projection of a call's number depends on its
      JSON form (`5` -> 5, `5.0` -> 5000000), so `Forbid(["x"], 5)` would be
      bypassed by `5.0`. Such constraints raise `ValueError`.
    - `required=True` (default) compiles to `check if`: a missing argument
      denies (fail-closed). `required=False` ("if present, then ...")
      compiles to `reject if <present> and !(<constraint>)`. `check all` is
      not usable for this: in biscuit-rust it fails when nothing matches.
      `AllItemsIn` is a `reject if` on any item outside the set, so an
      absent or empty list passes. `reject if` stays fail-closed: a type
      error in its expression aborts authorization (deny), and a set
      membership type mismatch counts as a violation.
    - a `reject if mcp:arg(path, ...)` only matches a leaf at exactly
      `path`; a container sent there instead (`{"amount": [20]}`, or `[]`,
      which a lenient tool may read as 0) leaves no such fact. So every
      `reject if` constraint (`required=False`, `Forbid`) also compiles
      `reject if mcp:arg_container(path, $k)`, and `AllItemsIn` rejects any
      container under `path` other than the array itself (an object there,
      or nested arrays as items). `check if` constraints need no such rule:
      without a leaf at `path` they already deny.
    - `check if` constraints are guarded by their tool: `check if
      mcp:server($s), mcp:tool($t), ($s != S || $t != T) or <constraint>
      or mcp:listing(true)`, because a block applies to every call made with
      the token. The `mcp:listing(true)` alternative lets an authorizer ask
      "is this tool allowed, whatever its arguments?" (`ts.authorize_listing`,
      e.g. to filter `tools/list`); authorizers never add that fact for a
      call. `reject if` constraints are scoped by matching `mcp:server(S),
      mcp:tool(T)`; they need `mcp:arg` facts, so they never fire for a
      listing.
    - a caveat block also gets a tool allow-list check: tools without a
      `ToolPolicy` are denied by that block, calls and listings alike. A
      grant block gets one `right(server, tool)` fact per policy instead,
      matching the default authorizer policy of `ts.get_policy_list()`.
    - `user` (grant block only) adds a `user(<user>)` fact, the subject the
      token was issued to, for audit logs.
    - `expires_at` adds `check if time($t), $t <= {expires_at}` to the block,
      the only shape the compiler uses for expiry: `is_expiry_check` tells
      it apart in the failed checks of an `AuthorizationError` (see
      `ts.get_failed_check_list`), so an authorizer can answer "expired"
      (e.g. HTTP 401) instead of "denied". Biscuit renders the date in whole
      seconds, UTC. Extra raw checks can be added to the returned builder
      with `add_check(Check(...))`.
    - Datalog structure is assembled from fixed fragments and placeholder
      names; every value goes through biscuit_auth parameters.
    - not in v1: OR across arguments, cumulative budgets, path arguments
      (see the root TODO.md), JSON serialization and text rendering of constraints.

Usage tips:
    from decimal import Decimal
    from agentdiet.caveats import caveats as cv

    policy_list = [
        cv.ToolPolicy("orders.b.com", "query_orders", [
            cv.OneOf(["status"], {"open", "shipped"}),
            cv.AtMost(["amount"], Decimal("100")),
            cv.AtMost(["limit"], 100, required=False),
        ]),
        cv.ToolPolicy("orders.b.com", "delete_orders", [
            cv.Equals(["customer"], "alice"),
        ]),
    ]
    schema_by_tool_dict = {("orders.b.com", "query_orders"): query_schema,
                           ("orders.b.com", "delete_orders"): delete_schema}

    # holder side: restrict an existing token
    token = token.append(cv.compile_caveat_block(policy_list, schema_by_tool_dict))
    # issuer side: grant exactly these tools, to one user, until a date
    token = cv.compile_grant_block(policy_list, schema_by_tool_dict, expires_at=expiry,
                                   user="alice").build(root_private_key)

    # authorizer side: tell an expired token from a denied call
    try:
        ts.authorize_call(token, ...)
    except AuthorizationError as error:
        failed_check_list = ts.get_failed_check_list(error)
        expired = any(cv.is_expiry_check(check) for check in failed_check_list)
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal

from biscuit_auth import BiscuitBuilder, BlockBuilder, Check, Fact

from agentdiet.tool_schema import tool_schema as ts

_EXISTS = "exists"
_REJECT = "reject"

_GUARD_PREDICATES = "mcp:server($s), mcp:tool($t)"
_GUARD_EXPRESSION = "($s != {guard_server} || $t != {guard_tool})"
_LISTING_ALTERNATIVE = "mcp:listing(true)"

_EXPIRY_CHECK_CODE = "check if time($t), $t <= {expires_at}"
# the expiry check as biscuit renders it: whole seconds, UTC
_EXPIRY_CHECK_PATTERN = re.compile(
    r"check if time\(\$t\), \$t <= \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


@dataclass(frozen=True)
class ToolPolicy:
    """Constraints that apply to calls of one tool on one server.

    Attributes:
        server_name (str): MCP server name, as in `mcp:server`.
        tool_name (str): Tool name, as in `mcp:tool`.
        constraint_list (list): Constraints combined with AND. Empty means
            the tool is allowed without argument restrictions.
    """

    server_name: str
    tool_name: str
    constraint_list: list = field(default_factory=list)


@dataclass(frozen=True)
class Equals:
    """The argument at `path_list` equals `value`.

    Attributes:
        path_list (list[str | int]): Argument path, as in `mcp:arg`.
        value: Expected value, in the argument's real units.
        required (bool): If True, a missing argument denies; if False, the
            constraint only applies when the argument is present.
    """

    path_list: list
    value: object
    required: bool = True

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value = _convert_value(self.value, sub_schema_dict, self.path_list)
        return _make_value_condition(self.path_list, "$v == {value}", {"value": value},
                                     self.required)


@dataclass(frozen=True)
class OneOf:
    """The argument at `path_list` is one of `value_set`.

    Attributes:
        path_list (list[str | int]): Argument path, as in `mcp:arg`.
        value_set (set): Allowed values, in the argument's real units.
        required (bool): See `Equals`.
    """

    path_list: list
    value_set: set
    required: bool = True

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value_set = _convert_value_set(self.value_set, sub_schema_dict, self.path_list)
        return _make_value_condition(self.path_list, "{value_set}.contains($v)",
                                     {"value_set": value_set}, self.required)


@dataclass(frozen=True)
class AtMost:
    """The numeric argument at `path_list` is at most `max_value`.

    Attributes:
        path_list (list[str | int]): Path of an `integer` or `number`
            argument.
        max_value (int | Decimal): Inclusive bound in real units; scaling
            for `number` arguments is applied at compile time. Use
            `Decimal`, not float, for fractional bounds.
        required (bool): See `Equals`.
    """

    path_list: list
    max_value: object
    required: bool = True

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, None, self.max_value,
                                     self.required, is_date=False)


@dataclass(frozen=True)
class AtLeast:
    """The numeric argument at `path_list` is at least `min_value`.

    Attributes:
        path_list (list[str | int]): Path of an `integer` or `number`
            argument.
        min_value (int | Decimal): Inclusive bound in real units (see
            `AtMost`).
        required (bool): See `Equals`.
    """

    path_list: list
    min_value: object
    required: bool = True

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.min_value, None,
                                     self.required, is_date=False)


@dataclass(frozen=True)
class Between:
    """The numeric argument at `path_list` is in `[min_value, max_value]`.

    Attributes:
        path_list (list[str | int]): Path of an `integer` or `number`
            argument.
        min_value (int | Decimal): Inclusive lower bound (see `AtMost`).
        max_value (int | Decimal): Inclusive upper bound (see `AtMost`).
        required (bool): See `Equals`.
    """

    path_list: list
    min_value: object
    max_value: object
    required: bool = True

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.min_value,
                                     self.max_value, self.required, is_date=False)


@dataclass(frozen=True)
class DateRange:
    """The date-time argument at `path_list` is in `[after, before]`.

    Attributes:
        path_list (list[str | int]): Path of a `format: date-time` argument.
        after (datetime | str | None): Inclusive lower bound, as an aware
            datetime or an RFC 3339 string. None means unbounded.
        before (datetime | str | None): Inclusive upper bound, same types.
            At least one of `after` and `before` must be set.
        required (bool): See `Equals`.
    """

    path_list: list
    after: object = None
    before: object = None
    required: bool = True

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.after, self.before,
                                     self.required, is_date=True)


@dataclass(frozen=True)
class AllItemsIn:
    """Every item of the array argument at `path_list` is in `value_set`.

    An absent or empty array passes.

    Attributes:
        path_list (list[str | int]): Path of an `array` argument with
            scalar items.
        value_set (set): Allowed item values, in real units.
    """

    path_list: list
    value_set: set

    def compile(self, schema_dict):
        sub_schema_dict = _get_argument_schema(schema_dict, self.path_list)
        if "array" not in ts.get_type_set(sub_schema_dict):
            raise ValueError(f"AllItemsIn needs an array argument: {self.path_list!r}")
        item_schema_dict = _get_scalar_schema(schema_dict, self.path_list + [0])
        value_set = _convert_value_set(self.value_set, item_schema_dict, self.path_list)
        # variables cannot appear inside array terms: select items by prefix
        return [
            _Condition(
                _REJECT,
                "mcp:arg($p, $v)",
                "$p.starts_with({prefix}), !{value_set}.contains($v)",
                {"prefix": list(self.path_list), "value_set": value_set},
            ),
            # only the array itself may be a container: an object would
            # hide its keys, a nested array would be one item
            _Condition(
                _REJECT,
                "mcp:arg_container($p, $k)",
                "$p.starts_with({prefix}), $p != {prefix} || $k != {array_kind}",
                {"prefix": list(self.path_list), "array_kind": "array"},
            ),
        ]


@dataclass(frozen=True)
class Forbid:
    """The argument at `path_list` must not equal `value`.

    An absent argument passes.

    Attributes:
        path_list (list[str | int]): Argument path, as in `mcp:arg`.
        value: Forbidden value, in the argument's real units.
    """

    path_list: list
    value: object

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value = _convert_value(self.value, sub_schema_dict, self.path_list)
        return [_Condition(_REJECT, "mcp:arg({path}, {value})", "",
                           {"path": list(self.path_list), "value": value}),
                _make_container_condition(self.path_list)]


def compile_caveat_block(tool_policy_list, schema_by_tool_dict, expires_at=None):
    """Compile policies into an attenuation block.

    Appending the block needs no private key: any holder can restrict a
    token with `token.append(block)`.

    Args:
        tool_policy_list (list[ToolPolicy]): Allowed tools and their
            constraints. Tools not listed are denied by this block.
        schema_by_tool_dict (dict): Maps `(server_name, tool_name)` to the
            tool's `inputSchema` from `tools/list`.
        expires_at (datetime | None): Aware expiry of this block.

    Returns:
        BlockBuilder: The caveat block.

    Raises:
        ValueError: `tool_policy_list` is empty, a tool has no schema, a
            constraint does not fit its argument's schema, or `expires_at`
            is not an aware datetime.
    """
    if not tool_policy_list:
        raise ValueError("a caveat block needs at least one ToolPolicy")
    block = BlockBuilder()
    block.add_check(_get_tool_allow_check(tool_policy_list))
    for check in _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
        block.add_check(check)
    return block


def compile_grant_block(tool_policy_list, schema_by_tool_dict, expires_at=None, user=None):
    """Compile policies into an authority block that grants the tools.

    Adds one `right(server, tool)` fact per policy, matching the default
    policy of `ts.get_policy_list()`, plus the same constraint checks as
    `compile_caveat_block`.

    Args:
        tool_policy_list (list[ToolPolicy]): Granted tools and their
            constraints.
        schema_by_tool_dict (dict): Maps `(server_name, tool_name)` to the
            tool's `inputSchema` from `tools/list`.
        expires_at (datetime | None): Aware expiry of the token.
        user (str | None): Subject the token is issued to, written as a
            `user(<user>)` fact.

    Returns:
        BiscuitBuilder: The unsigned authority block; sign it with
        `.build(root_private_key)`.

    Raises:
        ValueError: A tool has no schema, a constraint does not fit its
            argument's schema, `expires_at` is not an aware datetime, or
            `user` is not a non-empty string.
    """
    builder = BiscuitBuilder()
    if user is not None:
        if not isinstance(user, str) or not user:
            raise ValueError(f"user must be a non-empty string: {user!r}")
        builder.add_fact(Fact("user({user})", {"user": user}))
    for tool_policy in tool_policy_list:
        builder.add_fact(Fact("right({server}, {tool})", {
            "server": tool_policy.server_name, "tool": tool_policy.tool_name,
        }))
    for check in _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
        builder.add_check(check)
    return builder


def is_expiry_check(check_source):
    """Return whether a check is an expiry check as compiled by this module.

    Args:
        check_source (str): Source of one check, e.g. an item of
            `ts.get_failed_check_list(error)`.

    Returns:
        bool: True for `check if time($t), $t <= <date>` exactly. Expiry
        written in any other form (raw Datalog) is not recognized.
    """
    return _EXPIRY_CHECK_PATTERN.fullmatch(check_source) is not None


@dataclass(frozen=True)
class _Condition:
    """One compiled check, before its tool guard is added.

    A constraint compiles to one or more conditions (see `compile`).
    """

    # _EXISTS: the expression must hold for a match (`check if`);
    # _REJECT: a match satisfying the expression denies (`reject if`)
    quantifier: str
    predicate_code: str
    expression_code: str
    parameter_dict: dict


def _get_argument_schema(schema_dict, path_list):
    """Return the sub-schema at path_list, or raise ValueError."""
    sub_schema_dict = ts.get_sub_schema(schema_dict, path_list)
    if sub_schema_dict is None:
        raise ValueError(f"unknown argument path: {path_list!r}")
    return sub_schema_dict


def _get_scalar_schema(schema_dict, path_list):
    """Return the sub-schema at path_list; raise unless it is scalar-typed.

    Scalar-typed: at least one type besides `null`, none of them `object` or
    `array`. An untyped or "one or many" path could hold a container, for
    which a scalar constraint has no defined meaning.
    """
    sub_schema_dict = _get_argument_schema(schema_dict, path_list)
    type_set = ts.get_type_set(sub_schema_dict)
    if not type_set - {"null"} or type_set & {"object", "array"}:
        raise ValueError(f"constraint needs a scalar-typed argument: {path_list!r}")
    return sub_schema_dict


def _convert_value(value, schema_dict, path_list):
    """Convert value like a projected argument; numbers need a numeric type.

    Without `integer` / `number` in the schema, a call's `5` projects to 5
    but `5.0` to 5000000, so a numeric value could be bypassed.
    """
    is_number = isinstance(value, (int, float, Decimal)) and not isinstance(value, bool)
    if is_number and not ts.get_type_set(schema_dict) & {"integer", "number"}:
        raise ValueError(f"numeric value needs an integer/number argument: {path_list!r}")
    return ts.convert_leaf_value(value, schema_dict)


def _convert_value_set(value_set, schema_dict, path_list):
    """Convert every value of value_set like a projected argument."""
    return {_convert_value(value, schema_dict, path_list) for value in value_set}


def _make_value_condition(path_list, expression_code, parameter_dict, required):
    """Return the conditions on the single argument at path_list (as $v).

    required: the argument must exist and satisfy the expression; otherwise
    only a present argument violating it, or a container in its place,
    denies.
    """
    if required:
        return [_Condition(_EXISTS, "mcp:arg({path}, $v)", expression_code,
                           {"path": list(path_list), **parameter_dict})]
    return [_Condition(_REJECT, "mcp:arg({path}, $v)", f"!({expression_code})",
                       {"path": list(path_list), **parameter_dict}),
            _make_container_condition(path_list)]


def _make_container_condition(path_list):
    """Return a condition denying an object or array at path_list."""
    return _Condition(_REJECT, "mcp:arg_container({path}, $k)", "",
                      {"path": list(path_list)})


def _make_bound_condition(schema_dict, path_list, min_value, max_value, required, is_date):
    """Return a condition min_value <= $v <= max_value (either may be None)."""
    if min_value is None and max_value is None:
        raise ValueError(f"bound constraint without bounds: {path_list!r}")
    sub_schema_dict = _get_scalar_schema(schema_dict, path_list)
    if is_date and sub_schema_dict.get("format") != "date-time":
        raise ValueError(f"DateRange needs a date-time argument: {path_list!r}")
    if not is_date and not ts.get_type_set(sub_schema_dict) & {"integer", "number"}:
        raise ValueError(f"numeric bound needs an integer/number argument: {path_list!r}")

    expression_list = []
    parameter_dict = {}
    if min_value is not None:
        expression_list.append("$v >= {min_value}")
        parameter_dict["min_value"] = ts.convert_leaf_value(min_value, sub_schema_dict)
    if max_value is not None:
        expression_list.append("$v <= {max_value}")
        parameter_dict["max_value"] = ts.convert_leaf_value(max_value, sub_schema_dict)

    # biscuit dates are whole seconds: it would truncate, loosening `after`
    if is_date:
        for bound in parameter_dict.values():
            if bound.microsecond:
                raise ValueError(f"sub-second DateRange bound: {bound.isoformat()!r}")

    return _make_value_condition(path_list, " && ".join(expression_list), parameter_dict,
                                 required)


def _get_tool_allow_check(tool_policy_list):
    """Return a check that passes only for the tools of tool_policy_list."""
    alternative_list = []
    parameter_dict = {}
    for index, tool_policy in enumerate(tool_policy_list):
        # only placeholder names are formatted here; values are parameters
        alternative_list.append(f"mcp:server({{server_{index}}}), mcp:tool({{tool_{index}}})")
        parameter_dict[f"server_{index}"] = tool_policy.server_name
        parameter_dict[f"tool_{index}"] = tool_policy.tool_name
    return Check("check if " + " or ".join(alternative_list), parameter_dict)


def _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
    """Return the guarded constraint checks (and expiry) of all policies."""
    check_list = []
    for tool_policy in tool_policy_list:
        key = (tool_policy.server_name, tool_policy.tool_name)
        if key not in schema_by_tool_dict:
            raise ValueError(f"no inputSchema for tool: {key!r}")
        # typed as the projection types call arguments
        schema_dict = ts.normalize_schema(schema_by_tool_dict[key])
        for constraint in tool_policy.constraint_list:
            for condition in constraint.compile(schema_dict):
                check_list.append(_make_guarded_check(condition, *key))
    if expires_at is not None:
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise ValueError(f"expires_at must be an aware datetime: {expires_at!r}")
        check_list.append(Check(_EXPIRY_CHECK_CODE, {"expires_at": expires_at}))
    return check_list


def _make_guarded_check(condition, server_name, tool_name):
    """Return condition as a Check that only applies to server/tool calls."""
    parameter_dict = {**condition.parameter_dict,
                      "guard_server": server_name, "guard_tool": tool_name}
    if condition.quantifier == _REJECT:
        # only calls of this tool can match
        code = f"reject if mcp:server({{guard_server}}), mcp:tool({{guard_tool}}), " \
               f"{condition.predicate_code}"
        if condition.expression_code:
            code += f", {condition.expression_code}"
    else:
        # passes for other tools, when the constraint holds, or for a listing
        code = f"check if {_GUARD_PREDICATES}, {_GUARD_EXPRESSION} " \
               f"or {condition.predicate_code}, {condition.expression_code} " \
               f"or {_LISTING_ALTERNATIVE}"
    return Check(code, parameter_dict)
