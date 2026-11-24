"""
Intention:
    Caveat model: a typed Python vocabulary for restricting MCP (Model
    Context Protocol) tool calls, compiled into Biscuit Datalog blocks that
    work with the `mcp:*` facts projected by `agentdiet.tool_schema`.
    Constraints restrict one argument path; a `ToolPolicy` scopes
    constraints to one server + tool. The same policies compile either into
    an attenuation block (`compile_caveat_block`, no private key needed) or
    into an authority block that grants the tools (`compile_grant_block`,
    signed by the issuer).
    - value and bound constraints: `Equals`, `OneOf`, `AtMost`, `AtLeast`,
      `Between`, `DateRange`, `AllItemsIn`, `Forbid`;
    - typed string constraints, each accepting only a strict grammar that
      common parsers read one way (typed_constraints_plan.md):
      `EmailInDomain`, `EmailListInDomain`, `UrlHostIn`, `PathBeneath`,
      `NamePrefix`, `MaxLength`; and `MaxItems` for arrays;
    - `Absent`: the argument is not sent (an explicit `null` passes).
    Every constraint also describes itself in plain words (`describe`) and
    explains a refusal with a way to fix the call (`explain_violation`), for
    the models and users that read refusals.

Implementation details:
    - these classes are ours, not Biscuit's: only Datalog reaches the token,
      so any Biscuit implementation can authorize it as long as it projects
      the same `mcp:*` facts.
    - constraints are validated against the tool's `inputSchema` at compile
      time (unknown path, bound on a non-numeric argument, `AllItemsIn` on a
      non-array, ...) and raise `ValueError` instead of producing a check
      that would deny every call at runtime, or one whose meaning is
      unclear: value and bound constraints compare one scalar, so they need
      a path typed with scalar types only (`null` aside). An untyped path,
      or one that also allows `object` / `array` (e.g. a "one or many"
      `string | string[]`), is refused, as are the items of `AllItemsIn`.
      `json_form.get_argument_list` already leaves such paths out, so Studio
      never offers them. The schema first goes through
      `ts.normalize_schema`, as in the projection, so optional arguments
      rendered as nullable unions (`int | None`) and fields of nested models
      (`$ref`) can be constrained. An explicit `null` for a constrained
      argument denies the call (comparing `null` is a type error, and both
      `check if` and `reject if` fail closed on it); omitting the argument
      does not.
    - every refusal raises `errors.PolicyError` (a `ValueError`) whose
      `code` names the reason (`errors.CODE_LIST`): a constraint on an
      untyped argument is `untyped_argument`, on one of another type
      `wrong_type`, and a value or bound the projection refuses
      (`ts.ProjectionError`) `unprojectable_value`.
    - bounds and values go through `ts.convert_leaf_value` with the
      argument's sub-schema, so they use exactly the units of the projected
      arguments: `AtMost(["amount"], Decimal("100"))` compiles to
      `100000000` for a `number` argument and `AtMost(["limit"], 100)` to
      `100` for an `integer` one. Pass `Decimal`, not float, for decimals.
    - date-time bounds and values must be whole seconds (biscuit dates
      have no sub-second part); one with a non-zero digit in its fraction,
      whatever its length (`.0000001Z` too; `.000Z` passes), raises
      `ValueError` (`sub_second_date_time`) instead of being truncated,
      which would loosen an `after` bound or let `Equals` pass a call later
      in the same second. Call arguments are not checked: their sub-seconds
      are truncated.
    - a bound constraint whose lower bound is above its upper one (in
      projected units) raises `ValueError`: no call could pass it.
    - path indexes must be in [0, 2^53 - 1], the indexes the projection
      can emit: a negative one would make a required constraint deny every
      call and an optional one never fire.
    - a value (`Equals`, `OneOf`, `AllItemsIn`, `Forbid`) needs its JSON type
      in the argument's type set (a string a `string` argument, a boolean a
      `boolean` one, a number an `integer` / `number` one): a value of
      another type never equals a projected argument, so `Forbid(["count"],
      "0")` on an integer would never fire and `Equals` would deny every
      call. Numeric bounds need an argument typed `integer` and / or
      `number` only (`null` aside), and `DateRange` a `string` argument
      with `format: date-time`: on another type of the argument, a value
      could only deny, with an evaluation error. Such constraints raise
      `ValueError`. A value set (`OneOf`, `AllItemsIn`) holding more than
      one kind of value (strings, numbers, booleans) raises it too
      (`has_mixed_kinds`): Biscuit sets hold one type of term, and Python
      sets merge `True` with 1.
    - bounds and values the projection refuses (an integer beyond +-(2^53 -
      1), a number beyond int64 once scaled, a date-time that is not RFC
      3339 or is before 1970) raise `ValueError`, like the call arguments
      they compare with.
    - `required=True` (default) compiles to `check if`: a missing argument
      denies (fail-closed). `required=False` ("if present, then ...")
      compiles to `reject if <present> and !(<constraint>)`. `check all` is
      not usable for this: in biscuit-rust it fails when nothing matches.
      `AllItemsIn` is a `reject if` on any item outside the set, so an
      absent or empty list passes. `reject if` stays fail-closed: a type
      error in its expression aborts authorization (deny), and a set
      membership type mismatch counts as a violation.
    - typed string constraints (`grammars` builds their patterns):
      - parameters are validated and normalized when the constraint is
        created (domains to lower-case A-labels, schemes to lower case, a
        root without its trailing slash), so a bad parameter raises
        `ValueError` before any schema is read;
      - they need a `string` argument (not `format: date-time`, which is
        projected as a date), or, except `EmailListInDomain` and
        `MaxLength`, an array of strings (typed `array` only, or nullable):
        then every item must match (a `reject if` on any item that does
        not), an empty array passes, and `required=True` makes the array
        itself required (`check if mcp:arg_container(path, "array")`);
      - the accepting expression always uses `.matches()` positively and is
        negated as a whole in `reject if`: Biscuit evaluates an invalid
        pattern to false, which then denies (`check if` fails, `reject if
        !(...)` fires) instead of letting every call through;
      - each pattern is self-tested against a sample when it is built
        (`grammars.check_pattern`);
      - `NamePrefix` adds `!$v.contains("..")`, `!$v.contains("//")` and
        `!$v.ends_with(".lock")` to its pattern, since Rust's regex has no
        lookaround;
      - `MaxLength` counts UTF-8 bytes: Biscuit's `.length()` does.
      - `accepts(value)` gives the same decision in Python, used to find
        the failing item of an array in refusal messages.
      - `describe(is_array=True)` adds "(every item)", for callers that
        know the argument is an array (the constraint does not: it reads
        the schema only when compiled).
    - `Absent` applies to any path the schema declares, typed or not: two
      `reject if`, one on a leaf other than `null` at the path
      (`$absent != null`; Biscuit 3.3 compares terms of different types
      without an error), one on a container there. Its variables
      (`$absent`, `$absent_kind`) keep its checks from reading like
      `MaxItems` or `Forbid`. No schema keyword in listings (it passes
      `null`).
    - `UrlHostIn(default_scheme=...)` also accepts a URL without
      `scheme://`, read with that scheme (one of the schemes, else
      `parameter_grammar`): the scheme part of the pattern becomes
      optional. A pattern cannot say which scheme is the default, so the
      default is stored first in `scheme_list`; the decompiler reads it
      back as the first scheme.
    - `MaxItems` rejects an item or a container at index `max_count`;
      indexes are contiguous, so that exists only with more items (an
      object or array at that index leaves only `mcp:arg_container`). Its
      predicates use the variables `$item` and `$item_kind` so that its
      checks never read like another constraint's.
    - a regex condition is evaluated once per string, or once per item of
      an array, and Biscuit compiles the pattern at every evaluation: about
      `PATTERN_BASE_COST` plus `PATTERN_CHARACTER_COST` per character of
      the pattern, in hundredths of a microsecond (measured 2026-11-09: 58
      us for one domain, 335 us for twenty). Costs are integers, so every
      implementation sums them exactly. Authorization blocks the event loop of the gateway or the
      server (biscuit keeps the GIL), so the compiler bounds the worst case
      of each block:
      - a string type on an array needs a `MaxItems` on the same path in
        the same `ToolPolicy`, and gets `MaxItems(path, DEFAULT_MAX_ITEMS)`
        added when the policy has none;
      - the estimated cost of the block's regex conditions (per condition:
        the cost of one evaluation, times the item bound for an array)
        must not exceed `MAX_PATTERN_COST` (10 ms), otherwise compiling
        raises `ValueError`.
      The estimate is deterministic, so the same policy always compiles or
      always fails, whatever the host's load. Several blocks add up; the
      authorizer's time limit (`ts.AUTHORIZER_MAX_TIME`) bounds the total.
    - a `reject if mcp:arg(path, ...)` only matches a leaf at exactly
      `path`; a container sent there instead (`{"amount": [20]}`) leaves no
      such fact. No rule is compiled for it: constraints apply to typed
      paths only (scalar-typed, or array-typed for `AllItemsIn`, `MaxItems`
      and the string types on arrays, with scalar items), and the
      projection refuses a value whose JSON type is not in its node's
      type set (`ts.get_fact_list`), so no container reaches a scalar path
      and no scalar reaches an array path.
    - `check if` constraints are guarded by their tool: `check if
      mcp:server($s), mcp:tool($t), ($s != S || $t != T) or <constraint>
      or mcp:listing(true)`, because a block applies to every call made with
      the token. The `mcp:listing(true)` alternative lets an authorizer ask
      "is this tool allowed, whatever its arguments?" (`ts.authorize_listing`,
      e.g. to filter `tools/list`); authorizers never add that fact for a
      call. `reject if` constraints are scoped by matching `mcp:server(S),
      mcp:tool(T)`; they need `mcp:arg` facts, so they never fire for a
      listing.
    - code fragments are module constants, shared with
      `agentdiet.caveats.decompiler`, which recognizes the compiled checks
      in refusals; a change of a fragment changes both.
    - every block (grant and caveat) gets one binding check, right after
      its projection check: `check if mcp:schema(S1, T1, H1) or
      mcp:schema(S2, T2, H2) or ...` (`get_binding_check`), one
      alternative per `ToolPolicy`, in policy order (a policy given twice
      gives two), H being `ts.get_schema_hash` of the schema the policy is
      compiled against, as a byte array. Authorizers add `mcp:schema` for
      the called tool only, from its current schema, so the check passes
      exactly when the called tool is one of the block's tools with the
      schema it was compiled against:
      - once an argument is added, removed, retyped or its `format`
        changes, calls and listings of the tool deny until the token is
        reissued: a bound compiled for a `number` would otherwise be
        compared with an `integer` (units differ). Description and `enum`
        edits do not change the hash;
      - tools without a `ToolPolicy` in the block are denied by it, calls
        and listings alike: a caveat block removes the tools it does not
        name. In a grant block such a tool has no `right` fact either,
        which the default authorizer policy of `ts.get_policy_list()`
        requires.
      The check has no listing alternative and no tool guard. Readers
      tell its two failures apart by its alternatives: the called tool
      named (with another hash) is a schema change, the called tool not
      named a tool the block does not allow.
    - every block (grant and caveat) starts its checks with `check if
      mcp:projection($v), $v >= REQUIRED_PROJECTION_VERSION`
      (`get_projection_check`, `is_projection_check`): the oldest version
      of the projection (`ts.PROJECTION_VERSION`) that emits every fact
      the block's checks read, so an authorizer older than the token
      denies instead of letting a `reject if` on a fact it does not emit
      pass. Every block compiled today needs version 2 (the schema hash
      as a byte array).
    - a grant block also gets `ad:compiler(COMPILER_VERSION)`, the version
      of this compiler: 3 since blocks carry one binding check with the
      hashes as byte arrays. Authorizers check it (`ts.get_compiler_check()`,
      added by `ts.authorize_call` and `ts.authorize_listing`), denying
      tokens compiled before `ts.MIN_COMPILER_VERSION`: raise it after a
      security fix of the compiler, so tokens compiled with the flaw deny
      until reissued. Only the authority block counts (authorizer checks
      do not see the facts of appended blocks); caveat blocks appended by
      holders stay as compiled, which short expiry bounds.
    - `user` (grant block only) adds a `user(<user>)` fact, the subject the
      token was issued to, for audit logs.
    - `get_resource_check(uri)` is the audience check the issuer adds to an
      authority block (`check if mcp:resource(<uri>)`), one fixed shape so
      that `is_resource_check` (and the decompiler) recognize it.
    - `expires_at` adds `check if time($t), $t <= {expires_at}` to the block,
      the only shape the compiler uses for expiry (any offset, written in
      UTC): `is_expiry_check` tells
      it apart in the failed checks of an `AuthorizationError` (see
      `ts.get_failed_check_list`), so an authorizer can answer "expired"
      (e.g. HTTP 401) instead of "denied". Biscuit renders the date in whole
      seconds, UTC. Extra raw checks can be added to the returned builder
      with `add_check(Check(...))`.
    - Datalog structure is assembled from fixed fragments and placeholder
      names; every value goes through biscuit_auth parameters.
    - every string written into a block (server and tool names, argument
      path steps, string values of `Equals`, `OneOf`, `AllItemsIn` and
      `Forbid`, `user`, the URI of `get_resource_check`) is refused when
      created if it holds `"`, `\\` or a line break (`UNSAFE_CHARACTERS`,
      `check_text`), or a UTF-16 surrogate (not Unicode text; Biscuit
      strings cannot hold one): Biscuit renders strings unescaped, so a
      quote or a line break would make the text of the block ambiguous.
      With this rule, every
      compiled statement renders as one line ending in `;`, every string
      in it is `"` followed by characters other than `"` up to the next
      `"`, and the text of a compiled block splits into its statements
      exactly (`ts.get_block_statement_list`). The domains, hosts,
      schemes, roots and prefixes of the typed string constraints are
      already restricted by their grammars; the patterns built from them
      hold `\\`, written by the compiler only.
    - messages quote values with `quote_value` (JSON, at most
      `QUOTE_LENGTH` characters), so a parameter written by another holder
      reaches the model as quoted data, never as free text. Numbers are
      written by value, not by their JSON text, so that a language reading
      JSON numbers as doubles writes the same: positionally, without an
      exponent, integral ones without a fraction (`2.0` as 2, `1e-05` as
      0.00001). Sets and `enum` lists are ordered booleans, numbers
      (numerically), strings (by code point), date-times.
    - `to_schema_fragment()` gives the JSON Schema keywords of a constraint
      for a listing that shows the token's constraints
      (`agentdiet.resource_server.listing`), never stricter than the
      compiled check: `const`, `enum`, `minimum`, `maximum`, `items.enum`,
      `maxItems`. Bounds and values are JSON numbers (an int when
      integral). None for the types without such a keyword: `DateRange`
      and date-time values (a string comparison would be stricter than the
      instant), the string grammars (a `pattern` may be read differently by
      the validator's regex engine), `MaxLength` (JSON Schema counts
      characters, the check bytes), `Forbid` and `Absent`. Whether the argument is
      required is the constraint's `required`, not part of the fragment.
    - not in v1: OR across arguments, cumulative budgets, JSON serialization
      of constraints.

Usage tips:
    from decimal import Decimal
    from agentdiet.caveats import caveats as cv

    policy_list = [
        cv.ToolPolicy("orders.b.com", "query_orders", [
            cv.OneOf(["status"], {"open", "shipped"}),
            cv.AtMost(["amount"], Decimal("100")),
            cv.AtMost(["limit"], 100, required=False),
        ]),
        cv.ToolPolicy("mail.b.com", "send_email", [
            cv.EmailInDomain(["to"], ["foo.com"]),
            cv.EmailInDomain(["cc"], ["foo.com"], required=False),
        ]),
    ]
    schema_by_tool_dict = {("orders.b.com", "query_orders"): query_schema,
                           ("mail.b.com", "send_email"): send_schema}

    # holder side: restrict an existing token
    token = token.append(cv.compile_caveat_block(policy_list, schema_by_tool_dict))
    # issuer side: grant exactly these tools, to one user, until a date
    token = cv.compile_grant_block(policy_list, schema_by_tool_dict, expires_at=expiry,
                                   user="alice").build(root_private_key)

    # authorizer side: tell an expired token from a denied call
    try:
        ts.authorize_call(token, ...)
    except AuthorizationError as error:
        failed_check_list = ts.get_failed_check_list(error, token,
                                                     ts.get_authorizer_check_list())
        expired = any(cv.is_expiry_check(check) for check in failed_check_list)

    cv.EmailInDomain(["to"], ["foo.com"]).describe()
    # '`to`: one bare email address in foo.com (required)'
    cv.EmailInDomain(["cc"], ["foo.com"]).describe(is_array=True)
    # '`cc`: one bare email address in foo.com (every item) (required)'
    cv.AtMost(["limit"], 5).to_schema_fragment()
    # {'maximum': 5}
"""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal

from biscuit_auth import BiscuitBuilder, BlockBuilder, Check, Fact

from agentdiet.caveats import errors as er
from agentdiet.caveats import grammars as gr
from agentdiet.tool_schema import tool_schema as ts

# version written in grant blocks; authorizers accept it from
# `ts.MIN_COMPILER_VERSION` on
COMPILER_VERSION = 3
# oldest projection (`ts.PROJECTION_VERSION`) emitting every fact that the
# checks of a compiled block read; checked by every compiled block
REQUIRED_PROJECTION_VERSION = 2
# estimated cost of one regex evaluation (the pattern is compiled each
# time), and the most the regex checks of one block may cost per call, in
# hundredths of a microsecond: integers, summed exactly
PATTERN_BASE_COST = 2800
PATTERN_CHARACTER_COST = 36
MAX_PATTERN_COST = 1_000_000
# item bound added to an array checked by a string type without MaxItems
DEFAULT_MAX_ITEMS = 20
QUOTE_LENGTH = 80
# characters no string written into a compiled block may hold: Biscuit
# renders strings unescaped, so these would make the text ambiguous (`"`
# ends a string, a line break splits a statement, `\` reads as an escape);
# line breaks are Unicode's mandatory ones (UAX #14: BK, CR, LF, NL)
UNSAFE_CHARACTERS = '"\\\n\x0b\x0c\r\x85\u2028\u2029'

# a non-zero digit in the fraction of a date-time text
_NON_ZERO_FRACTION_PATTERN = re.compile(r"\.[0-9]*[1-9]")

_EXISTS = "exists"
_REJECT = "reject"

_GUARD_PREDICATES = "mcp:server($s), mcp:tool($t)"
_GUARD_EXPRESSION = "($s != {guard_server} || $t != {guard_tool})"
_LISTING_ALTERNATIVE = "mcp:listing(true)"
_REJECT_GUARD = "mcp:server({guard_server}), mcp:tool({guard_tool})"
# one alternative of the binding check, per ToolPolicy (see the decompiler)
BINDING_ALTERNATIVE_CODE = "mcp:schema({server}, {tool}, {schema_hash})"
BINDING_SEPARATOR = " or "

# predicates and expressions of the compiled conditions (see the decompiler)
ARG_PREDICATE = "mcp:arg({path}, $v)"
ITEM_PREDICATE = "mcp:arg($p, $v)"
CONTAINER_PREDICATE = "mcp:arg_container({path}, $k)"
FORBID_PREDICATE = "mcp:arg({path}, {value})"
MAX_ITEMS_LEAF_PREDICATE = "mcp:arg({path}, $item)"
MAX_ITEMS_CONTAINER_PREDICATE = "mcp:arg_container({path}, $item_kind)"
ABSENT_LEAF_PREDICATE = "mcp:arg({path}, $absent)"
ABSENT_LEAF_EXPRESSION = "$absent != null"
ABSENT_CONTAINER_PREDICATE = "mcp:arg_container({path}, $absent_kind)"
EQUALS_EXPRESSION = "$v == {value}"
ONE_OF_EXPRESSION = "{value_set}.contains($v)"
MIN_EXPRESSION = "$v >= {min_value}"
MAX_EXPRESSION = "$v <= {max_value}"
BOUND_SEPARATOR = " && "
ALL_ITEMS_IN_EXPRESSION = "$p.starts_with({prefix}), !{value_set}.contains($v)"
ITEM_PREFIX_EXPRESSION = "$p.starts_with({prefix}), "
ARRAY_PRESENT_EXPRESSION = "$k == {array_kind}"
MATCHES_EXPRESSION = "$v.matches({pattern})"
NAME_EXPRESSION = (MATCHES_EXPRESSION + ' && !$v.contains("..") && !$v.contains("//")'
                   ' && !$v.ends_with(".lock")')
LENGTH_EXPRESSION = "$v.length() <= {max_length}"
ARRAY_KIND = "array"

_EXPIRY_CHECK_CODE = "check if time($t), $t <= {expires_at}"
# the expiry check as biscuit renders it: whole seconds, UTC
_EXPIRY_CHECK_PATTERN = re.compile(
    r"check if time\(\$t\), \$t <= \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_COMPILER_FACT_CODE = "ad:compiler({version})"
_PROJECTION_CHECK_CODE = "check if mcp:projection($v), $v >= {min_version}"
_PROJECTION_CHECK_PATTERN = re.compile(r"check if mcp:projection\(\$v\), \$v >= -?\d+")
_RESOURCE_CHECK_CODE = "check if mcp:resource({resource})"
_RESOURCE_CHECK_PATTERN = re.compile(r'check if mcp:resource\("[^"]*"\)')


class _Missing:
    """Type of `MISSING`, the value of an argument absent from a call."""

    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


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

    def __post_init__(self):
        for name, label in ((self.server_name, "server name"), (self.tool_name, "tool name")):
            if not isinstance(name, str) or not name:
                raise er.PolicyError(er.INVALID_PARAMETER,
                                     f"{label} must be a non-empty string: {name!r}")
            check_text(name, label)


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

    def __post_init__(self):
        _check_path(self.path_list)
        _check_values([self.value])

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value = _convert_value(self.value, sub_schema_dict, self.path_list)
        return _make_value_condition(self.path_list, EQUALS_EXPRESSION, {"value": value},
                                     self.required)

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        """Return the JSON Schema keywords of the argument, or None.

        Keywords never stricter than the compiled check, for a listing that
        reflects the token (`agentdiet.resource_server.listing`); None when
        no such keyword exists (dates, string grammars, byte lengths).
        """
        value_list = _to_schema_value_list([self.value])
        return None if value_list is None else {"const": value_list[0]}

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required)

    def _get_requirement(self):
        return f"equal to {quote_value(self.value)}"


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

    def __post_init__(self):
        _check_path(self.path_list)
        _check_values(self.value_set)
        _check_value_mix(self.value_set)

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value_set = _convert_value_set(self.value_set, sub_schema_dict, self.path_list)
        return _make_value_condition(self.path_list, ONE_OF_EXPRESSION,
                                     {"value_set": value_set}, self.required)

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        value_list = _to_schema_value_list(sort_values(self.value_set))
        return None if value_list is None else {"enum": value_list}

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required)

    def _get_requirement(self):
        return f"one of {quote_value(sort_values(self.value_set))}"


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

    def __post_init__(self):
        _check_path(self.path_list)

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, None, self.max_value,
                                     self.required, is_date=False)

    def describe(self):
        return _describe(self.path_list, f"at most {quote_value(self.max_value)}",
                         self.required)

    def to_schema_fragment(self):
        return {"maximum": _to_schema_number(self.max_value)}

    def explain_violation(self, value):
        return _explain(self.path_list, value, f"at most {quote_value(self.max_value)}",
                        self.required)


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

    def __post_init__(self):
        _check_path(self.path_list)

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.min_value, None,
                                     self.required, is_date=False)

    def describe(self):
        return _describe(self.path_list, f"at least {quote_value(self.min_value)}",
                         self.required)

    def to_schema_fragment(self):
        return {"minimum": _to_schema_number(self.min_value)}

    def explain_violation(self, value):
        return _explain(self.path_list, value, f"at least {quote_value(self.min_value)}",
                        self.required)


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

    def __post_init__(self):
        _check_path(self.path_list)

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.min_value,
                                     self.max_value, self.required, is_date=False)

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        return {"minimum": _to_schema_number(self.min_value),
                "maximum": _to_schema_number(self.max_value)}

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required)

    def _get_requirement(self):
        return (f"between {quote_value(self.min_value)} and "
                f"{quote_value(self.max_value)}")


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

    def __post_init__(self):
        _check_path(self.path_list)

    def compile(self, schema_dict):
        return _make_bound_condition(schema_dict, self.path_list, self.after, self.before,
                                     self.required, is_date=True)

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required)

    def _get_requirement(self):
        if self.after is None:
            return f"a date-time at or before {quote_value(self.before)}"
        if self.before is None:
            return f"a date-time at or after {quote_value(self.after)}"
        return (f"a date-time between {quote_value(self.after)} and "
                f"{quote_value(self.before)}")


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

    def __post_init__(self):
        _check_path(self.path_list)
        _check_values(self.value_set)
        _check_value_mix(self.value_set)

    def compile(self, schema_dict):
        sub_schema_dict = _get_argument_schema(schema_dict, self.path_list)
        # only an array (or null): a scalar in its place would be no item
        if ts.get_type_set(sub_schema_dict) - {"null"} != {"array"}:
            raise _type_error(sub_schema_dict,
                              f"AllItemsIn needs an array argument: {self.path_list!r}")
        item_schema_dict = _get_scalar_schema(schema_dict, self.path_list + [0])
        value_set = _convert_value_set(self.value_set, item_schema_dict, self.path_list)
        # variables cannot appear inside array terms: select items by prefix
        return [_Condition(_REJECT, ITEM_PREDICATE, ALL_ITEMS_IN_EXPRESSION,
                           {"prefix": list(self.path_list), "value_set": value_set})]

    def accepts(self, value):
        return any(_is_same_value(value, allowed) for allowed in self.value_set)

    def describe(self):
        return f"`{format_path(self.path_list)}`: every item {self._get_requirement()}"

    def to_schema_fragment(self):
        value_list = _to_schema_value_list(sort_values(self.value_set))
        return None if value_list is None else {"items": {"enum": value_list}}

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), required=False,
                        item_accepts=self.accepts)

    def _get_requirement(self):
        return f"one of {quote_value(sort_values(self.value_set))}"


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

    def __post_init__(self):
        _check_path(self.path_list)
        _check_values([self.value])

    def compile(self, schema_dict):
        sub_schema_dict = _get_scalar_schema(schema_dict, self.path_list)
        value = _convert_value(self.value, sub_schema_dict, self.path_list)
        return [_Condition(_REJECT, FORBID_PREDICATE, "",
                           {"path": list(self.path_list), "value": value})]

    def describe(self):
        return f"`{format_path(self.path_list)}`: anything but {quote_value(self.value)}"

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        path = format_path(self.path_list)
        if isinstance(value, (dict, list)):
            return f"`{path}` must be a single value"
        return f"`{path}` = {quote_value(value)} is forbidden"


@dataclass(frozen=True)
class Absent:
    """The argument at `path_list` is not sent.

    An absent argument passes, and so does an explicit `null`; any other
    value, object or array denies. Applies to any argument the schema
    declares, typed or not.

    Attributes:
        path_list (list[str | int]): Argument path, as in `mcp:arg`.
    """

    path_list: list

    def __post_init__(self):
        _check_path(self.path_list)

    def compile(self, schema_dict):
        _get_argument_schema(schema_dict, self.path_list)
        parameter_dict = {"path": list(self.path_list)}
        return [_Condition(_REJECT, ABSENT_LEAF_PREDICATE, ABSENT_LEAF_EXPRESSION,
                           parameter_dict),
                _Condition(_REJECT, ABSENT_CONTAINER_PREDICATE, "", dict(parameter_dict))]

    def describe(self):
        return f"`{format_path(self.path_list)}`: must be left out"

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return f"`{format_path(self.path_list)}` must be left out; this token does not allow it"


@dataclass(frozen=True)
class EmailInDomain:
    """The string at `path_list` is one bare email address in a domain.

    Grammar: `local@domain`, the local part a dot-atom of
    `[A-Za-z0-9_+-]`; the domain one of `domain_list` (any letter case),
    or a subdomain of one with `include_subdomains`. Display names,
    comments, quoted local parts, lists and IP literals are refused. On an
    array of strings, every item must match.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument, or of an
            array of strings.
        domain_list (list[str]): Allowed domains, ASCII (international
            ones in A-labels, `xn--...`); stored in lower case.
        include_subdomains (bool): Also allow subdomains of the domains.
        required (bool): See `Equals`; on an array, the array itself is
            required.
    """

    path_list: list
    domain_list: list
    include_subdomains: bool = False
    required: bool = True
    _pattern: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _check_path(self.path_list)
        _require_bool(self.include_subdomains, "include_subdomains")
        domain_list = gr.normalize_domain_list(self.domain_list)
        pattern = gr.build_email_pattern(domain_list, self.include_subdomains)
        gr.check_pattern(pattern, f"name@{domain_list[0]}")
        object.__setattr__(self, "domain_list", domain_list)
        object.__setattr__(self, "_pattern", pattern)

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, MATCHES_EXPRESSION,
                                       {"pattern": self._pattern}, self.required,
                                       allow_array=True)

    def accepts(self, value):
        return gr.matches(self._pattern, value)

    def describe(self, is_array=False):
        return _describe(self.path_list, self._get_requirement(), self.required, is_array)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint=f"send one bare address per item or argument, "
                             f"e.g. name@{self.domain_list[0]}",
                        item_accepts=self.accepts, accepts=self.accepts)

    def _get_requirement(self):
        return (f"one bare email address in "
                f"{_get_domain_text(self.domain_list, self.include_subdomains)}")


@dataclass(frozen=True)
class EmailListInDomain:
    """The string at `path_list` is a list of bare addresses in a domain.

    For tools that take several recipients as one comma-separated string:
    addresses as in `EmailInDomain`, separated by `,` and at most one
    space (`a@foo.com, b@foo.com`). Empty items, other separators and a
    trailing comma are refused.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument.
        domain_list (list[str]): See `EmailInDomain`.
        include_subdomains (bool): See `EmailInDomain`.
        required (bool): See `Equals`.
    """

    path_list: list
    domain_list: list
    include_subdomains: bool = False
    required: bool = True
    _pattern: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _check_path(self.path_list)
        _require_bool(self.include_subdomains, "include_subdomains")
        domain_list = gr.normalize_domain_list(self.domain_list)
        pattern = gr.build_email_list_pattern(domain_list, self.include_subdomains)
        gr.check_pattern(pattern, f"name@{domain_list[0]}, other@{domain_list[0]}")
        object.__setattr__(self, "domain_list", domain_list)
        object.__setattr__(self, "_pattern", pattern)

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, MATCHES_EXPRESSION,
                                       {"pattern": self._pattern}, self.required,
                                       allow_array=False)

    def accepts(self, value):
        return gr.matches(self._pattern, value)

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        domain = self.domain_list[0]
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint=f"e.g. name@{domain}, other@{domain}", accepts=self.accepts)

    def _get_requirement(self):
        return (f"bare email addresses in "
                f"{_get_domain_text(self.domain_list, self.include_subdomains)}, "
                f"separated by commas")


@dataclass(frozen=True)
class UrlHostIn:
    """The string at `path_list` is a URL on an allowed host.

    Grammar: `scheme://host[:port]`, then the end or `/`, `?` or `#` and
    printable ASCII without spaces. Scheme and host in any letter case; no
    user info, no IP literal, no `%` or `\\` before the path. On an array
    of strings, every item must match.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument, or of an
            array of strings.
        host_list (list[str]): Allowed hosts, normalized as domains (see
            `EmailInDomain`).
        include_subdomains (bool): Also allow subdomains of the hosts.
        scheme_list (list[str] | tuple[str]): Allowed schemes, `https` by
            default; stored in lower case.
        port_list (list[int] | None): Allowed ports, or None for any. With
            ports, a URL without one is allowed only when the default port
            of every scheme (80 for http and ws, 443 for https and wss) is
            listed.
        required (bool): See `EmailInDomain`.
        default_scheme (str | None): None (default), or one of the
            schemes: then a URL without `scheme://` (`host[:port]`, then
            the end or `/`, `?` or `#` and the rest) is also allowed, read
            as a URL of this scheme. Stored in lower case and moved first
            in `scheme_list`, so that the pattern, which cannot say which
            scheme is the default, reads back the same.
    """

    path_list: list
    host_list: list
    include_subdomains: bool = False
    scheme_list: tuple = ("https",)
    port_list: list | None = None
    required: bool = True
    default_scheme: str | None = None
    _pattern: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _check_path(self.path_list)
        _require_bool(self.include_subdomains, "include_subdomains")
        host_list = gr.normalize_domain_list(self.host_list)
        scheme_list = gr.normalize_scheme_list(self.scheme_list)
        port_list = gr.normalize_port_list(self.port_list)
        default_scheme = gr.normalize_default_scheme(self.default_scheme, scheme_list)
        if default_scheme is not None:
            scheme_list = [default_scheme,
                           *[scheme for scheme in scheme_list if scheme != default_scheme]]
        pattern = gr.build_url_pattern(host_list, self.include_subdomains, scheme_list,
                                       port_list, default_scheme is not None)
        gr.check_pattern(pattern, self._get_example(host_list, scheme_list, port_list))
        object.__setattr__(self, "host_list", host_list)
        object.__setattr__(self, "scheme_list", scheme_list)
        object.__setattr__(self, "port_list", port_list)
        object.__setattr__(self, "default_scheme", default_scheme)
        object.__setattr__(self, "_pattern", pattern)

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, MATCHES_EXPRESSION,
                                       {"pattern": self._pattern}, self.required,
                                       allow_array=True)

    def accepts(self, value):
        return gr.matches(self._pattern, value)

    def describe(self, is_array=False):
        return _describe(self.path_list, self._get_requirement(), self.required, is_array)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        example = self._get_example(self.host_list, self.scheme_list, self.port_list)
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint=f"e.g. {example}", item_accepts=self.accepts,
                        accepts=self.accepts)

    def _get_requirement(self):
        scheme_text = " or ".join(self.scheme_list)
        if self.default_scheme is not None:
            scheme_text += f", or without a scheme for {self.default_scheme}"
        host_text = _get_domain_text(self.host_list, self.include_subdomains)
        port_text = ""
        if self.port_list is not None:
            port_text = f", port {' or '.join(str(port) for port in self.port_list)}"
        return f"a URL ({scheme_text}) on {host_text}{port_text}, without user info"

    @staticmethod
    def _get_example(host_list, scheme_list, port_list):
        """Return a URL the pattern accepts: a port only where one is needed."""
        url = f"{scheme_list[0]}://{host_list[0]}"
        pattern = gr.build_url_pattern(host_list, False, scheme_list, port_list)
        if not gr.matches(pattern, url + "/"):
            url += f":{port_list[0]}"
        return url + "/"


@dataclass(frozen=True)
class PathBeneath:
    """The string at `path_list` is `root` or an absolute path beneath it.

    Grammar: `root/segment/...`, segments of `[A-Za-z0-9._ -]`, never `.`
    or `..`; no empty segment (`//`), no trailing slash, no `\\`, no NUL.
    A lexical check: it holds only if the executor does not follow symlinks
    out of `root` (typed_constraints_plan.md, T11). On an array of
    strings, every item must match.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument, or of an
            array of strings.
        root (str): Absolute POSIX directory; stored without its trailing
            slash.
        required (bool): See `EmailInDomain`.
    """

    path_list: list
    root: str
    required: bool = True
    _pattern: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _check_path(self.path_list)
        # its grammar already excludes the characters of UNSAFE_CHARACTERS
        root = gr.normalize_root(self.root)
        pattern = gr.build_path_pattern(root)
        gr.check_pattern(pattern, self._get_example(root))
        object.__setattr__(self, "root", root)
        object.__setattr__(self, "_pattern", pattern)

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, MATCHES_EXPRESSION,
                                       {"pattern": self._pattern}, self.required,
                                       allow_array=True)

    def accepts(self, value):
        return gr.matches(self._pattern, value)

    def describe(self, is_array=False):
        return (_describe(self.path_list, self._get_requirement(), self.required, is_array)
                + f"; holds only if the server does not follow symlinks out of "
                  f"{quote_value(self.root)}")

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint=f"e.g. {quote_value(self._get_example(self.root))}",
                        item_accepts=self.accepts, accepts=self.accepts)

    def _get_requirement(self):
        return (f"{quote_value(self.root)} or an absolute path beneath it, "
                f"without `.` or `..` segments, `//`, `\\` or a trailing slash")

    @staticmethod
    def _get_example(root):
        return "/name" if root == "/" else f"{root}/name"


@dataclass(frozen=True)
class NamePrefix:
    """The string at `path_list` is a name starting with `prefix`.

    For git branches (`agent/`) and resource names (`projects/p1/`): the
    prefix, then letters, digits, `.`, `_`, `/` and `-`; no `..`, no `//`
    and no `.lock` suffix anywhere in the name. On an array of strings,
    every item must match.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument, or of an
            array of strings.
        prefix (str): Required start of the name, in the same charset.
        required (bool): See `EmailInDomain`.
    """

    path_list: list
    prefix: str
    required: bool = True
    _pattern: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        _check_path(self.path_list)
        # its grammar already excludes the characters of UNSAFE_CHARACTERS
        prefix = gr.normalize_prefix(self.prefix)
        pattern = gr.build_prefix_pattern(prefix)
        gr.check_pattern(pattern, f"{prefix}name")
        object.__setattr__(self, "_pattern", pattern)

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, NAME_EXPRESSION,
                                       {"pattern": self._pattern}, self.required,
                                       allow_array=True)

    def accepts(self, value):
        return (gr.matches(self._pattern, value) and ".." not in value
                and "//" not in value and not value.endswith(".lock"))

    def describe(self, is_array=False):
        return _describe(self.path_list, self._get_requirement(), self.required, is_array)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint=f"e.g. {quote_value(self.prefix + 'name')}",
                        item_accepts=self.accepts, accepts=self.accepts)

    def _get_requirement(self):
        return (f"a name starting with {quote_value(self.prefix)}, made of letters, "
                f"digits, `.`, `_`, `/` and `-`, without `..`, `//` or a `.lock` suffix")


@dataclass(frozen=True)
class MaxLength:
    """The string at `path_list` is at most `max_length` bytes long (UTF-8).

    Biscuit counts bytes, not characters: `é` counts 2.

    Attributes:
        path_list (list[str | int]): Path of a `string` argument.
        max_length (int): Inclusive maximum, in UTF-8 bytes.
        required (bool): See `Equals`.
    """

    path_list: list
    max_length: int
    required: bool = True

    def __post_init__(self):
        _check_path(self.path_list)
        _require_count(self.max_length, "max_length")

    def compile(self, schema_dict):
        return _make_string_conditions(schema_dict, self.path_list, LENGTH_EXPRESSION,
                                       {"max_length": self.max_length}, self.required,
                                       allow_array=False)

    def accepts(self, value):
        return isinstance(value, str) and len(value.encode("utf-8")) <= self.max_length

    def describe(self):
        return _describe(self.path_list, self._get_requirement(), self.required)

    def to_schema_fragment(self):
        return None

    def explain_violation(self, value):
        return _explain(self.path_list, value, self._get_requirement(), self.required,
                        hint="shorten it", accepts=self.accepts)

    def _get_requirement(self):
        return f"at most {_count(self.max_length, 'byte')} long (UTF-8)"


@dataclass(frozen=True)
class MaxItems:
    """The array at `path_list` has at most `max_count` items.

    An absent array passes.

    Attributes:
        path_list (list[str | int]): Path of an `array` argument.
        max_count (int): Inclusive maximum number of items.
    """

    path_list: list
    max_count: int

    def __post_init__(self):
        _check_path(self.path_list)
        _require_count(self.max_count, "max_count")

    def compile(self, schema_dict):
        sub_schema_dict = _get_argument_schema(schema_dict, self.path_list)
        if ts.get_type_set(sub_schema_dict) - {"null"} != {"array"}:
            raise _type_error(sub_schema_dict,
                              f"MaxItems needs an array argument: {self.path_list!r}")
        # indexes are contiguous: an item at max_count means one too many
        item_path_list = list(self.path_list) + [self.max_count]
        return [_Condition(_REJECT, MAX_ITEMS_LEAF_PREDICATE, "", {"path": item_path_list}),
                _Condition(_REJECT, MAX_ITEMS_CONTAINER_PREDICATE, "",
                           {"path": item_path_list})]

    def describe(self):
        return f"`{format_path(self.path_list)}`: at most {_count(self.max_count, 'item')}"

    def to_schema_fragment(self):
        return {"maxItems": self.max_count}

    def explain_violation(self, value):
        path = format_path(self.path_list)
        if isinstance(value, list):
            return (f"`{path}` has {_count(len(value), 'item')}, more than "
                    f"{self.max_count}; send at most {self.max_count}, in several calls "
                    f"if needed")
        return f"`{path}` must have at most {_count(self.max_count, 'item')}"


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
            constraint does not fit its argument's schema, the block's
            regex checks could cost more than `MAX_PATTERN_COST` per
            call, or `expires_at` is not an aware datetime.
    """
    if not tool_policy_list:
        raise er.PolicyError(er.EMPTY_BLOCK, "a caveat block needs at least one ToolPolicy")
    block = BlockBuilder()
    block.add_check(get_projection_check())
    for check in _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
        block.add_check(check)
    return block


def compile_grant_block(tool_policy_list, schema_by_tool_dict, expires_at=None, user=None):
    """Compile policies into an authority block that grants the tools.

    Adds one `right(server, tool)` fact per policy, matching the default
    policy of `ts.get_policy_list()`, `ad:compiler(COMPILER_VERSION)`, the
    projection check, plus the same binding and constraint checks as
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
        ValueError: `tool_policy_list` is empty (the token would grant no
            tool), a tool has no schema, a constraint does not fit its
            argument's schema, the block's regex checks could cost more
            than `MAX_PATTERN_COST` per call, `expires_at` is not an
            aware datetime, or `user` is not a non-empty string.
    """
    if not tool_policy_list:
        raise er.PolicyError(er.EMPTY_BLOCK, "a grant block needs at least one ToolPolicy")
    builder = BiscuitBuilder()
    builder.add_fact(Fact(_COMPILER_FACT_CODE, {"version": COMPILER_VERSION}))
    if user is not None:
        if not isinstance(user, str) or not user:
            raise er.PolicyError(er.INVALID_PARAMETER,
                                 f"user must be a non-empty string: {user!r}")
        check_text(user, "user")
        builder.add_fact(Fact("user({user})", {"user": user}))
    for tool_policy in tool_policy_list:
        builder.add_fact(Fact("right({server}, {tool})", {
            "server": tool_policy.server_name, "tool": tool_policy.tool_name,
        }))
    builder.add_check(get_projection_check())
    for check in _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
        builder.add_check(check)
    return builder


def get_projection_check(min_version=REQUIRED_PROJECTION_VERSION):
    """Return the check a compiled block makes on the authorizer's projection.

    Args:
        min_version (int): Oldest accepted `mcp:projection` version.

    Returns:
        Check: `check if mcp:projection($v), $v >= <min_version>`. An
        authorizer that emits no `mcp:projection` fact fails it too.
    """
    return Check(_PROJECTION_CHECK_CODE, {"min_version": min_version})


def is_projection_check(check_source):
    """Return whether a check is the check of `get_projection_check`."""
    return _PROJECTION_CHECK_PATTERN.fullmatch(check_source) is not None


def get_resource_check(resource_uri):
    """Return the audience check binding a token to one server endpoint.

    Args:
        resource_uri (str): Canonical URI of the endpoint (RFC 8707), the
            `mcp:resource` value its authorizer adds.

    Returns:
        Check: `check if mcp:resource(<resource_uri>)`.

    Raises:
        ValueError: resource_uri holds a character of `UNSAFE_CHARACTERS`.
    """
    check_text(resource_uri, "resource URI")
    return Check(_RESOURCE_CHECK_CODE, {"resource": resource_uri})


def is_resource_check(check_source):
    """Return whether a check is an audience check of `get_resource_check`."""
    return _RESOURCE_CHECK_PATTERN.fullmatch(check_source) is not None


def is_expiry_check(check_source):
    """Return whether a check is an expiry check as compiled by this module.

    Args:
        check_source (str): Source of one check, e.g. an item of
            `ts.get_failed_check_list(error, token, check_list)`.

    Returns:
        bool: True for `check if time($t), $t <= <date>` exactly. Expiry
        written in any other form (raw Datalog) is not recognized.
    """
    return _EXPIRY_CHECK_PATTERN.fullmatch(check_source) is not None


def get_guarded_code(quantifier, predicate_code, expression_code):
    """Return the code of a condition guarded by its tool, with placeholders.

    Args:
        quantifier (str): `"exists"` (`check if`) or `"reject"` (`reject if`).
        predicate_code (str): Predicates of the condition.
        expression_code (str): Expressions of the condition; may be empty
            for `reject`.

    Returns:
        str: Datalog with `{guard_server}`, `{guard_tool}` and the
        condition's own placeholders.
    """
    if quantifier == _REJECT:
        # only calls of this tool can match
        code = f"reject if {_REJECT_GUARD}, {predicate_code}"
        if expression_code:
            code += f", {expression_code}"
        return code
    # passes for other tools, when the constraint holds, or for a listing
    return (f"check if {_GUARD_PREDICATES}, {_GUARD_EXPRESSION} "
            f"or {predicate_code}, {expression_code} "
            f"or {_LISTING_ALTERNATIVE}")


def get_string_shape_list(expression_code):
    """Return the (quantifier, predicate, expression) shapes of a string constraint.

    One per variant of `_make_string_conditions`: required string,
    optional string, items of an array. The decompiler matches them.
    """
    return [
        (_EXISTS, ARG_PREDICATE, expression_code),
        (_REJECT, ARG_PREDICATE, f"!({expression_code})"),
        (_REJECT, ITEM_PREDICATE, f"{ITEM_PREFIX_EXPRESSION}!({expression_code})"),
    ]


def check_text(value, label):
    """Raise ValueError if a string written into a block holds an unsafe character.

    Args:
        value (object): Value written into a compiled block; only strings
            are checked.
        label (str): What it is, for the error message.

    Raises:
        ValueError: value is a string holding a character of
            `UNSAFE_CHARACTERS`.
    """
    if not isinstance(value, str):
        return
    if any(character in UNSAFE_CHARACTERS for character in value):
        raise er.PolicyError(er.PARAMETER_RULE, f"{label} must not contain '\"', '\\' or a "
                                                f"line break: {value!r}")
    if ts.holds_surrogate(value):
        raise er.PolicyError(er.PARAMETER_RULE, f"{label} must be Unicode text, without a "
                                                f"UTF-16 surrogate: {value!r}")


def has_mixed_kinds(value_iterable):
    """Return whether values hold more than one kind: strings, numbers, booleans.

    Biscuit sets hold one type of term. Date-time strings (and `datetime`
    values) are strings here: on a date-time argument they all become
    dates. Python sets also merge `True` with 1 and `False` with 0.
    """
    return len({_get_value_kind(value) for value in value_iterable}) > 1


def format_path(path_list):
    """Return an argument path for messages: `to`, `filters.max_price`, `to[1]`."""
    text = ""
    for step in path_list:
        if isinstance(step, int):
            text += f"[{step}]"
        elif text:
            text += f".{step}"
        else:
            text += str(step)
    return text


def quote_value(value):
    """Return a value as quoted data for messages, at most QUOTE_LENGTH characters."""
    text = _render_value(value)
    if len(text) > QUOTE_LENGTH:
        text = text[:QUOTE_LENGTH - 3] + "..."
    return text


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
    # estimated cost of one evaluation of its regex, in hundredths of a
    # microsecond (0: none), evaluated once per item of item_path_list if set
    pattern_cost: int = 0
    item_path_list: list | None = None


def _check_path(path_list):
    """Raise ValueError unless every step is a safe key or a projectable index.

    The projection only emits indexes from 0 up: a negative one would make
    a required constraint deny every call and an optional one never fire.
    """
    for step in path_list:
        if isinstance(step, bool) or not isinstance(step, (str, int)):
            raise er.PolicyError(er.INVALID_PARAMETER,
                                 f"argument path step must be a key or an index: {step!r}")
        if isinstance(step, int) and not 0 <= step <= ts.MAX_SAFE_INTEGER:
            raise er.PolicyError(er.INVALID_PARAMETER,
                                 f"argument path index must be in [0, 2^53 - 1]: {step!r}")
        check_text(step, "argument path step")


def _check_values(value_iterable):
    """Raise ValueError if a string value holds an unsafe character."""
    for value in value_iterable:
        check_text(value, "string value")


def _check_value_mix(value_iterable):
    """Raise ValueError if a value set holds more than one kind of value."""
    if has_mixed_kinds(value_iterable):
        raise er.PolicyError(er.INVALID_PARAMETER, "a value set must hold strings only, "
                                                   "numbers only or booleans only")


def _get_value_kind(value):
    """Return the kind of a value in a set: "boolean", "number" or "string"."""
    # bool must be tested before int: bool is a subclass of int
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float, Decimal)):
        return "number"
    return "string"


def _get_argument_schema(schema_dict, path_list):
    """Return the sub-schema at path_list, or raise ValueError."""
    sub_schema_dict = ts.get_sub_schema(schema_dict, path_list)
    if sub_schema_dict is None:
        raise er.PolicyError(er.UNKNOWN_PATH, f"unknown argument path: {path_list!r}")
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
        code = er.NOT_SCALAR if type_set - {"null"} else er.UNTYPED_ARGUMENT
        raise er.PolicyError(code, f"constraint needs a scalar-typed argument: {path_list!r}")
    return sub_schema_dict


def _is_string_schema(schema_dict):
    """Return whether a sub-schema types a string that is projected as one."""
    return (ts.get_type_set(schema_dict) - {"null"} == {"string"}
            and schema_dict.get("format") != "date-time")


def _get_string_kind(schema_dict, path_list, allow_array):
    """Return "string" or "array" for a string constraint's path, or raise ValueError."""
    sub_schema_dict = _get_argument_schema(schema_dict, path_list)
    if _is_string_schema(sub_schema_dict):
        return "string"
    if allow_array and ts.get_type_set(sub_schema_dict) - {"null"} == {"array"}:
        item_schema_dict = ts.get_sub_schema(sub_schema_dict, [0])
        if item_schema_dict is not None and _is_string_schema(item_schema_dict):
            return "array"

    expected = "a string argument or an array of strings" if allow_array \
        else "a string argument"
    raise _type_error(sub_schema_dict,
                      f"constraint needs {expected} (not date-time): {path_list!r}")


def _convert_value(value, schema_dict, path_list):
    """Convert value like a projected argument; its JSON type must be the argument's.

    A value of another type never equals a projected argument: a check on
    it would never fire (`Forbid`) or always fail (`Equals`).
    """
    # bool must be tested before int: bool is a subclass of int
    if isinstance(value, bool):
        kind, type_set, expected = "boolean", {"boolean"}, "a boolean"
    elif isinstance(value, (int, float, Decimal)):
        kind, type_set, expected = "numeric", {"integer", "number"}, "an integer/number"
    else:
        # strings, and datetimes (date-time strings)
        kind, type_set, expected = "string", {"string"}, "a string"
    if not ts.get_type_set(schema_dict) & type_set:
        raise er.PolicyError(er.WRONG_TYPE,
                             f"{kind} value needs {expected} argument: {path_list!r}")

    return _convert_leaf_value(value, schema_dict)


def _convert_leaf_value(value, schema_dict):
    """Convert a value or bound like a projected argument, or raise PolicyError.

    A date-time must be whole seconds: biscuit dates have none, and the
    truncation would loosen the check (an `after` bound, an `Equals` that
    a call later within the same second also passes). A date-time string
    is read from its text: `datetime` keeps 6 digits of the fraction, so
    `.0000001` would read as whole seconds.
    """
    try:
        result = ts.convert_leaf_value(value, schema_dict)
    except ts.ProjectionError as error:
        raise er.PolicyError(er.UNPROJECTABLE_VALUE, str(error)) from None

    if not isinstance(result, datetime):
        return result
    if isinstance(value, str):
        is_sub_second = _NON_ZERO_FRACTION_PATTERN.search(value) is not None
    else:
        is_sub_second = bool(result.microsecond)
        value = value.isoformat()
    if is_sub_second:
        raise er.PolicyError(er.SUB_SECOND_DATE_TIME, f"sub-second date-time: {value!r}")
    return result


def _type_error(sub_schema_dict, message):
    """Return the PolicyError of a constraint on an argument of another type.

    An untyped argument gets `untyped_argument`, a typed one `wrong_type`.
    """
    code = er.WRONG_TYPE if ts.get_type_set(sub_schema_dict) - {"null"} else er.UNTYPED_ARGUMENT
    return er.PolicyError(code, message)


def _convert_value_set(value_set, schema_dict, path_list):
    """Convert every value of value_set like a projected argument."""
    return {_convert_value(value, schema_dict, path_list) for value in value_set}


def _make_value_condition(path_list, expression_code, parameter_dict, required,
                          pattern_cost=0):
    """Return the conditions on the single argument at path_list (as $v).

    required: the argument must exist and satisfy the expression; otherwise
    only a present argument violating it denies.
    """
    if required:
        return [_Condition(_EXISTS, ARG_PREDICATE, expression_code,
                           {"path": list(path_list), **parameter_dict}, pattern_cost)]
    return [_Condition(_REJECT, ARG_PREDICATE, f"!({expression_code})",
                       {"path": list(path_list), **parameter_dict}, pattern_cost)]


def _make_string_conditions(schema_dict, path_list, expression_code, parameter_dict,
                            required, allow_array):
    """Return the conditions of a typed string constraint (see the module docstring)."""
    pattern_cost = 0
    if "pattern" in parameter_dict:
        pattern_cost = (PATTERN_BASE_COST
                        + PATTERN_CHARACTER_COST * len(parameter_dict["pattern"]))
    if _get_string_kind(schema_dict, path_list, allow_array) == "string":
        return _make_value_condition(path_list, expression_code, parameter_dict, required,
                                     pattern_cost)

    # every item
    condition_list = [
        _Condition(_REJECT, ITEM_PREDICATE,
                   f"{ITEM_PREFIX_EXPRESSION}!({expression_code})",
                   {"prefix": list(path_list), **parameter_dict}, pattern_cost,
                   list(path_list)),
    ]
    if required:
        condition_list.append(_Condition(_EXISTS, CONTAINER_PREDICATE,
                                         ARRAY_PRESENT_EXPRESSION,
                                         {"path": list(path_list), "array_kind": ARRAY_KIND}))
    return condition_list


def _make_bound_condition(schema_dict, path_list, min_value, max_value, required, is_date):
    """Return a condition min_value <= $v <= max_value (either may be None)."""
    if min_value is None and max_value is None:
        raise er.PolicyError(er.NO_BOUNDS, f"bound constraint without bounds: {path_list!r}")
    sub_schema_dict = _get_scalar_schema(schema_dict, path_list)
    type_set = ts.get_type_set(sub_schema_dict) - {"null"}
    # a value of another type of the argument could only deny, with an
    # evaluation error
    if is_date and (type_set != {"string"} or sub_schema_dict.get("format") != "date-time"):
        raise er.PolicyError(er.WRONG_TYPE,
                             f"DateRange needs a date-time string argument: {path_list!r}")
    if not is_date and not type_set <= {"integer", "number"}:
        raise er.PolicyError(er.WRONG_TYPE, f"numeric bound needs an argument typed integer "
                                            f"or number only: {path_list!r}")

    expression_list = []
    parameter_dict = {}
    if min_value is not None:
        expression_list.append(MIN_EXPRESSION)
        parameter_dict["min_value"] = _convert_leaf_value(min_value, sub_schema_dict)
    if max_value is not None:
        expression_list.append(MAX_EXPRESSION)
        parameter_dict["max_value"] = _convert_leaf_value(max_value, sub_schema_dict)

    # compared in projected units: no call could pass
    if len(parameter_dict) == 2 and parameter_dict["min_value"] > parameter_dict["max_value"]:
        raise er.PolicyError(er.EMPTY_RANGE,
                             f"lower bound above the upper bound: {path_list!r}")

    return _make_value_condition(path_list, BOUND_SEPARATOR.join(expression_list),
                                 parameter_dict, required)


def get_binding_check(binding_list):
    """Return the binding check of a block.

    Args:
        binding_list (list[tuple[str, str, bytes]]): `(server, tool,
            schema hash)` per policy of the block, in policy order.

    Returns:
        Check: `check if mcp:schema(S1, T1, H1) or mcp:schema(S2, T2, H2)
        or ...`, which passes for the listed tools with these schemas only.
    """
    alternative_list = []
    parameter_dict = {}
    for index, (server_name, tool_name, schema_hash) in enumerate(binding_list):
        # only placeholder names are formatted here; values are parameters
        alternative_list.append(BINDING_ALTERNATIVE_CODE.format(
            server=f"{{server_{index}}}", tool=f"{{tool_{index}}}",
            schema_hash=f"{{schema_hash_{index}}}"))
        parameter_dict[f"server_{index}"] = server_name
        parameter_dict[f"tool_{index}"] = tool_name
        parameter_dict[f"schema_hash_{index}"] = schema_hash
    return Check("check if " + BINDING_SEPARATOR.join(alternative_list), parameter_dict)


def _get_check_list(tool_policy_list, schema_by_tool_dict, expires_at):
    """Return the binding check, the constraint checks of all policies, and the expiry."""
    binding_list = []
    check_list = []
    cost = 0
    for tool_policy in tool_policy_list:
        key = (tool_policy.server_name, tool_policy.tool_name)
        if key not in schema_by_tool_dict:
            raise er.PolicyError(er.NO_SCHEMA, f"no inputSchema for tool: {key!r}")
        # bound to the schema it is compiled against
        binding_list.append((*key, ts.get_schema_hash(schema_by_tool_dict[key])))

        # typed as the projection types call arguments
        schema_dict = ts.normalize_schema(schema_by_tool_dict[key])
        condition_list = []
        for constraint in tool_policy.constraint_list:
            condition_list += constraint.compile(schema_dict)
        condition_list, policy_cost = _bound_pattern_cost(
            tool_policy.constraint_list, condition_list, schema_dict)
        cost += policy_cost
        check_list += [_make_guarded_check(condition, *key) for condition in condition_list]

    check_list.insert(0, get_binding_check(binding_list))

    if cost > MAX_PATTERN_COST:
        raise er.PolicyError(er.COST_LIMIT,
                             f"the regex checks of one block could take about "
                             f"{cost / 100_000:.1f} ms per call, more than "
                             f"{MAX_PATTERN_COST / 100_000:g} ms: lower max_items, list fewer "
                             f"domains or hosts, or use fewer typed constraints")
    if expires_at is not None:
        if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
            raise er.PolicyError(er.BAD_EXPIRY,
                                 f"expires_at must be an aware datetime: {expires_at!r}")
        # biscuit_auth takes UTC datetimes only: the same instant in UTC
        check_list.append(Check(_EXPIRY_CHECK_CODE, {"expires_at": expires_at.astimezone(UTC)}))
    return check_list


def _bound_pattern_cost(constraint_list, condition_list, schema_dict):
    """Return (conditions with item bounds added, worst-case regex cost).

    The cost is in hundredths of a microsecond.

    Arrays checked item by item by a regex condition get
    `MaxItems(path, DEFAULT_MAX_ITEMS)` unless the policy bounds them.
    """
    max_count_by_path = {}
    for constraint in constraint_list:
        if isinstance(constraint, MaxItems):
            path = tuple(constraint.path_list)
            max_count_by_path[path] = min(constraint.max_count,
                                          max_count_by_path.get(path, constraint.max_count))

    added_condition_list = []
    cost = 0
    for condition in condition_list:
        if not condition.pattern_cost:
            continue
        if condition.item_path_list is None:
            cost += condition.pattern_cost
            continue
        path = tuple(condition.item_path_list)
        if path not in max_count_by_path:
            max_count_by_path[path] = DEFAULT_MAX_ITEMS
            added_condition_list += MaxItems(list(path), DEFAULT_MAX_ITEMS).compile(schema_dict)
        cost += condition.pattern_cost * max_count_by_path[path]

    return condition_list + added_condition_list, cost


def _make_guarded_check(condition, server_name, tool_name):
    """Return condition as a Check that only applies to server/tool calls."""
    parameter_dict = {**condition.parameter_dict,
                      "guard_server": server_name, "guard_tool": tool_name}
    code = get_guarded_code(condition.quantifier, condition.predicate_code,
                            condition.expression_code)
    return Check(code, parameter_dict)


def _require_bool(value, name):
    # a ValueError, as for other bad parameters: json_form reports them all
    if not isinstance(value, bool):
        raise er.PolicyError(er.INVALID_PARAMETER, f"{name} must be a boolean: {value!r}")


def _require_count(value, name):
    # max_items writes the index of its count: the range of path indexes
    if isinstance(value, bool) or not isinstance(value, int) \
            or not 0 <= value <= ts.MAX_SAFE_INTEGER:
        raise er.PolicyError(er.INVALID_PARAMETER,
                             f"{name} must be an integer in [0, 2^53 - 1]: {value!r}")


def _to_schema_number(value):
    """Return a bound as a JSON number: an int when integral, else a float.

    Rounding a decimal of at most 6 places to the nearest float keeps its
    order with the arguments, which validators also read as floats.
    """
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    return value


def _to_schema_value_list(value_list):
    """Return values as JSON values for `const` / `enum`, or None.

    None when a value has no exact JSON form: a date-time would be compared
    as a string, stricter than the instant the check compares.
    """
    schema_value_list = []
    for value in value_list:
        if isinstance(value, datetime) or not isinstance(value, (bool, int, str, Decimal)):
            return None
        schema_value_list.append(_to_schema_number(value))

    return schema_value_list


def sort_values(value_iterable):
    """Return values in the order of messages and listings.

    Booleans (false first), then numbers in numeric order, then strings in
    code point order, then date-times in time order.
    """
    return sorted(value_iterable, key=_get_value_order)


def _get_value_order(value):
    """Return the sort key of one value (see `sort_values`)."""
    if isinstance(value, bool):
        return 0, value
    if isinstance(value, (int, float, Decimal)):
        return 1, _to_exact_decimal(value)
    if isinstance(value, str):
        return 2, value
    if isinstance(value, datetime):
        return 3, value
    return 4, repr(value)


def _to_exact_decimal(value):
    """Return a number as a Decimal; a float as its shortest decimal (`repr`)."""
    if isinstance(value, Decimal):
        return value
    return Decimal(repr(value)) if isinstance(value, float) else Decimal(value)


def _render_number(value):
    """Return a number positionally: integral values without a fraction, no exponent."""
    decimal_value = _to_exact_decimal(value)
    if not decimal_value.is_finite():
        return str(value)
    if decimal_value == decimal_value.to_integral_value():
        return str(int(decimal_value))
    # normalize() would round to the context's 28 digits; format() does not
    return format(decimal_value, "f").rstrip("0")


def _count(count, noun):
    """Return `1 noun` or `N nouns`."""
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _render_value(value):
    """Return value as JSON-like text: numbers bare, strings quoted and escaped."""
    # bool is a subclass of int: rendered by json.dumps
    if isinstance(value, (int, float, Decimal)) and not isinstance(value, bool):
        return _render_number(value)
    if isinstance(value, datetime):
        text = value.isoformat()
        return text.removesuffix("+00:00") + "Z" if text.endswith("+00:00") else text
    if isinstance(value, (set, frozenset)):
        value = sort_values(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_render_value(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=True, default=str)


def _is_same_value(value, allowed):
    """Return whether a JSON value equals an allowed value in real units.

    A date-time string equals an allowed date-time when it names the same
    instant, in whole seconds, as the projection reads it.
    """
    if isinstance(value, bool) or isinstance(allowed, bool):
        return value is allowed
    if isinstance(value, (int, float)) and isinstance(allowed, (int, float, Decimal)):
        return Decimal(str(value)) == Decimal(str(allowed))
    if isinstance(value, str) and isinstance(allowed, datetime):
        try:
            instant = ts.convert_leaf_value(value, {"format": "date-time"})
        except ts.ProjectionError:
            return False
        return instant.replace(microsecond=0) == allowed
    return value == allowed


def _get_domain_text(domain_list, include_subdomains):
    text = " or ".join(domain_list)
    if include_subdomains:
        text += " (or a subdomain)"
    return text


def _describe(path_list, requirement, required, is_array=False):
    """Return `path`: requirement, with the array and required notes.

    is_array: the argument is an array whose items the constraint checks.
    """
    text = f"`{format_path(path_list)}`: {requirement}"
    if is_array:
        text += " (every item)"
    return text + (" (required)" if required else " (when present)")


def _explain(path_list, value, requirement, required, hint="", item_accepts=None,
             accepts=None):
    """Return why value (MISSING if absent) breaks a constraint, and how to fix it.

    item_accepts: for constraints that check every item of an array, the
    item predicate, to name the first failing item. accepts: the predicate
    of a single value, to tell a passing value (the denial came from
    another rule) from a failing one.
    """
    path = format_path(path_list)
    suffix = f"; {hint}" if hint else ""
    if value is MISSING:
        if required:
            return f"`{path}` is missing; this token requires it: {requirement}"
        return f"`{path}` must be {requirement}"
    if value is None:
        return f"`{path}` is null; it must be {requirement}"

    if isinstance(value, list) and item_accepts is not None:
        for index, item in enumerate(value):
            if isinstance(item, (dict, list)):
                return f"`{path}[{index}]` must be a single value: {requirement}"
            if not item_accepts(item):
                return (f"`{path}[{index}]` = {quote_value(item)} is not "
                        f"{requirement}{suffix}")
        return f"`{path}`: every item must be {requirement}"

    if isinstance(value, (dict, list)):
        return f"`{path}` must be a single value: {requirement}"
    if accepts is not None and accepts(value):
        return f"`{path}` must be {requirement}"
    return f"`{path}` = {quote_value(value)} is not {requirement}{suffix}"
