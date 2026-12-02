"""
Intention:
    Caveat model: a typed vocabulary for restricting MCP (Model Context
    Protocol) tool calls, compiled into Biscuit Datalog blocks that work
    with the `mcp:*` facts projected by `agentdiet.tool_schema`.
    Constraints restrict one argument path; a `ToolPolicy` scopes
    constraints to one server + tool. The same policies compile either into
    an attenuation block (`compile_caveat_block`, no private key needed) or
    into an authority block that grants the tools (`compile_grant_block`,
    signed by the issuer).
    - value and bound constraints: `Equals`, `OneOf`, `AtMost`, `AtLeast`,
      `Between`, `DateRange`, `AllItemsIn`, `Forbid`;
    - typed string constraints, each accepting only a strict grammar that
      common parsers read one way: `EmailInDomain`, `EmailListInDomain`,
      `UrlHostIn`, `PathBeneath`, `NamePrefix`, `MaxLength`; and `MaxItems`
      for arrays;
    - `Absent`: the argument is not sent (an explicit `null` passes);
    - budgets, counted over calls by a server that keeps a budget ledger:
      `TotalAtMost` (the sum of a numeric argument) and `MaxCalls`.
    Every constraint also describes itself in plain words (`describe`) and
    explains a refusal with a way to fix the call (`explain_violation`), for
    the models and users that read refusals.

Implementation details:
    - the constraint classes are generated from the core's JSON Schema
      (`agentdiet.caveats.models`, `scripts/generate_models.py`): pydantic
      models named after the JSON form's types, with its field names,
      built by keyword (`AtMost(path=["amount"], max=Decimal("100"))`),
      frozen, validated and normalised by the core at construction (a
      malformed constraint raises `errors.PolicyError` with its code).
    - every function wraps the core library, in Rust (`agentdiet._core`, the
      crate's `compiler` and `messages` modules); constraints and policies
      cross as their JSON form. Compilation releases the GIL.
    - constraints are checked against the tool's `inputSchema` at compile
      time and raise `errors.PolicyError` instead of producing a check that
      would deny every call at runtime, or one whose meaning is unclear.
    - every block starts with the projection check (`get_projection_check`)
      and the binding check (`get_binding_check`): one alternative
      `mcp:schema(server, tool, hash)` per policy, which also denies the
      tools the block does not name; then the guarded conditions of each
      policy, then the expiry check. Grant blocks also hold
      `ad:compiler(COMPILER_VERSION)`, the user and one `right` per policy.
    - a budget compiles to a declaration, `ad:budget(server, tool, path,
      max)` (`"calls"` for `MaxCalls`), and to the ledger presence check of
      its policy, which only a server keeping a ledger passes; a required
      `TotalAtMost` also requires its argument. Two budgets of one block on
      the same tool and path are refused (`errors.DUPLICATE_BUDGET`), and a
      `TotalAtMost` path with an index (`errors.BUDGET_PATH`).
    - every value is written as a Biscuit term, never through Datalog text;
      strings holding a character of `UNSAFE_CHARACTERS` are refused.
    - `describe(constraint)`, `explain_violation(constraint, value)` and
      `to_schema_fragment(constraint)` give the plain words of listings and
      refusals and the JSON Schema keywords of listings; `MISSING` stands
      for an absent argument. `accepts(constraint, value)` and
      `get_pattern(constraint)` give the grammar's decision and pattern.

Usage tips:
    from decimal import Decimal
    from agentdiet.caveats import caveats as cv

    policy_list = [
        cv.ToolPolicy(server="orders.b.com", tool="query_orders", constraints=[
            cv.OneOf(path=["status"], values=["open", "shipped"]),
            cv.AtMost(path=["amount"], max=Decimal("100")),
            cv.AtMost(path=["limit"], max=100, required=False),
        ]),
    ]
    schema_by_tool_dict = {("orders.b.com", "query_orders"): query_schema}

    # holder side: restrict an existing token
    token = token.append(cv.compile_caveat_block(policy_list, schema_by_tool_dict))
    # issuer side: grant exactly these tools, to one user, until a date
    token = cv.compile_grant_block(policy_list, schema_by_tool_dict, expires_at=expiry,
                                   user="alice").build(root_private_key)

    cv.describe(cv.EmailInDomain(path=["to"], domains=["foo.com"]))
    # '`to`: one bare email address in foo.com (required)'
    cv.to_schema_fragment(cv.AtMost(path=["limit"], max=5))
    # {'maximum': 5}
"""

from agentdiet import _core
from agentdiet._core import (
    format_path,
    get_guarded_code,
    get_projection_check,
    get_resource_check,
    is_expiry_check,
    is_projection_check,
    is_resource_check,
)
from agentdiet.caveats import errors
from agentdiet.caveats.model_base import to_json_form
from agentdiet.caveats.models import (
    Absent,
    AllItemsIn,
    AtLeast,
    AtMost,
    Between,
    Constraint,
    DateRange,
    EmailInDomain,
    EmailListInDomain,
    Equals,
    Forbid,
    MaxCalls,
    MaxItems,
    MaxLength,
    NamePrefix,
    OneOf,
    PathBeneath,
    ToolConstraints,
    ToolPolicy,
    TotalAtMost,
    UrlHostIn,
)

# version of the compiler, written in grant blocks as `ad:compiler`
COMPILER_VERSION = _core.COMPILER_VERSION
# oldest projection emitting every fact the compiled checks read
REQUIRED_PROJECTION_VERSION = _core.REQUIRED_PROJECTION_VERSION
# cost model of the regex checks of one block, in hundredths of a
# microsecond: a base cost per evaluation plus one per pattern character
PATTERN_BASE_COST = _core.PATTERN_BASE_COST
PATTERN_CHARACTER_COST = _core.PATTERN_CHARACTER_COST
MAX_PATTERN_COST = _core.MAX_PATTERN_COST
# item bound added to arrays checked by a regex without `MaxItems`
DEFAULT_MAX_ITEMS = _core.DEFAULT_MAX_ITEMS
# length of quoted values in refusals, in code points
QUOTE_LENGTH = _core.QUOTE_LENGTH
# characters refused in the strings a block holds
UNSAFE_CHARACTERS = _core.UNSAFE_CHARACTERS
# quantifiers of `get_guarded_code`
EXISTS = "exists"
REJECT = "reject"


class _Missing:
    """An absent argument, for `explain_violation`."""

    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


def compile_caveat_block(tool_policy_list, schema_by_tool_dict, expires_at=None):
    """Compile policies into an attenuation block, which any holder can append.

    Args:
        tool_policy_list (list[ToolPolicy]): The tools the block allows and
            their constraints; tools without a policy are denied.
        schema_by_tool_dict (dict): `(server, tool)` -> the tool's
            `inputSchema`, for every policy.
        expires_at (datetime | None): Aware expiry of the block.

    Returns:
        BlockBuilder: The block, for `Biscuit.append`.

    Raises:
        PolicyError: A policy does not compile (see `errors`).
    """
    return _core.compile_caveat_block([to_json_form(policy) for policy in tool_policy_list],
                                      schema_by_tool_dict, expires_at)


def compile_grant_block(tool_policy_list, schema_by_tool_dict, expires_at=None, user=None):
    """Compile policies into an authority block that grants their tools.

    Args:
        tool_policy_list (list[ToolPolicy]): The tools granted and their
            constraints.
        schema_by_tool_dict (dict): As for `compile_caveat_block`.
        expires_at (datetime | None): Aware expiry of the token.
        user (str | None): The user the token acts for (`user`).

    Returns:
        BiscuitBuilder: The authority block, to sign with the root key.

    Raises:
        PolicyError: A policy does not compile (see `errors`).
    """
    if user is not None and not isinstance(user, str):
        raise errors.PolicyError(errors.INVALID_PARAMETER, f"user must be a string: {user!r}")
    return _core.compile_grant_block([to_json_form(policy) for policy in tool_policy_list],
                                     schema_by_tool_dict, expires_at, user)


def compile_constraint(constraint, schema_dict):
    """Return the code of the checks one constraint compiles to, with placeholders.

    Raises:
        PolicyError: The constraint does not compile on this schema.
    """
    return _core.compile_constraint(to_json_form(constraint), schema_dict)


def get_binding_check(binding_list):
    """Return the binding check of `(server, tool, schema hash)` alternatives."""
    return _core.get_binding_check(list(binding_list))


def quote_value(value):
    """Return a value quoted as refusals quote it; `MISSING` for an absent one."""
    return _core.quote_value(None, True) if value is MISSING else _core.quote_value(value)


def describe(constraint, is_array=False):
    """Return what a constraint requires, in plain words, for listings."""
    return _core.describe(to_json_form(constraint), is_array)


def explain_violation(constraint, value):
    """Return why a value (or `MISSING`) breaks a constraint, with a way to fix the call."""
    if value is MISSING:
        return _core.explain_violation(to_json_form(constraint), None, True)
    return _core.explain_violation(to_json_form(constraint), value)


def accepts(constraint, value):
    """Return whether a value passes a typed string constraint, or is a value of `AllItemsIn`.

    For the types that check items, the value is one item of the array.
    """
    return _core.accepts(to_json_form(constraint), value)


def get_pattern(constraint):
    """Return the pattern a typed string constraint compiles to, or None for the others."""
    return _core.get_pattern(to_json_form(constraint))


def to_schema_fragment(constraint):
    """Return the JSON Schema keywords a constraint adds to a listing, or None."""
    return _core.to_schema_fragment(to_json_form(constraint))


__all__ = [
    "COMPILER_VERSION",
    "DEFAULT_MAX_ITEMS",
    "EXISTS",
    "MAX_PATTERN_COST",
    "MISSING",
    "PATTERN_BASE_COST",
    "PATTERN_CHARACTER_COST",
    "QUOTE_LENGTH",
    "REJECT",
    "REQUIRED_PROJECTION_VERSION",
    "UNSAFE_CHARACTERS",
    "Absent",
    "AllItemsIn",
    "AtLeast",
    "AtMost",
    "Between",
    "Constraint",
    "DateRange",
    "EmailInDomain",
    "EmailListInDomain",
    "Equals",
    "Forbid",
    "MaxCalls",
    "MaxItems",
    "MaxLength",
    "NamePrefix",
    "OneOf",
    "PathBeneath",
    "ToolConstraints",
    "ToolPolicy",
    "TotalAtMost",
    "UrlHostIn",
    "accepts",
    "compile_caveat_block",
    "compile_constraint",
    "compile_grant_block",
    "describe",
    "explain_violation",
    "format_path",
    "get_binding_check",
    "get_guarded_code",
    "get_pattern",
    "get_projection_check",
    "get_resource_check",
    "is_expiry_check",
    "is_projection_check",
    "is_resource_check",
    "quote_value",
    "to_schema_fragment",
]
