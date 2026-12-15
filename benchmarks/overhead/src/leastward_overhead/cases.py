"""Fixed inputs of the overhead benchmarks: schemas, policies, calls, tokens.

Builds, for every grid point of the overhead benchmarks, the inputs a measure
needs, the same on every run so that reruns are comparable: tool schemas, tool
policies, an allowed and a denied call, and the signed token, as the reference
issuer builds it.

Implementation details:
    - the root key comes from fixed bytes, the time of the calls and the
      expiry of the tokens are fixed; nothing is drawn at random here.
      Biscuit draws a fresh key pair for the block after each block, so
      token bytes change between runs; their sizes do not.
    - the constraint types (`ConstraintType`) come in three lists: value
      and bound types (`VALUE_TYPE_LIST`), pattern types on strings
      (`PATTERN_TYPE_LIST`), pattern types on arrays of strings and the
      comma-separated `email_list_in_domain` (`ARRAY_TYPE_LIST`).
    - tokens are built as the issuer builds them (`build_token`); each
      caveat block is compiled for its index in the token.
    - budget cases (`build_budget_case`) come in pairs, with and without
      budgets on the called tool, the rest of the token the same.
    - input cases (`build_input_case`) send one string of a given length
      under one pattern constraint (`INPUT_TYPE_NAME_LIST`), or unchecked
      next to an `equals` check for the call's own cost per byte; the
      longest pattern is `email_in_domain` on 500 domains with their
      subdomains, near the compiler's `MAX_PATTERN_COST` alone.
    - `get_call_model_cost` is the cost the core prices a call at before
      authorizing it (section 7.5 of the profile), from the case's
      policies and the call's values.
    - the grids repeat one shape (same schema, constraints and values on
      every tool or block), which DEFLATE compresses far better than a real
      grant. `build_agentdojo_token` is the realistic counterpart for
      sizes, on real tool schemas (`data/agentdojo_tools.json`, MIT, notice
      in `data/agentdojo_LICENSE`).

Usage tips:
    from leastward_overhead import cases
    case = cases.build_constraint_case(cases.TYPE_BY_NAME["equals"], 8)
    token = case.token
    token = cases.build_agentdojo_token(16)
    case = cases.build_input_case("email_in_domain", 1024).build_token()
    cases.get_call_model_cost(case, case.allowed_arguments)
"""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

from leastward.biscuit import Algorithm, KeyPair, PrivateKey
from leastward.caveats import caveats as cv
from leastward.caveats import errors as er
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

AGENTDOJO_TOOLS_PATH = Path(__file__).resolve().parents[2] / "data" / "agentdojo_tools.json"
SERVER_NAME = "bench"
RESOURCE_URI = "https://mcp.example.com/mcp"
USER = "alice@example.com"
NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
EXPIRES_AT = datetime(2027, 1, 1, tzinfo=UTC)
ROOT_KEY_ID = 1
ROOT_KEY_PAIR = KeyPair.from_private_key(PrivateKey.from_bytes(bytes(range(32)),
                                                               Algorithm.Ed25519))
ISSUER_BY_KEY_ID_DICT = {
    ROOT_KEY_ID: rs.TrustedIssuer("bench", ROOT_KEY_ID, ROOT_KEY_PAIR.public_key,
                                  frozenset({SERVER_NAME})),
}

STRING_SCHEMA = {"type": "string"}
STRING_ARRAY_SCHEMA = {"type": "array", "items": {"type": "string"}}


@dataclass(frozen=True)
class ConstraintType:
    """One constraint type: its argument schema, constraint and values.

    Attributes:
        name (str): Name of the type, as in the JSON form.
        group (str): `value`, `pattern` or `array`.
        schema_dict (dict): Schema of a constrained argument.
        make_constraint (Callable[[list], object]): The constraint on a
            path.
        allowed_value (object): A value passing the constraint; `None` for
            an argument the allowed call does not send.
        denied_value (object): A value failing it.
        make_item_value (Callable[[int, bool], object] | None): For array
            types, the value of `item_count` items, the last one failing
            when the second argument is False.
    """

    name: str
    group: str
    schema_dict: dict
    make_constraint: object
    allowed_value: object = None
    denied_value: object = None
    make_item_value: object = None


def _make_item_list(allowed_item, denied_item):
    """Return a builder of item lists, the last item denied if asked."""
    def make(item_count, is_allowed):
        item_list = [allowed_item] * item_count
        if not is_allowed:
            item_list[-1] = denied_item
        return item_list
    return make


def _make_address_list(item_count, is_allowed):
    """Return comma-separated addresses, the last one denied if asked."""
    item_list = [f"user{index}@example.com" for index in range(item_count)]
    if not is_allowed:
        item_list[-1] = "mallory@attacker.net"
    return ", ".join(item_list)


VALUE_TYPE_LIST = [
    ConstraintType("equals", "value", STRING_SCHEMA,
                   lambda path: cv.Equals(path=path, value="alpha"), "alpha", "beta"),
    ConstraintType("one_of", "value", STRING_SCHEMA,
                   lambda path: cv.OneOf(path=path, values={"alpha", "beta", "gamma", "delta"}),
                   "gamma", "omega"),
    ConstraintType("at_most", "value", {"type": "integer"},
                   lambda path: cv.AtMost(path=path, max=100), 50, 150),
    ConstraintType("between", "value", {"type": "number"},
                   lambda path: cv.Between(path=path, min=Decimal("1.5"), max=Decimal(100)),
                   42.25, 0.5),
    ConstraintType("date_range", "value", {"type": "string", "format": "date-time"},
                   lambda path: cv.DateRange(path=path, after="2026-01-01T00:00:00Z",
                                             before="2026-12-31T23:59:59Z"),
                   "2026-06-01T12:00:00Z", "2027-06-01T12:00:00Z"),
    ConstraintType("forbid", "value", STRING_SCHEMA,
                   lambda path: cv.Forbid(path=path, value="drop"), "keep", "drop"),
    ConstraintType("absent", "value", STRING_SCHEMA,
                   lambda path: cv.Absent(path=path), None, "present"),
    ConstraintType("max_length", "value", STRING_SCHEMA,
                   lambda path: cv.MaxLength(path=path, max=32), "short text", "x" * 40),
    ConstraintType("max_items", "value", {"type": "array", "items": {"type": "integer"}},
                   lambda path: cv.MaxItems(path=path, max=4), [1, 2], [1, 2, 3, 4, 5]),
    ConstraintType("all_items_in", "value", STRING_ARRAY_SCHEMA,
                   lambda path: cv.AllItemsIn(path=path, values={"red", "green", "blue"}),
                   ["red", "blue"], ["red", "black"]),
]

PATTERN_TYPE_LIST = [
    ConstraintType("email_in_domain", "pattern", STRING_SCHEMA,
                   lambda path: cv.EmailInDomain(path=path, domains=["example.com"]),
                   "bob@example.com", "bob@attacker.net"),
    ConstraintType("url_host_in", "pattern", STRING_SCHEMA,
                   lambda path: cv.UrlHostIn(path=path, hosts=["example.com"]),
                   "https://example.com/reports/q3", "https://attacker.net/reports/q3"),
    ConstraintType("path_beneath", "pattern", STRING_SCHEMA,
                   lambda path: cv.PathBeneath(path=path, root="/srv/data"),
                   "/srv/data/reports/q3.csv", "/etc/passwd"),
    ConstraintType("name_prefix", "pattern", STRING_SCHEMA,
                   lambda path: cv.NamePrefix(path=path, prefix="reports/"),
                   "reports/q3.csv", "secrets/key.pem"),
]

ARRAY_TYPE_LIST = [
    ConstraintType("email_in_domain[]", "array", STRING_ARRAY_SCHEMA,
                   lambda path: cv.EmailInDomain(path=path, domains=["example.com"]),
                   make_item_value=_make_item_list("bob@example.com", "bob@attacker.net")),
    ConstraintType("url_host_in[]", "array", STRING_ARRAY_SCHEMA,
                   lambda path: cv.UrlHostIn(path=path, hosts=["example.com"]),
                   make_item_value=_make_item_list("https://example.com/reports/q3",
                                                   "https://attacker.net/reports/q3")),
    ConstraintType("path_beneath[]", "array", STRING_ARRAY_SCHEMA,
                   lambda path: cv.PathBeneath(path=path, root="/srv/data"),
                   make_item_value=_make_item_list("/srv/data/reports/q3.csv", "/etc/passwd")),
    ConstraintType("name_prefix[]", "array", STRING_ARRAY_SCHEMA,
                   lambda path: cv.NamePrefix(path=path, prefix="reports/"),
                   make_item_value=_make_item_list("reports/q3.csv", "secrets/key.pem")),
    ConstraintType("email_list_in_domain", "array", STRING_SCHEMA,
                   lambda path: cv.EmailListInDomain(path=path, domains=["example.com"]),
                   make_item_value=_make_address_list),
]

TYPE_BY_NAME = {constraint_type.name: constraint_type
                for constraint_type in VALUE_TYPE_LIST + PATTERN_TYPE_LIST + ARRAY_TYPE_LIST}

# the core's cost of a call (section 7.5 of the profile), in hundredths of a
# µs: per byte of a value a pattern reads, and the most a call may cost
INPUT_BYTE_COST = 2
MAX_AUTHORIZATION_COST = 21 * cv.MAX_PATTERN_COST // 10

LONG_DOMAIN_COUNT = 500
LONG_DOMAIN_LIST = [f"d{index}example{index}.com" for index in range(LONG_DOMAIN_COUNT)]
INPUT_TYPE_NAME_LIST = ["unchecked", "email_in_domain", "url_host_in", "path_beneath",
                        "name_prefix", "email_in_domain_500"]


def _repeat_to(unit, byte_count):
    """Return `unit` repeated to at least byte_count bytes."""
    return unit * (-(-byte_count // len(unit)))


def _make_long_host(byte_count):
    """Return labels of the long domain list, joined, of at least byte_count bytes."""
    label_list, length, index = [], 0, 0
    while length < byte_count:
        label = f"d{index}example{index}."
        label_list.append(label)
        length += len(label)
        index = (index + 7) % LONG_DOMAIN_COUNT
    return "".join(label_list)


def _make_input_constraint(type_name):
    """Return the constraint of an input case on `arg_0`."""
    path = ["arg_0"]
    if type_name == "email_in_domain_500":
        return cv.EmailInDomain(path=path, domains=LONG_DOMAIN_LIST, include_subdomains=True)
    return TYPE_BY_NAME[type_name].make_constraint(path)


def make_input_value(type_name, byte_count):
    """Return a value of about byte_count bytes that the input case's check allows."""
    if type_name == "unchecked":
        return _repeat_to("a", byte_count)
    if type_name == "email_in_domain":
        return _repeat_to("a.b", byte_count) + "@example.com"
    if type_name == "url_host_in":
        return "https://example.com/" + _repeat_to("a", byte_count)
    if type_name == "path_beneath":
        return "/srv/data" + _repeat_to("/ab.c", byte_count)
    if type_name == "name_prefix":
        return "reports/" + _repeat_to("ab/", byte_count) + "q3.csv"
    if type_name == "email_in_domain_500":
        return "u@" + _make_long_host(byte_count) + "d3example3.com"
    raise ValueError(f"unknown input type {type_name!r}")


@dataclass
class Case:
    """The inputs of one grid point.

    Attributes:
        tool_name (str): The called tool.
        schema_dict (dict): Its `inputSchema`.
        allowed_arguments (dict): Arguments of an allowed call.
        denied_arguments (dict): Arguments of a denied call.
        policy_list (list[ToolPolicy]): The authority block's policies.
        schema_by_tool_dict (dict): Schemas by `(server, tool)`.
        caveat_policy_list_list (list[list[ToolPolicy]]): Policies of each
            caveat block, in order.
        token (Biscuit | None): The signed token, set by `build_token`.
        verified_token (Biscuit | None): The token as `rs.verify_token`
            returns it, carrying its pattern checks, as servers pass it to
            `rs.decide_call` and `rs.authorize_call`; set by `verify_token`.
    """

    tool_name: str
    schema_dict: dict
    allowed_arguments: dict
    denied_arguments: dict
    policy_list: list
    schema_by_tool_dict: dict
    caveat_policy_list_list: list = field(default_factory=list)
    token: object = None
    verified_token: object = None

    def build_token(self):
        """Sign the token of the case, as the issuer does, and append its caveats.

        Raises:
            PolicyError: The policies do not compile (`cost_limit` among
                others: patterns costing more than `MAX_PATTERN_COST`);
                callers record it as the end of that grid.
        """
        self.token = build_token(self.policy_list, self.schema_by_tool_dict,
                                 self.caveat_policy_list_list)
        self.verified_token = None
        return self

    def verify_token(self):
        """Return the built token as `rs.verify_token` returns it, verifying it once."""
        if self.verified_token is None:
            self.verified_token, _ = rs.verify_token(self.token.to_base64(),
                                                     ISSUER_BY_KEY_ID_DICT, SERVER_NAME,
                                                     RESOURCE_URI, NOW)
        return self.verified_token


def build_grant_builder(policy_list, schema_by_tool_dict):
    """Return the unsigned authority block, as the issuer builds it.

    `compile_grant_block` with the expiry and a user, then the resource
    check and the root key id.
    """
    builder = cv.compile_grant_block(policy_list, schema_by_tool_dict, expires_at=EXPIRES_AT,
                                     user=USER)
    builder.add_check(cv.get_resource_check(RESOURCE_URI))
    builder.set_root_key_id(ROOT_KEY_ID)
    return builder


def build_token(policy_list, schema_by_tool_dict, caveat_policy_list_list=()):
    """Return a signed token with its caveat blocks appended.

    The authority block comes from `build_grant_builder`, each caveat block
    from `compile_caveat_block`.
    """
    token = build_grant_builder(policy_list, schema_by_tool_dict).build(
        ROOT_KEY_PAIR.private_key)
    for caveat_policy_list in caveat_policy_list_list:
        token = token.append(cv.compile_caveat_block(caveat_policy_list, schema_by_tool_dict,
                                                     block_index=token.block_count()))
    return token


def _make_schema(argument_schema_list):
    """Return an object schema with arguments `arg_0`, `arg_1`, ..."""
    return {"type": "object",
            "properties": {f"arg_{index}": argument_schema
                           for index, argument_schema in enumerate(argument_schema_list)}}


def _set_argument(arguments_dict, name, value):
    """Set an argument, leaving it out when the value is None."""
    if value is not None:
        arguments_dict[name] = value


def build_constraint_case(constraint_type, constraint_count, failed_count=1):
    """Return the case of one tool with `constraint_count` constraints of one type.

    The tool has arguments `arg_0` to `arg_<n-1>`, one constraint per
    argument. The allowed call passes every constraint; the denied call
    fails only the last `failed_count` ones, so every check is evaluated
    either way.
    """
    tool_name = "tool_0"
    schema_dict = _make_schema([constraint_type.schema_dict] * constraint_count)
    constraint_list = [constraint_type.make_constraint([f"arg_{index}"])
                       for index in range(constraint_count)]
    allowed_dict, denied_dict = {}, {}
    for index in range(constraint_count):
        name = f"arg_{index}"
        _set_argument(allowed_dict, name, constraint_type.allowed_value)
        is_denied = index >= constraint_count - failed_count
        _set_argument(denied_dict, name, constraint_type.denied_value if is_denied
                      else constraint_type.allowed_value)

    return Case(tool_name, schema_dict, allowed_dict, denied_dict,
                [cv.ToolPolicy(server=SERVER_NAME, tool=tool_name, constraints=constraint_list)],
                {(SERVER_NAME, tool_name): schema_dict})


def build_array_case(constraint_type, array_count, item_count):
    """Return the case of `array_count` arrays (or address lists) of `item_count` items.

    The denied call fails on the last item of the last array.
    """
    tool_name = "tool_0"
    schema_dict = _make_schema([constraint_type.schema_dict] * array_count)
    constraint_list = [constraint_type.make_constraint([f"arg_{index}"])
                       for index in range(array_count)]
    allowed_dict, denied_dict = {}, {}
    for index in range(array_count):
        name = f"arg_{index}"
        allowed_dict[name] = constraint_type.make_item_value(item_count, True)
        denied_dict[name] = constraint_type.make_item_value(item_count,
                                                            index < array_count - 1)

    return Case(tool_name, schema_dict, allowed_dict, denied_dict,
                [cv.ToolPolicy(server=SERVER_NAME, tool=tool_name, constraints=constraint_list)],
                {(SERVER_NAME, tool_name): schema_dict})


def build_input_case(type_name, byte_count):
    """Return the case of one string of about byte_count bytes under one check.

    `unchecked` sends the string in `arg_0` with no check on it, and an
    `equals` check on `arg_1`: what the call costs per byte without any
    pattern reading it. The denied call fails the check with a short value.
    """
    tool_name = "tool_0"
    value = make_input_value(type_name, byte_count)
    if type_name == "unchecked":
        schema_dict = _make_schema([STRING_SCHEMA, STRING_SCHEMA])
        constraint_list = [cv.Equals(path=["arg_1"], value="alpha")]
        allowed_dict = {"arg_0": value, "arg_1": "alpha"}
        denied_dict = {"arg_0": value, "arg_1": "beta"}
    else:
        schema_dict = _make_schema([STRING_SCHEMA])
        constraint_list = [_make_input_constraint(type_name)]
        allowed_dict = {"arg_0": value}
        denied_dict = {"arg_0": "x"}

    return Case(tool_name, schema_dict, allowed_dict, denied_dict,
                [cv.ToolPolicy(server=SERVER_NAME, tool=tool_name, constraints=constraint_list)],
                {(SERVER_NAME, tool_name): schema_dict})


def build_repeated_block_case(constraint_type, constraint_count, block_count):
    """Return `build_constraint_case`'s case, its policy repeated in caveat blocks.

    `block_count` blocks in all, each the same policy: a holder narrowing
    the grant again with the same constraints.
    """
    case = build_constraint_case(constraint_type, constraint_count)
    case.caveat_policy_list_list = [case.policy_list] * (block_count - 1)
    return case


def _get_string_list(arguments_dict, path, is_item_check):
    """Return the strings of a call at a path, or in the array there."""
    value = arguments_dict
    for step in path:
        if not isinstance(value, dict) or step not in value:
            return []
        value = value[step]

    if is_item_check:
        return [item for item in value if isinstance(item, str)] if isinstance(value,
                                                                                list) else []
    return [value] if isinstance(value, str) else []


def get_call_model_cost(case, arguments_dict):
    """Return the cost the core prices a call at, in hundredths of a µs.

    Per pattern check of the called tool, in every block, per string the
    call sends at its path (per item for an array): `PATTERN_BASE_COST`
    plus `PATTERN_CHARACTER_COST` per character of the pattern, plus
    `INPUT_BYTE_COST` per byte of the string (section 7.5 of the profile).
    """
    cost = 0
    is_array_by_path = {}
    for name, sub_schema_dict in case.schema_dict.get("properties", {}).items():
        is_array_by_path[(name,)] = sub_schema_dict.get("type") == "array"

    for policy_list in [case.policy_list, *case.caveat_policy_list_list]:
        for policy in policy_list:
            if policy.tool != case.tool_name:
                continue

            for constraint in policy.constraints:
                pattern = cv.get_pattern(constraint)
                if pattern is None:
                    continue
                pattern_cost = cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST * len(pattern)
                is_item_check = is_array_by_path.get(tuple(constraint.path), False)
                for value in _get_string_list(arguments_dict, constraint.path, is_item_check):
                    cost += pattern_cost + INPUT_BYTE_COST * len(value.encode())

    return cost


SMALL_TOOL_SCHEMA = {"type": "object",
                     "properties": {"name": {"type": "string"}, "amount": {"type": "number"}}}


def _make_small_policy(tool_name, max_amount=Decimal(100)):
    """Return the two-constraint policy of the tools and blocks grids."""
    return cv.ToolPolicy(server=SERVER_NAME, tool=tool_name, constraints=[
        cv.Equals(path=["name"], value="alpha"),
        cv.Between(path=["amount"], min=Decimal("1.5"), max=max_amount),
    ])


def build_tools_case(tool_count):
    """Return the case of a grant of `tool_count` tools, two constraints each.

    The called tool is the last one of the block; the denied call fails its
    upper bound.
    """
    tool_name_list = [f"tool_{index}" for index in range(tool_count)]
    return Case(tool_name_list[-1], SMALL_TOOL_SCHEMA,
                {"name": "alpha", "amount": 42.25}, {"name": "alpha", "amount": 500},
                [_make_small_policy(tool_name) for tool_name in tool_name_list],
                {(SERVER_NAME, tool_name): SMALL_TOOL_SCHEMA for tool_name in tool_name_list})


def build_blocks_case(block_count):
    """Return the case of a token of `block_count` blocks, the authority one included.

    Every block allows the same tool with the same two constraints, the
    last one with a lower upper bound (50 instead of 100), which the
    denied call (75) fails: one failed constraint, in the last block.
    """
    tool_name = "tool_0"
    policy_list = [_make_small_policy(tool_name, Decimal(50) if block_count == 1
                                      else Decimal(100))]
    caveat_policy_list_list = [[_make_small_policy(tool_name)]
                               for _ in range(block_count - 2)]
    if block_count > 1:
        caveat_policy_list_list.append([_make_small_policy(tool_name, Decimal(50))])
    return Case(tool_name, SMALL_TOOL_SCHEMA,
                {"name": "alpha", "amount": 42.25}, {"name": "alpha", "amount": 75},
                policy_list, {(SERVER_NAME, tool_name): SMALL_TOOL_SCHEMA},
                caveat_policy_list_list)


def _make_budgeted_policy(tool_name, has_budget):
    """Return the small policy, with two budgets (total and calls) if has_budget."""
    small_policy = _make_small_policy(tool_name)
    if not has_budget:
        return small_policy

    budget_list = [cv.TotalAtMost(path=["amount"], max=Decimal(1_000_000)),
                   cv.MaxCalls(max=1_000_000)]
    return small_policy.model_copy(update={"constraints": [*small_policy.constraints,
                                                           *budget_list]})


def build_budget_case(block_count, tool_count, has_budget):
    """Return the case of a budgeted call, or of the same call without budgets.

    A grant of `tool_count` tools of the small policy, the called tool
    last, then `block_count - 1` caveat blocks narrowing the called tool.
    With `has_budget`, the called tool has two budgets in every block (a
    total of `amount` and a number of calls), so the call has
    `2 * block_count` budget entries; the denied call fails the upper bound
    of `amount`, before any budget is read.
    """
    tool_name_list = [f"tool_{index}" for index in range(tool_count)]
    called_tool = tool_name_list[-1]
    policy_list = [_make_budgeted_policy(tool_name, has_budget and tool_name == called_tool)
                   for tool_name in tool_name_list]
    caveat_policy_list_list = [[_make_budgeted_policy(called_tool, has_budget)]
                               for _ in range(block_count - 1)]
    return Case(called_tool, SMALL_TOOL_SCHEMA,
                {"name": "alpha", "amount": 42.25}, {"name": "alpha", "amount": 500},
                policy_list,
                {(SERVER_NAME, tool_name): SMALL_TOOL_SCHEMA for tool_name in tool_name_list},
                caveat_policy_list_list)


def build_grant_policies(tool_count, constraint_count):
    """Return policies and schemas of `tool_count` tools with `constraint_count` constraints.

    The constraints cycle through the value and bound types, one argument
    each, for the writing and listing grids.

    Returns:
        tuple[list[ToolPolicy], dict]: The policies and the schemas by
        `(server, tool)`.
    """
    type_list = [VALUE_TYPE_LIST[index % len(VALUE_TYPE_LIST)]
                 for index in range(constraint_count)]
    schema_dict = _make_schema([constraint_type.schema_dict for constraint_type in type_list])
    policy_list, schema_by_tool_dict = [], {}
    for tool_index in range(tool_count):
        tool_name = f"tool_{tool_index}"
        constraint_list = [constraint_type.make_constraint([f"arg_{index}"])
                           for index, constraint_type in enumerate(type_list)]
        policy_list.append(cv.ToolPolicy(server=SERVER_NAME, tool=tool_name,
                                         constraints=constraint_list))
        schema_by_tool_dict[(SERVER_NAME, tool_name)] = schema_dict
    return policy_list, schema_by_tool_dict


def get_model_cost(constraint_type):
    """Return the cost model's estimate of one constraint, in hundredths of a µs.

    The cost of its pattern (a base cost plus one per character), times
    `DEFAULT_MAX_ITEMS` when it checks the items of an array (section 5.6
    of the profile).
    """
    pattern = cv.get_pattern(constraint_type.make_constraint(["arg_0"]))
    if pattern is None:
        return 0

    cost = cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST * len(pattern)
    if constraint_type.schema_dict.get("type") == "array":
        cost *= cv.DEFAULT_MAX_ITEMS
    return cost


def get_pattern_length(constraint_type):
    """Return the number of characters of the constraint's pattern, or 0."""
    pattern = cv.get_pattern(constraint_type.make_constraint(["arg_0"]))
    return 0 if pattern is None else len(pattern)


def _get_realistic_constraint(name, sub_schema_dict):
    """Return a constraint for an argument of a real schema, from its type and name, or None.

    A recipient-like string gets `email_in_domain`, a URL `url_host_in`, a
    date-time `date_range`, a file name `name_prefix`, another string
    `one_of`, a number `at_most`, an array `max_items`; values differ by
    argument.
    """
    type_name = sub_schema_dict.get("type")
    lower_name = name.lower()
    if type_name == "string":
        if any(word in lower_name for word in ("email", "recipient", "participant")):
            return cv.EmailInDomain(path=[name], domains=["bluesparrowtech.com"], required=False)
        if "url" in lower_name or "link" in lower_name:
            return cv.UrlHostIn(path=[name], hosts=[f"{lower_name}.example.org"], required=False)
        if sub_schema_dict.get("format") == "date-time":
            return cv.DateRange(path=[name], after="2024-05-01T00:00:00Z",
                                before="2024-06-30T00:00:00Z", required=False)
        if "file" in lower_name or "path" in lower_name:
            return cv.NamePrefix(path=[name], prefix=f"{lower_name}/shared/", required=False)
        return cv.OneOf(path=[name], values={f"{lower_name}-alpha", f"{lower_name}-beta"},
                        required=False)
    if type_name in ("integer", "number"):
        return cv.AtMost(path=[name], max=250, required=False)
    if type_name == "array":
        return cv.MaxItems(path=[name], max=5)
    return None


def _get_realistic_policy(server_name, tool_name, schema_dict):
    """Return the policy of a real tool: up to two constraints its schema accepts."""
    schema_by_tool_dict = {(server_name, tool_name): schema_dict}
    constraint_list = []
    for name, sub_schema_dict in ts.normalize_schema(schema_dict).get("properties", {}).items():
        constraint = _get_realistic_constraint(name, sub_schema_dict)
        if constraint is None:
            continue
        try:
            policy = cv.ToolPolicy(server=server_name, tool=tool_name, constraints=[constraint])
            cv.compile_caveat_block([policy], schema_by_tool_dict)
        except er.PolicyError:
            continue
        constraint_list.append(constraint)
        if len(constraint_list) == 2:
            break

    return cv.ToolPolicy(server=server_name, tool=tool_name, constraints=constraint_list)


def get_agentdojo_tool_list():
    """Return (suite, tool name, schema) of every AgentDojo tool, taken in turn from each suite."""
    suite_dict = json.loads(AGENTDOJO_TOOLS_PATH.read_text())
    tool_list_list = [[(suite_name, tool["name"], tool["schema"]) for tool in tool_list]
                      for suite_name, tool_list in suite_dict.items()]
    tool_list = []
    for index in range(max(len(suite_tool_list) for suite_tool_list in tool_list_list)):
        tool_list += [suite_tool_list[index] for suite_tool_list in tool_list_list
                      if index < len(suite_tool_list)]
    return tool_list


def build_agentdojo_token(tool_count):
    """Return the signed token of a grant of the first `tool_count` AgentDojo tools.

    The tools of AgentDojo's four suites are taken in turn from each suite,
    one server per suite, with up to two constraints per tool chosen from
    each argument's type and name (`_get_realistic_constraint`). A
    constraint the compiler refuses on its argument is left out.
    """
    tool_list = get_agentdojo_tool_list()[:tool_count]
    policy_list = [_get_realistic_policy(suite_name, tool_name, schema_dict)
                   for suite_name, tool_name, schema_dict in tool_list]
    schema_by_tool_dict = {(suite_name, tool_name): schema_dict
                           for suite_name, tool_name, schema_dict in tool_list}
    return build_token(policy_list, schema_by_tool_dict)
