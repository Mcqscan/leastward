"""Token cases of the load tests, shared by the core and service levels.

Fixed tokens of known authorization cost, from cheap to twice the compiler's
pattern cost bound, for one tool `send(to, cc, bcc)` of a server `mail`, each
with the arguments of a call it allows, so both levels load the authorizer with
the same work: tokens written by the compiler, and two that add a block a
holder writes by hand, which verification refuses.

Implementation details:
    - the cases (`CASE_NAME_LIST`) are built by `build_case`; the compiled
      ones are `COMPILED_CASE_NAME_LIST`.
    - tokens are signed with the caller's key pair and `ROOT_KEY_ID`, and
      sent in the compressed form (`compress_token`), which readers accept
      like the plain one.

Usage tips:
    from leastward.biscuit import KeyPair
    from leastward_load.cases import build_case
    case = build_case("budget", KeyPair())
    case.token, case.text, case.arguments_dict
"""

from dataclasses import dataclass

from leastward.biscuit import Biscuit, BlockBuilder
from leastward.caveats import caveats as cv
from leastward.caveats import grammars as gr
from leastward.compression import compress_token

SERVER_NAME = "mail"
TOOL_NAME = "send"
ARRAY_NAME_LIST = ["to", "cc", "bcc"]
SCHEMA = {
    "type": "object",
    "properties": {name: {"type": "array", "items": {"type": "string"}}
                   for name in ARRAY_NAME_LIST},
    "required": ARRAY_NAME_LIST,
}
DOMAIN_LIST = ["foo.com", "bar.org"]
BOMB_PATTERN = r"^[a-z0-9]+@(foo|bar|baz|qux)\.(com|org|net)$"
DEFAULT_BOMB_SIZE = 3000
DEFAULT_JOIN_SIZE = 100
ROOT_KEY_ID = 1
COMPILED_CASE_NAME_LIST = ["light", "half", "budget", "two_blocks"]
CASE_NAME_LIST = [*COMPILED_CASE_NAME_LIST, "bomb", "join_bomb"]


@dataclass(frozen=True)
class Case:
    """A token and a call it allows.

    Attributes:
        name (str): One of `CASE_NAME_LIST`.
        token (Biscuit): The token, as a reader holds it once verified.
        text (str): Its compressed form, for an `Authorization` header.
        arguments_dict (dict): Arguments of a `send` call within its checks.
    """

    name: str
    token: Biscuit
    text: str
    arguments_dict: dict


def get_budget_item_count():
    """Return the item bound per array that puts a block at the cost budget."""
    pattern = gr.build_email_pattern(DOMAIN_LIST, False)
    cost = cv.PATTERN_BASE_COST + cv.PATTERN_CHARACTER_COST * len(pattern)
    return cv.MAX_PATTERN_COST // (cost * len(ARRAY_NAME_LIST))


def _build_policy(item_count):
    constraint_list = []
    for name in ARRAY_NAME_LIST:
        constraint_list += [cv.EmailInDomain(path=[name], domains=DOMAIN_LIST),
                            cv.MaxItems(path=[name], max=item_count)]
    return cv.ToolPolicy(server=SERVER_NAME, tool=TOOL_NAME, constraints=constraint_list)


def _build_grant(item_count, key_pair, schema):
    builder = cv.compile_grant_block([_build_policy(item_count)],
                                     {(SERVER_NAME, TOOL_NAME): schema})
    builder.set_root_key_id(ROOT_KEY_ID)
    return builder.build(key_pair.private_key)


def _build_arguments(item_count):
    return {name: [f"user{index}@foo.com" for index in range(item_count)]
            for name in ARRAY_NAME_LIST}


def build_bomb_block(bomb_size):
    """Return a hand-written block of one check of `bomb_size` pattern matches.

    One expression per match, each within the core's cap on the operations
    of an expression; Biscuit runs them in order in one evaluation step.
    """
    expression = ", ".join(['"user@foo.com".matches({pattern})'] * bomb_size)
    return BlockBuilder(f"check if {expression};", {"pattern": BOMB_PATTERN})


def build_join_block(join_size):
    """Return a hand-written block of `join_size` facts and a three-way join."""
    fact_text = "".join(f"a({index});" for index in range(join_size))
    return BlockBuilder(f"{fact_text}check if a($x), a($y), a($z), $x < 0;")


def build_case(name, key_pair, schema=SCHEMA, bomb_size=DEFAULT_BOMB_SIZE,
               join_size=DEFAULT_JOIN_SIZE):
    """Build one token case.

    The cases:
    - `light`: one email check per array, one item each.
    - `half`, `budget`: email checks on three arrays, with the item bound
      that puts the block at half and at all of the compiler's pattern cost
      budget (`MAX_PATTERN_COST`), and calls filling the arrays to it; the
      same shape as the core library's `test_limits.py`.
    - `two_blocks`: `budget`'s grant, then the same policy appended as an
      attenuation: each block passes the compiler, their sum is twice the
      budget.
    - `bomb`: `light` plus a hand-written block of one check of `bomb_size`
      `"user@foo.com".matches(PATTERN)`, each compiling its pattern; the
      time limit is read after the check, not inside it. The pattern is a
      parameter, so the block's text needs no escaping; the repeated terms
      compress well, so the token fits one header line.
    - `join_bomb`: `light` plus a hand-written block of `join_size` facts
      `a(0)`, `a(1)`, ... and one check joining `a` with itself three times,
      `check if a($x), a($y), a($z), $x < 0`: `join_size` cubed bindings in
      one check, which the step limit stops (100 facts: a million steps).
    - verification refuses `bomb` and `join_bomb` (`unrecognized_lw_block`)
      before anything evaluates them.

    Args:
        name (str): One of `CASE_NAME_LIST`.
        key_pair (KeyPair): Root key pair of the issuer the reader trusts.
        schema (dict): `inputSchema` of `send`, as the reader knows it. The
            service level passes the `inputSchema` the stub upstream
            publishes, which carries titles the fixed `SCHEMA` does not.
        bomb_size (int): Pattern matches in the check of `bomb`.
        join_size (int): Facts joined by the check of `join_bomb`.

    Returns:
        Case: The token and a call its compiled block allows (`bomb`,
        `join_bomb`: the hand-written check decides).

    Raises:
        ValueError: Unknown case name.
    """
    budget_count = get_budget_item_count()
    if name == "light":
        item_count = 1
        token = _build_grant(item_count, key_pair, schema)
    elif name == "half":
        item_count = budget_count // 2
        token = _build_grant(item_count, key_pair, schema)
    elif name == "budget":
        item_count = budget_count
        token = _build_grant(item_count, key_pair, schema)
    elif name == "two_blocks":
        item_count = budget_count
        caveat_block = cv.compile_caveat_block([_build_policy(item_count)],
                                               {(SERVER_NAME, TOOL_NAME): schema})
        token = _build_grant(item_count, key_pair, schema).append(caveat_block)
    elif name == "bomb":
        item_count = 1
        token = _build_grant(item_count, key_pair, schema).append(build_bomb_block(bomb_size))
    elif name == "join_bomb":
        item_count = 1
        token = _build_grant(item_count, key_pair, schema).append(build_join_block(join_size))
    else:
        raise ValueError(f"unknown case {name!r}, expected one of {CASE_NAME_LIST}")

    return Case(name, token, compress_token(token), _build_arguments(item_count))
