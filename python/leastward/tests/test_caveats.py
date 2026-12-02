"""
Intention:
    Verify that the main kinds of Biscuit caveats can be written against the
    `mcp:arg` facts projected by `agentdiet.tool_schema.tool_schema` and are
    enforced by `authorize_call()`. Each caveat type has at least one allowed
    and one denied call: tool restriction, exact value, enum on a single
    value, per-call integer and number caps (incl. boundary and missing
    argument), date range, every-list-item constraint, prohibition
    (`reject if`), expiration, stacked attenuation blocks, and a cumulative
    budget backed by server-side `spent(...)` state. A token holding a rule
    (here a conditional grant in the authority block) is refused whatever
    the call, as too costly to evaluate.

Implementation details:
    - caveats are appended as real attenuation blocks
      (`token.append(BlockBuilder(...))`), the way a holder restricts a
      token before handing it to an agent; grants live in the authority
      block.
    - every dynamic value goes through Biscuit parameters.
    - `number` arguments are scaled integers: caps are written as
      `cap * ts.NUMBER_SCALE`.
    - Datalog pitfalls encoded here: variables cannot appear inside array
      terms, so list items are selected with `$p.starts_with([...])`; an
      every-item rule needs `check all` with an implication
      (`!selected || condition`), because `check if` passes when one item
      matches and a plain `starts_with` condition in `check all` would fail
      on every other argument. `check all` also fails when nothing matches
      (e.g. an absent list), so the caveat model (`agentdiet.caveats`) uses
      `reject if` on any item outside the set instead.
    - per-call caps are not budgets (tokens are stateless): the cumulative
      budget reads `spent($s)`, which the server passes via
      `extra_fact_list`. Without it the caveat fails (fail-closed).
    - `is_allowed()` maps `AuthorizationError` to False and lets any other
      exception propagate, so projection errors are not mistaken for denies.

Usage tips:
    uv run pytest tests/test_caveats.py
    uv run pytest tests/test_caveats.py -k budget
"""

from datetime import UTC, datetime, timedelta

import pytest
from agentdiet.biscuit import (
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    BlockBuilder,
    Fact,
    KeyPair,
)
from agentdiet.tool_schema import tool_schema as ts

SERVER_NAME = "orders.b.com"
TOOL_NAME = "query_orders"
OTHER_TOOL_NAME = "delete_orders"

TOOL_SCHEMA = {
    "type": "object",
    "properties": {
        "customer":    {"type": "string"},
        "status":      {"type": "string"},
        "limit":       {"type": "integer"},
        "amount":      {"type": "number"},
        "since":       {"type": "string", "format": "date-time"},
        "status_list": {"type": "array", "items": {"type": "string"}},
    },
}


@pytest.fixture
def root_key_pair():
    return KeyPair()


def issue_token(root_key_pair, code, parameter_dict):
    """Sign an authority block and return the verified token."""
    builder = BiscuitBuilder(code, parameter_dict)
    # the compiler version fact authorizers require
    builder.add_fact(Fact("ad:compiler({v})", {"v": ts.MIN_COMPILER_VERSION}))
    token_b64 = builder.build(root_key_pair.private_key).to_base64()
    return Biscuit.from_base64(token_b64, root_key_pair.public_key)


@pytest.fixture
def token(root_key_pair):
    """Verified token granting TOOL_NAME and OTHER_TOOL_NAME, no caveats."""
    return issue_token(
        root_key_pair,
        "right({server}, {tool}); right({server}, {other_tool});",
        {"server": SERVER_NAME, "tool": TOOL_NAME, "other_tool": OTHER_TOOL_NAME},
    )


def attenuate(token, code, parameter_dict=None):
    """Append one caveat block to token."""
    return token.append(BlockBuilder(code, parameter_dict or {}))


def is_allowed(token, arguments_dict, tool_name=TOOL_NAME, extra_fact_list=None):
    """Authorize one call; False on AuthorizationError only."""
    try:
        ts.authorize_call(token, SERVER_NAME, tool_name, arguments_dict, TOOL_SCHEMA,
                          extra_fact_list=extra_fact_list)
    except AuthorizationError:
        return False
    return True


# (caveat source, caveat parameters, call arguments, expected allow)
ARGUMENT_CAVEAT_CASE_LIST = [
    # exact value
    pytest.param('check if mcp:arg(["customer"], {customer})', {"customer": "alice"},
                 {"customer": "alice"}, True, id="exact-allow"),
    pytest.param('check if mcp:arg(["customer"], {customer})', {"customer": "alice"},
                 {"customer": "bob"}, False, id="exact-deny"),
    # enum on a single value
    pytest.param('check if mcp:arg(["status"], $s), {allowed}.contains($s)',
                 {"allowed": {"open", "shipped"}},
                 {"status": "open"}, True, id="enum-allow"),
    pytest.param('check if mcp:arg(["status"], $s), {allowed}.contains($s)',
                 {"allowed": {"open", "shipped"}},
                 {"status": "cancelled"}, False, id="enum-deny"),
    # per-call integer cap
    pytest.param('check if mcp:arg(["limit"], $l), $l <= {cap}', {"cap": 100},
                 {"limit": 100}, True, id="int-cap-boundary-allow"),
    pytest.param('check if mcp:arg(["limit"], $l), $l <= {cap}', {"cap": 100},
                 {"limit": 101}, False, id="int-cap-deny"),
    # missing argument: the caveat finds no fact and fails (fail-closed)
    pytest.param('check if mcp:arg(["limit"], $l), $l <= {cap}', {"cap": 100},
                 {"customer": "alice"}, False, id="int-cap-missing-deny"),
    # per-call number cap, compared in scaled units
    pytest.param('check if mcp:arg(["amount"], $a), $a <= {cap}',
                 {"cap": 100 * ts.NUMBER_SCALE},
                 {"amount": 99.99}, True, id="number-cap-allow"),
    pytest.param('check if mcp:arg(["amount"], $a), $a <= {cap}',
                 {"cap": 100 * ts.NUMBER_SCALE},
                 {"amount": 100}, True, id="number-cap-boundary-allow"),
    pytest.param('check if mcp:arg(["amount"], $a), $a <= {cap}',
                 {"cap": 100 * ts.NUMBER_SCALE},
                 {"amount": 100.000001}, False, id="number-cap-deny"),
    # date range
    pytest.param('check if mcp:arg(["since"], $d), $d >= {start}',
                 {"start": datetime(2026, 1, 1, tzinfo=UTC)},
                 {"since": "2026-03-01T00:00:00Z"}, True, id="date-allow"),
    pytest.param('check if mcp:arg(["since"], $d), $d >= {start}',
                 {"start": datetime(2026, 1, 1, tzinfo=UTC)},
                 {"since": "2025-12-31T23:59:59Z"}, False, id="date-deny"),
    # every list item; other arguments must not break the implication
    pytest.param('check all mcp:arg($p, $s), !$p.starts_with({prefix}) '
                 '|| {allowed}.contains($s)',
                 {"prefix": ["status_list"], "allowed": {"open", "shipped"}},
                 {"status_list": ["open", "shipped"], "customer": "alice"}, True,
                 id="all-items-allow"),
    pytest.param('check all mcp:arg($p, $s), !$p.starts_with({prefix}) '
                 '|| {allowed}.contains($s)',
                 {"prefix": ["status_list"], "allowed": {"open", "shipped"}},
                 {"status_list": ["open", "cancelled"]}, False, id="all-items-deny"),
    # prohibition
    pytest.param('reject if mcp:arg(["customer"], {customer})', {"customer": "bob"},
                 {"customer": "alice"}, True, id="reject-allow"),
    pytest.param('reject if mcp:arg(["customer"], {customer})', {"customer": "bob"},
                 {"customer": "bob"}, False, id="reject-deny"),
]


@pytest.mark.parametrize(
    ("code", "parameter_dict", "arguments_dict", "expected"), ARGUMENT_CAVEAT_CASE_LIST
)
def test_argument_caveat(token, code, parameter_dict, arguments_dict, expected):
    assert is_allowed(attenuate(token, code, parameter_dict), arguments_dict) is expected


def test_any_item_check_is_not_every_item(token):
    # pitfall: `check if` passes as soon as one list item matches
    caveat_token = attenuate(
        token,
        'check if mcp:arg($p, $s), $p.starts_with({prefix}), {allowed}.contains($s)',
        {"prefix": ["status_list"], "allowed": {"open"}},
    )
    assert is_allowed(caveat_token, {"status_list": ["open", "cancelled"]})


def test_check_all_is_not_vacuous(token):
    # pitfall: with no matching fact, `check all` fails (biscuit-rust)
    caveat_token = attenuate(token, 'check all mcp:arg(["limit"], $l), $l <= {cap}',
                             {"cap": 100})
    assert not is_allowed(caveat_token, {})


@pytest.mark.parametrize(
    ("arguments_dict", "expected"),
    [({}, True), ({"status_list": ["open"]}, True), ({"status_list": ["lost"]}, False)],
)
def test_every_item_with_reject(token, arguments_dict, expected):
    # alternative to `check all`: reject any item outside the set
    caveat_token = attenuate(
        token,
        'reject if mcp:arg($p, $s), $p.starts_with({prefix}), !{allowed}.contains($s)',
        {"prefix": ["status_list"], "allowed": {"open", "shipped"}},
    )
    assert is_allowed(caveat_token, arguments_dict) is expected


def test_tool_restriction(token):
    # control: the unattenuated token grants both tools
    assert is_allowed(token, {}, tool_name=OTHER_TOOL_NAME)
    caveat_token = attenuate(token, "check if mcp:tool({tool})", {"tool": TOOL_NAME})
    assert is_allowed(caveat_token, {})
    assert not is_allowed(caveat_token, {}, tool_name=OTHER_TOOL_NAME)


@pytest.mark.parametrize(("offset", "expected"), [(timedelta(hours=1), True),
                                                  (timedelta(hours=-1), False)])
def test_expiration(token, offset, expected):
    # relies on the time(...) fact added by get_fact_list
    caveat_token = attenuate(token, "check if time($t), $t <= {expiry}",
                             {"expiry": datetime.now(tz=UTC) + offset})
    assert is_allowed(caveat_token, {}) is expected


@pytest.mark.parametrize(
    ("arguments_dict", "expected"),
    [
        ({"limit": 50, "customer": "alice"}, True),
        ({"limit": 50, "customer": "bob"}, False),
        ({"limit": 150, "customer": "alice"}, False),
    ],
)
def test_stacked_blocks(token, arguments_dict, expected):
    # caveats from all blocks must pass (AND)
    caveat_token = attenuate(token, 'check if mcp:arg(["limit"], $l), $l <= {cap}',
                             {"cap": 100})
    caveat_token = attenuate(caveat_token, 'check if mcp:arg(["customer"], {customer})',
                             {"customer": "alice"})
    assert is_allowed(caveat_token, arguments_dict) is expected


@pytest.mark.parametrize("customer", ["alice", "bob"])
def test_a_rule_makes_the_token_too_costly(root_key_pair, customer):
    # a conditional grant: the authority block would derive right(...) only
    # for alice, but the cost estimate refuses every rule
    grant_token = issue_token(
        root_key_pair,
        """
        right($s, $t) <- mcp:server($s), mcp:tool($t), $s == {server}, $t == {tool},
                         mcp:arg(["customer"], {customer});
        """,
        {"server": SERVER_NAME, "tool": TOOL_NAME, "customer": "alice"},
    )
    with pytest.raises(AuthorizationError) as raised:
        ts.authorize_call(grant_token, SERVER_NAME, TOOL_NAME, {"customer": customer},
                          TOOL_SCHEMA)
    assert raised.value.cost == "token"


BUDGET_CAVEAT = 'check if spent($s), mcp:arg(["amount"], $a), $s + $a <= {budget}'


@pytest.mark.parametrize(("amount", "expected"), [(20, True), (20.000001, False)])
def test_cumulative_budget(token, amount, expected):
    # the server tracks spending in a ledger and passes it as a fact
    caveat_token = attenuate(token, BUDGET_CAVEAT, {"budget": 100 * ts.NUMBER_SCALE})
    spent_fact = Fact("spent({s})", {"s": 80 * ts.NUMBER_SCALE})
    assert is_allowed(caveat_token, {"amount": amount},
                      extra_fact_list=[spent_fact]) is expected


def test_cumulative_budget_without_state_is_denied(token):
    # no spent(...) fact from the server: the caveat cannot match
    caveat_token = attenuate(token, BUDGET_CAVEAT, {"budget": 100 * ts.NUMBER_SCALE})
    assert not is_allowed(caveat_token, {"amount": 1})
