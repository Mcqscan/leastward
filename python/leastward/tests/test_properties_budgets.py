"""Property tests of budgets (sections 5.4 and 7.6 of the profile).

A family of tokens narrowed from one grant, each block with its own
budgets, called in any order, with any arguments, through copies too; the
decisions of the core and the ledger are compared with a model of the
budget step.

Implementation details:
    - one tool whose schema has a nullable integer `i`, a nullable number
      `n` and an object `o` with an integer `k`, the paths budgets count;
      amounts and limits come from small pools, so that totals often reach
      a limit exactly and calls often pass it.
    - a family: the grant (block 0), then holders, each appending one
      caveat block to the grant or to an earlier holder; each block holds
      up to three budgets on distinct paths (two on one path of a block are
      refused, `duplicate_budget`). A call names a member, and whether it
      goes through a copy of its token (`Biscuit.from_base64`).
    - the model (`Model`), written from section 7.6, not from the core:
      totals keyed by (declaring block, path), so that sharing follows
      from the family: a member spends against the budgets of every block
      of its chain. Per call: a required `total_at_most` whose argument is
      absent denies (the authorization); then the steps of section 7.6, in
      chain order: block by block, the budgets of a block in the order of
      their keys (the canonical JSON of their paths, `"calls"` first).
    - the real decision is `rs.decide_call(..., has_ledger=True)`, spent by
      `budgets.spend` in an `InMemoryLedger`.
    - properties:
      - **the decisions equal the model's**, call after call: allowed or
        not, and the cause `budget` exactly when the model says so;
      - **nothing is overspent**: for every ledger key, the amounts of the
        allowed calls' entries add up to at most its limit;
      - without a ledger, every call of a member whose chain holds a budget
        is denied, and none spends.

Usage tips:
    uv run pytest tests/test_properties_budgets.py
"""

import json
from datetime import UTC, datetime
from decimal import Decimal

from hypothesis import event, given
from hypothesis import strategies as st
from leastward.biscuit import Biscuit, KeyPair
from leastward.budgets import InMemoryLedger, spend
from leastward.caveats import caveats as cv
from leastward.caveats import json_form
from leastward.resource_server import resource_server as rs

SERVER_NAME = "s"
TOOL_NAME = "t"
RESOURCE_URI = "https://mcp.example/s/mcp"
NOW = datetime(2026, 11, 17, tzinfo=UTC)
SCALE = 10**6

SCHEMA = {"type": "object", "properties": {
    "i": {"type": ["integer", "null"]},
    "n": {"type": ["number", "null"]},
    "o": {"type": "object", "properties": {"k": {"type": "integer"}}},
}}
SCHEMA_BY_TOOL = {(SERVER_NAME, TOOL_NAME): SCHEMA}
NUMBER_PATH_SET = {("n",)}
CALLS = "calls"
ABSENT = object()

_key_pair = KeyPair()

# pools, so that totals reach their limits
INTEGER_LIMIT_POOL = [0, 1, 2, 3, 5, 10]
NUMBER_LIMIT_POOL = ["0", "0.5", "1", "2.5", "4.000001", "10"]
CALL_LIMIT_POOL = [0, 1, 2, 3]
INTEGER_AMOUNT_POOL = [0, 1, 2, 3, 5, -1]
NUMBER_AMOUNT_POOL = [0, 0.5, 1, 1.5, 2.5, 4.000001, -0.5]
BUDGET_PATH_LIST = [["i"], ["n"], ["o", "k"]]


@st.composite
def budgets(draw):
    """Draw one budget in its JSON form."""
    path = draw(st.sampled_from(BUDGET_PATH_LIST + [CALLS]))
    if path == CALLS:
        return {"type": "max_calls", "max": draw(st.sampled_from(CALL_LIMIT_POOL))}

    pool = NUMBER_LIMIT_POOL if tuple(path) in NUMBER_PATH_SET else INTEGER_LIMIT_POOL
    return {"type": "total_at_most", "path": path, "max": draw(st.sampled_from(pool)),
            "required": draw(st.booleans())}


def get_budget_path(budget):
    return CALLS if budget["type"] == "max_calls" else tuple(budget["path"])


block_budgets = st.lists(budgets(), max_size=3, unique_by=get_budget_path)


@st.composite
def families(draw):
    """Draw a family: the grant's budgets, then (parent index, budgets) per holder."""
    grant = draw(block_budgets)
    holder_list = []
    for index in range(draw(st.integers(0, 3))):
        holder_list.append((draw(st.integers(0, index)), draw(block_budgets)))
    return grant, holder_list


@st.composite
def arguments(draw):
    """Draw arguments: each budgeted path absent, null (where allowed) or from the pools."""
    argument_dict = {}
    choice = draw(st.sampled_from(["absent", "null", "value", "value", "value"]))
    if choice != "absent":
        argument_dict["i"] = None if choice == "null" else draw(
            st.sampled_from(INTEGER_AMOUNT_POOL))

    choice = draw(st.sampled_from(["absent", "null", "value", "value", "value"]))
    if choice != "absent":
        argument_dict["n"] = None if choice == "null" else draw(
            st.sampled_from(NUMBER_AMOUNT_POOL))

    if draw(st.booleans()):
        argument_dict["o"] = {"k": draw(st.sampled_from(INTEGER_AMOUNT_POOL))}
    return argument_dict


def call_lists(member_count):
    return st.lists(st.tuples(st.integers(0, member_count - 1), st.booleans(), arguments()),
                    min_size=1, max_size=10)


def build_family(grant, holder_list):
    """Return the members' tokens: the grant's, then each holder's."""
    policy_list = [{"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": grant}]
    token_list = [cv.compile_grant_block(json_form.tool_policy_list_from_json(policy_list),
                                         SCHEMA_BY_TOOL).build(_key_pair.private_key)]
    for parent, budget_list in holder_list:
        policy_list = [{"server": SERVER_NAME, "tool": TOOL_NAME, "constraints": budget_list}]
        block = cv.compile_caveat_block(json_form.tool_policy_list_from_json(policy_list),
                                        SCHEMA_BY_TOOL,
                                        block_index=token_list[parent].block_count())
        token_list.append(token_list[parent].append(block))
    return token_list


def get_chain(member, holder_list):
    """Return the indexes of the blocks of a member's token, the grant's first."""
    chain = [member]
    while chain[-1] != 0:
        chain.append(holder_list[chain[-1] - 1][0])
    return chain[::-1]


def get_value(argument_dict, path):
    value = argument_dict
    for step in path:
        if not isinstance(value, dict) or step not in value:
            return ABSENT
        value = value[step]
    return value



def scale(value, path):
    """Return an amount or a limit in the ledger's units: millionths on a number."""
    if path in NUMBER_PATH_SET:
        return int(Decimal(str(value)) * SCALE)
    return int(value)


def get_key_text(budget):
    """Return the canonical JSON of a budget's path, as its ledger key ends."""
    return json.dumps(get_budget_path(budget), separators=(",", ":"), ensure_ascii=False)


class Model:
    """Totals by (declaring block, path), spent as section 7.6 says."""

    def __init__(self, grant, holder_list):
        self.holder_list = holder_list
        self.budget_list_by_block = [grant] + [budget_list for _, budget_list in holder_list]
        self.total_by_key = {}

    def call(self, member, argument_dict):
        """Return the decision on one call: (allowed, cause), cause None when allowed."""
        entry_list = []
        for block in get_chain(member, self.holder_list):
            for budget in sorted(self.budget_list_by_block[block], key=get_key_text):
                path = get_budget_path(budget)
                if path == CALLS:
                    entry_list.append(((block, path), 1, budget["max"], None))
                    continue

                value = get_value(argument_dict, path)
                if value is ABSENT and budget["required"]:
                    return False, rs.CHECKS
                entry_list.append(((block, path), value, scale(budget["max"], path), path))

        # in chain order: a null or negative amount denies before the ledger
        for _key, value, _limit, path in entry_list:
            if path is None or value is ABSENT:
                continue
            if value is None:
                return False, rs.EVALUATION_ERROR
            if value < 0:
                return False, rs.BUDGET

        amount_list = [0 if value is ABSENT else value if path is None else scale(value, path)
                       for _key, value, _limit, path in entry_list]
        for (key, _value, limit, _path), amount in zip(entry_list, amount_list, strict=True):
            if self.total_by_key.get(key, 0) + amount > limit:
                return False, rs.BUDGET

        for (key, _value, _limit, _path), amount in zip(entry_list, amount_list, strict=True):
            self.total_by_key[key] = self.total_by_key.get(key, 0) + amount
        return True, None


def decide(token, argument_dict, ledger):
    decision = rs.decide_call(token, SERVER_NAME, TOOL_NAME, argument_dict, SCHEMA,
                              RESOURCE_URI, now=NOW, has_ledger=ledger is not None)
    return decision if ledger is None else spend(decision, ledger)


def get_token(token_list, member, is_copy):
    token = token_list[member]
    return Biscuit.from_base64(token.to_base64(), _key_pair.public_key) if is_copy else token


@given(data=st.data(), family=families())
def test_decisions_equal_the_model_and_nothing_is_overspent(data, family):
    grant, holder_list = family
    token_list = build_family(grant, holder_list)
    model = Model(grant, holder_list)
    ledger = InMemoryLedger()
    spent_by_key = {}
    limit_by_key = {}

    for member, is_copy, argument_dict in data.draw(call_lists(len(token_list))):
        decision = decide(get_token(token_list, member, is_copy), argument_dict, ledger)
        expected, expected_cause = model.call(member, argument_dict)
        event(f"expected {expected_cause or 'allow'}")
        assert decision.is_allowed is expected, (member, argument_dict, decision.reason)
        if not expected:
            assert (decision.cause == rs.BUDGET) is (expected_cause == rs.BUDGET), \
                (member, argument_dict, decision.cause, decision.reason)
            continue

        for entry in decision.budget_entry_list:
            spent_by_key[entry.key] = spent_by_key.get(entry.key, 0) + entry.amount
            limit_by_key[entry.key] = entry.limit

    for key, spent in spent_by_key.items():
        assert spent <= limit_by_key[key], (key, spent, limit_by_key[key])


@given(data=st.data(), family=families())
def test_without_a_ledger_budgeted_calls_are_denied(data, family):
    grant, holder_list = family
    token_list = build_family(grant, holder_list)
    budget_list_by_block = [grant] + [budget_list for _, budget_list in holder_list]

    for member, is_copy, argument_dict in data.draw(call_lists(len(token_list))):
        decision = decide(get_token(token_list, member, is_copy), argument_dict, None)
        is_budgeted = any(budget_list_by_block[block]
                          for block in get_chain(member, holder_list))
        event(f"budgeted {is_budgeted}")
        assert not decision.budget_entry_list
        if is_budgeted:
            assert not decision.is_allowed, (member, argument_dict)
