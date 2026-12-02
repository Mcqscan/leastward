"""
Intention:
    Unit tests for budgets (`TotalAtMost`, `MaxCalls`) on the resource
    server's side: the entries an allowed call spends (`rs.decide_call` with
    `has_ledger`), and the rules a budget follows across a token's
    descendants: a narrowed token spends against its parent's budgets, copies
    of a token share every count, siblings narrowed from one budget block
    share it and siblings with a block each do not, a holder's higher limit
    never extends an inherited one, and a holder's budget counts from its
    block on. Also the refusals around them: without a ledger, a negative
    amount, an exhausted budget, an unavailable ledger, an authority block
    stating `ad:ledger`; the compiler's refusals of budgets; their JSON
    form; and listings, where a budgeted tool stays listed.

Implementation details:
    - a throwaway `KeyPair()` signs the tokens, as the issuer builds them
      (`cv.compile_grant_block`); holders append compiled caveat blocks.
    - `Ledger` here is the smallest ledger the rules need: totals by key in
      a dict, every entry spent or none. The shipped ledgers and their
      conformance suite are tested on their own.

Usage tips:
    uv run pytest tests/test_budgets.py
"""

from datetime import UTC, datetime
from decimal import Decimal

import pytest
from agentdiet.biscuit import Biscuit, BiscuitBuilder, KeyPair
from agentdiet.caveats import caveats as cv
from agentdiet.caveats import errors, json_form
from agentdiet.resource_server import listing
from agentdiet.resource_server import resource_server as rs

SERVER = "bank"
TOOL = "transfer"
RESOURCE_URI = "https://mcp.example/bank/mcp"
SCHEMA = {
    "type": "object",
    "properties": {"amount": {"type": "number"}, "to": {"type": "string"},
                   "count": {"type": "integer"}, "items": {"type": "array",
                                                            "items": {"type": "number"}}},
}
SCHEMA_DICT = {(SERVER, TOOL): SCHEMA}
NOW = datetime(2026, 6, 1, tzinfo=UTC)


class Ledger:
    """Totals by key; a spend adds every amount, or none when a total would pass its limit."""

    def __init__(self):
        self.total_by_key = {}

    def try_spend(self, entry_list):
        """Return `(entry, spent)` of the first exhausted entry, or None once spent."""
        for entry in entry_list:
            spent = self.total_by_key.get(entry.key, 0)
            if spent + entry.amount > entry.limit:
                return entry, spent

        for entry in entry_list:
            self.total_by_key[entry.key] = self.total_by_key.get(entry.key, 0) + entry.amount
        return None


@pytest.fixture(scope="module")
def key_pair():
    return KeyPair()


def policy(*constraint_list):
    return cv.ToolPolicy(server=SERVER, tool=TOOL, constraints=list(constraint_list))


def grant(key_pair, *constraint_list):
    return cv.compile_grant_block([policy(*constraint_list)], SCHEMA_DICT).build(
        key_pair.private_key)


def narrow(token, *constraint_list):
    return token.append(cv.compile_caveat_block([policy(*constraint_list)], SCHEMA_DICT))


def decide(token, amount=10, has_ledger=True):
    return rs.decide_call(token, SERVER, TOOL, {"amount": amount}, SCHEMA, RESOURCE_URI,
                          now=NOW, has_ledger=has_ledger)


def call(token, ledger, amount=10):
    """Return the final decision of a call, spending its budgets in `ledger`."""
    decision = decide(token, amount)
    if not decision.is_allowed:
        return decision

    exhausted = ledger.try_spend(decision.budget_entry_list)
    if exhausted is not None:
        return rs.CallDecision.from_denial(rs.get_budget_denial(*exhausted))
    return decision


def test_an_entry_names_its_amount_and_limit_in_millionths(key_pair):
    token = grant(key_pair, cv.TotalAtMost(path=["amount"], max=Decimal("100.5")))
    (entry,) = decide(token, amount=12.5).budget_entry_list
    assert (entry.amount, entry.limit, entry.block, entry.is_scaled) == (
        12_500_000, 100_500_000, 0, True)
    assert entry.path == ["amount"]
    assert entry.expires_at is None
    assert entry.key == (f'["{token.revocation_ids[0]}","{SERVER}","{TOOL}",["amount"]]')


def test_a_count_of_calls_spends_one_per_call(key_pair):
    token = grant(key_pair, cv.MaxCalls(max=2))
    ledger = Ledger()
    assert call(token, ledger).is_allowed
    assert call(token, ledger).is_allowed
    denied = call(token, ledger)
    assert denied.cause == rs.BUDGET
    assert "at most 2 calls of this tool, 2 made" in denied.reason


def test_a_narrowed_token_spends_against_its_parents_budget(key_pair):
    parent = grant(key_pair, cv.TotalAtMost(path=["amount"], max=100))
    child = narrow(parent, cv.AtMost(path=["amount"], max=60))
    ledger = Ledger()
    assert call(parent, ledger, 50).is_allowed
    assert call(child, ledger, 50).is_allowed
    denied = call(child, ledger, 10)
    assert denied.cause == rs.BUDGET
    assert denied.reason.startswith("issuer grant: budget exhausted")


def test_copies_of_a_token_share_every_count(key_pair):
    token = grant(key_pair, cv.TotalAtMost(path=["amount"], max=100))
    copy = Biscuit.from_base64(token.to_base64(), key_pair.public_key)
    assert ([entry.key for entry in decide(token).budget_entry_list]
            == [entry.key for entry in decide(copy).budget_entry_list])


def test_siblings_under_one_budget_block_share_it(key_pair):
    parent = narrow(grant(key_pair), cv.TotalAtMost(path=["amount"], max=50))
    first, second = narrow(parent), narrow(parent)
    ledger = Ledger()
    assert call(first, ledger, 30).is_allowed
    denied = call(second, ledger, 30)
    assert denied.cause == rs.BUDGET
    assert denied.reason.startswith("attenuation block 1: budget exhausted")


def test_siblings_with_a_budget_block_each_count_apart(key_pair):
    parent = grant(key_pair)
    first = narrow(parent, cv.TotalAtMost(path=["amount"], max=50))
    second = narrow(parent, cv.TotalAtMost(path=["amount"], max=50))
    ledger = Ledger()
    assert call(first, ledger, 30).is_allowed
    assert call(second, ledger, 30).is_allowed


def test_a_holders_higher_limit_does_not_extend_its_parents(key_pair):
    parent = grant(key_pair, cv.TotalAtMost(path=["amount"], max=100))
    child = narrow(parent, cv.TotalAtMost(path=["amount"], max=1000))
    assert [entry.limit for entry in decide(child).budget_entry_list] == [
        100_000_000, 1_000_000_000]
    ledger = Ledger()
    assert call(child, ledger, 100).is_allowed
    assert call(child, ledger, 1).cause == rs.BUDGET


def test_a_holders_budget_counts_from_its_block_on(key_pair):
    parent = grant(key_pair, cv.TotalAtMost(path=["amount"], max=100))
    ledger = Ledger()
    assert call(parent, ledger, 90).is_allowed
    # 30 more for the sub-agent: the parent's 10 left cut it shorter
    child = narrow(parent, cv.TotalAtMost(path=["amount"], max=30))
    denied = call(child, ledger, 20)
    assert denied.reason.startswith("issuer grant: budget exhausted")
    assert call(child, ledger, 10).is_allowed


def test_an_exhausted_tool_is_still_listed(key_pair):
    token = grant(key_pair, cv.MaxCalls(max=1))
    assert rs.is_tool_listed(token, SERVER, TOOL, SCHEMA, RESOURCE_URI, now=NOW)


def test_without_a_ledger_a_budgeted_call_is_refused(key_pair):
    token = grant(key_pair, cv.MaxCalls(max=1))
    decision = decide(token, has_ledger=False)
    assert decision.cause == rs.CHECKS
    assert "keeps no budget ledger" in decision.reason
    assert decision.failed_check_list[0].check_type == "ledger"


def test_a_negative_amount_is_refused_before_the_ledger(key_pair):
    token = grant(key_pair, cv.TotalAtMost(path=["amount"], max=100))
    decision = decide(token, amount=-5)
    assert (decision.cause, decision.path) == (rs.BUDGET, ["amount"])


def test_an_unavailable_ledger_has_a_cause_of_its_own():
    denied = rs.get_ledger_unavailable_denial()
    assert (denied.cause, str(denied)) == (rs.LEDGER_UNAVAILABLE, rs.LEDGER_UNAVAILABLE_REASON)


def test_a_grant_stating_ad_ledger_is_rejected(key_pair):
    builder = BiscuitBuilder(f'ad:compiler(3);\nright("{SERVER}", "{TOOL}");\n'
                             "ad:ledger(true);")
    text = builder.build(key_pair.private_key).to_base64()
    issuer = rs.TrustedIssuer("issuer", None, key_pair.public_key, frozenset({SERVER}))
    with pytest.raises(rs.TokenError) as raised:
        rs.verify_token(text, {None: issuer}, SERVER, now=NOW)
    assert raised.value.rejection_class == rs.RESERVED_PREDICATE


@pytest.mark.parametrize(("constraint_list", "code"), [
    ([cv.MaxCalls(max=1), cv.MaxCalls(max=2)], errors.DUPLICATE_BUDGET),
    ([cv.TotalAtMost(path=["to"], max=1)], errors.WRONG_TYPE),
    ([cv.TotalAtMost(path=["items"], max=1)], errors.NOT_SCALAR),
])
def test_the_compiler_refuses_budgets_it_cannot_count(constraint_list, code):
    with pytest.raises(errors.PolicyError) as raised:
        cv.compile_caveat_block([policy(*constraint_list)], SCHEMA_DICT)
    assert raised.value.code == code


def test_a_total_on_array_items_is_refused_before_any_schema():
    with pytest.raises(errors.PolicyError) as raised:
        json_form.tool_policy_list_from_json([{
            "server": SERVER, "tool": TOOL,
            "constraints": [{"type": "total_at_most", "path": ["items", 0], "max": 5}]}])
    assert raised.value.code == errors.BUDGET_PATH


def test_budgets_round_trip_through_the_json_form():
    original = policy(cv.TotalAtMost(path=["amount"], max=Decimal("0.5"), required=False),
                      cv.MaxCalls(max=3))
    (parsed,) = json_form.tool_policy_list_from_json([json_form.tool_policy_to_json(original)])
    assert parsed == original


def test_a_listing_shows_budgets_and_their_keywords(key_pair):
    token = grant(key_pair, cv.TotalAtMost(path=["amount"], max=500), cv.MaxCalls(max=3))
    (annotated,) = listing.annotate_tool_list(token, SERVER, [
        {"name": TOOL, "description": "Moves money.", "inputSchema": SCHEMA}])
    assert "- `amount`: at most 500 in total over calls (required)" in annotated["description"]
    assert "- at most 3 calls of this tool" in annotated["description"]
    assert annotated["inputSchema"]["properties"]["amount"] == {
        "type": "number", "maximum": 500, "minimum": 0}


def test_a_total_on_a_string_is_refused_when_compiled_alone():
    with pytest.raises(errors.PolicyError, match="typed integer or number"):
        cv.compile_constraint(cv.TotalAtMost(path=["to"], max=Decimal(10)), SCHEMA)
