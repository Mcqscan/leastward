"""Unit tests for `leastward.budgets`: the shipped ledgers and spending.

The ledgers are tested against the conformance suite and on their own;
`spend`, `decide_and_spend` and `decide_and_spend_async` give the final
decision of a call.

Implementation details:
    - the SQLite ledgers of a test share one file in `tmp_path`; the process
      cases get a module-level factory (`functools.partial` of the class),
      which pickles for the `spawn` workers.
    - a throwaway `KeyPair()` signs the tokens, as the issuer builds them.

Usage tips:
    uv run pytest tests/test_ledgers.py
"""

import asyncio
import functools
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from leastward.audit import audit
from leastward.biscuit import KeyPair
from leastward.budgets import (
    Exhausted,
    InMemoryLedger,
    LedgerUnavailableError,
    SqliteLedger,
    conformance,
    decide_and_spend,
    decide_and_spend_async,
    spend,
)
from leastward.caveats import caveats as cv
from leastward.resource_server import resource_server as rs

SERVER = "bank"
TOOL = "transfer"
RESOURCE_URI = "https://mcp.example/bank/mcp"
SCHEMA = {"type": "object", "properties": {"amount": {"type": "number"}}}
SCHEMA_DICT = {(SERVER, TOOL): SCHEMA}
NOW = datetime(2026, 6, 1, tzinfo=UTC)
KEY_PAIR = KeyPair()


class FailingLedger:
    """A ledger whose every spend raises `error`."""

    def __init__(self, error):
        self.error = error
        self.call_count = 0

    def try_spend(self, entry_list):
        self.call_count += 1
        raise self.error


@pytest.mark.parametrize("case", conformance.CASE_LIST + conformance.EXPIRY_CASE_LIST,
                         ids=lambda case: case.__name__)
def test_in_memory_ledger_conforms(case):
    case(InMemoryLedger)


@pytest.mark.parametrize("case", conformance.CASE_LIST + conformance.PROCESS_CASE_LIST
                         + conformance.EXPIRY_CASE_LIST, ids=lambda case: case.__name__)
def test_sqlite_ledger_conforms(case, tmp_path):
    case(functools.partial(SqliteLedger, tmp_path / "ledger.sqlite3"))


@pytest.mark.parametrize("case", conformance.RETENTION_CASE_LIST, ids=lambda case: case.__name__)
def test_in_memory_ledger_with_retention_conforms(case):
    case(functools.partial(InMemoryLedger, retention=conformance.RETENTION))


@pytest.mark.parametrize("case", conformance.RETENTION_CASE_LIST, ids=lambda case: case.__name__)
def test_sqlite_ledger_with_retention_conforms(case, tmp_path):
    case(functools.partial(SqliteLedger, tmp_path / "ledger.sqlite3",
                           retention=conformance.RETENTION))


@pytest.mark.parametrize("retention", [timedelta(0), timedelta(days=-1), 3600])
def test_a_retention_that_is_no_positive_timedelta_is_refused(retention, tmp_path):
    with pytest.raises(ValueError, match="retention"):
        InMemoryLedger(retention=retention)
    with pytest.raises(ValueError, match="retention"):
        SqliteLedger(tmp_path / "ledger.sqlite3", retention=retention)


def test_sqlite_totals_outlive_the_ledger(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    entry = conformance.make_entry("key", 7, 10)

    first = SqliteLedger(path)
    assert first.try_spend([entry]) is None
    first.close()

    assert SqliteLedger(path).get_spent("key") == 7


def test_sqlite_locked_past_its_timeout_is_unavailable(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    ledger = SqliteLedger(path, timeout=0.05)
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(LedgerUnavailableError, match="locked"):
            ledger.try_spend([conformance.make_entry("key", 1, 10)])
    finally:
        holder.execute("ROLLBACK")

    assert ledger.try_spend([conformance.make_entry("key", 1, 10)]) is None


def test_sqlite_that_cannot_be_opened_is_unavailable(tmp_path):
    with pytest.raises(LedgerUnavailableError):
        SqliteLedger(tmp_path / "missing" / "ledger.sqlite3")


def test_sqlite_other_database_errors_propagate(tmp_path):
    path = tmp_path / "ledger.sqlite3"
    path.write_bytes(b"not a database, " * 64)

    with pytest.raises(sqlite3.DatabaseError) as error_info:
        SqliteLedger(path)
    assert not isinstance(error_info.value, sqlite3.OperationalError)


def test_sqlite_connections_are_per_thread(tmp_path):
    ledger = SqliteLedger(tmp_path / "ledger.sqlite3")
    connection_list = []

    def spend_once():
        ledger.try_spend([conformance.make_entry("key", 1, 10)])
        connection_list.append(ledger._local.connection)

    thread = threading.Thread(target=spend_once)
    thread.start()
    thread.join()
    spend_once()

    assert connection_list[0] is not connection_list[1]
    assert ledger.get_spent("key") == 2


def grant(*constraint_list):
    policy = cv.ToolPolicy(server=SERVER, tool=TOOL, constraints=list(constraint_list))
    return cv.compile_grant_block([policy], SCHEMA_DICT).build(KEY_PAIR.private_key)


def decide(token, amount, has_ledger=True):
    return rs.decide_call(token, SERVER, TOOL, {"amount": amount}, SCHEMA, RESOURCE_URI,
                          now=NOW, has_ledger=has_ledger)


def test_spend_keeps_an_allowed_decision_within_budget():
    ledger = InMemoryLedger()
    decision = decide(grant(cv.TotalAtMost(path=["amount"], max=Decimal(100))), 60)

    assert spend(decision, ledger) is decision
    assert ledger.get_spent(decision.budget_entry_list[0].key) == 60_000_000


def test_spend_refuses_an_exhausted_budget():
    ledger = InMemoryLedger()
    token = grant(cv.TotalAtMost(path=["amount"], max=Decimal(100)))
    spend(decide(token, 60), ledger)

    decision = spend(decide(token, 50), ledger)

    assert decision.cause == rs.BUDGET
    assert "budget exhausted" in decision.reason
    assert "60 spent, this call 50" in decision.reason


def test_spend_refuses_when_the_ledger_is_unavailable():
    decision = decide(grant(cv.MaxCalls(max=3)), 1)

    denied = spend(decision, FailingLedger(LedgerUnavailableError("down")))

    assert denied.cause == rs.LEDGER_UNAVAILABLE
    assert denied.reason == rs.LEDGER_UNAVAILABLE_REASON


def test_spend_lets_other_ledger_errors_propagate():
    decision = decide(grant(cv.MaxCalls(max=3)), 1)

    with pytest.raises(ZeroDivisionError):
        spend(decision, FailingLedger(ZeroDivisionError()))


def test_spend_skips_the_ledger_without_budget_or_when_denied():
    ledger = FailingLedger(LedgerUnavailableError("down"))
    unbudgeted = decide(grant(cv.AtMost(path=["amount"], max=Decimal(100))), 1)
    denied = decide(grant(cv.TotalAtMost(path=["amount"], max=Decimal(100)),
                          cv.AtMost(path=["amount"], max=Decimal(50))), 60)

    assert spend(unbudgeted, ledger) is unbudgeted
    assert spend(denied, ledger) is denied
    assert ledger.call_count == 0


def test_spend_returns_the_first_exhausted_entry_of_the_ledger():
    entry = conformance.make_entry("key", 2, 3)

    class ExhaustedLedger:
        def try_spend(self, entry_list):
            return Exhausted(entry, 2)

    decision = decide(grant(cv.MaxCalls(max=3)), 1)

    assert spend(decision, ExhaustedLedger()).cause == rs.BUDGET


def test_decide_and_spend_emits_the_final_decision():
    event_list = []
    emitter = audit.Emitter(audit.SERVER, "test", event_list.append)
    ledger = InMemoryLedger()
    token = grant(cv.MaxCalls(max=1))

    def call():
        return decide_and_spend(token, SERVER, TOOL, {"amount": 1}, SCHEMA, RESOURCE_URI,
                                ledger, emitter, issuer_key_id=None, now=NOW)

    assert call().is_allowed
    assert call().cause == rs.BUDGET

    allowed, denied = event_list
    assert allowed["decision"] == "allow"
    assert denied["decision"] == "deny"
    assert denied["cause"] == rs.BUDGET


class ThreadRecordingLedger:
    """Wraps a ledger; records the thread of each spend."""

    def __init__(self, ledger):
        self.ledger = ledger
        self.thread_list = []

    def try_spend(self, entry_list):
        self.thread_list.append(threading.current_thread())
        return self.ledger.try_spend(entry_list)


class ThreadRecordingInMemoryLedger(InMemoryLedger):
    """An `InMemoryLedger` that records the thread of each spend."""

    def __init__(self):
        super().__init__()
        self.thread_list = []

    def try_spend(self, entry_list):
        self.thread_list.append(threading.current_thread())
        return super().try_spend(entry_list)


@pytest.mark.parametrize("ledger_kind", ["memory", "other"])
def test_decide_and_spend_async_emits_the_final_decision(ledger_kind):
    """Spend an `InMemoryLedger` on the loop's thread, others in a worker."""
    event_list = []
    emitter = audit.Emitter(audit.SERVER, "test", event_list.append)
    if ledger_kind == "memory":
        ledger = ThreadRecordingInMemoryLedger()
    else:
        ledger = ThreadRecordingLedger(InMemoryLedger())
    token = grant(cv.MaxCalls(max=1))

    async def call_twice():
        decision_list = []
        for _ in range(2):
            decision_list.append(await decide_and_spend_async(
                token, SERVER, TOOL, {"amount": 1}, SCHEMA, RESOURCE_URI, ledger, emitter,
                now=NOW))
        return decision_list, threading.current_thread()

    (allowed, denied), loop_thread = asyncio.run(call_twice())

    assert allowed.is_allowed
    assert denied.cause == rs.BUDGET
    assert [event["decision"] for event in event_list] == ["allow", "deny"]
    assert event_list[1]["cause"] == rs.BUDGET
    on_loop_list = [thread is loop_thread for thread in ledger.thread_list]
    assert on_loop_list == ([True, True] if ledger_kind == "memory" else [False, False])


def test_decide_and_spend_async_skips_the_ledger_without_budget():
    ledger = ThreadRecordingLedger(InMemoryLedger())
    emitter = audit.Emitter(audit.SERVER, "test", [].append)

    decision = asyncio.run(decide_and_spend_async(
        grant(), SERVER, TOOL, {"amount": 1}, SCHEMA, RESOURCE_URI, ledger, emitter, now=NOW))

    assert decision.is_allowed
    assert ledger.thread_list == []


def test_decide_and_spend_without_a_ledger_refuses_budgeted_tools():
    event_list = []
    emitter = audit.Emitter(audit.SERVER, "test", event_list.append)

    decision = decide_and_spend(grant(cv.MaxCalls(max=1)), SERVER, TOOL, {"amount": 1}, SCHEMA,
                                RESOURCE_URI, None, emitter, now=NOW)

    assert not decision.is_allowed
    assert event_list[0]["decision"] == "deny"
