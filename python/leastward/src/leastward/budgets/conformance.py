"""
Intention:
    Conformance suite of budget ledgers: the behaviour every store must have
    to implement `agentdiet.budgets.Ledger`, as plain functions a store's
    tests run against it, whatever the test runner. The shipped stores
    (`InMemoryLedger`, `SqliteLedger`) run it; a deployment runs it against
    a store of its own (PostgreSQL, Redis, a service).

Implementation details:
    - each case is a function `check_*(make_ledger)`, which calls
      `make_ledger()` for the ledger(s) it needs and raises `AssertionError`
      when the ledger misbehaves. Each case uses keys of its own (a random
      suffix), so the ledgers it is given may share one store.
    - `CASE_LIST`: every store. Totals at, below and above the limit, a
      zero amount, all or nothing across entries, the first exhausted entry
      reported with its total, independent keys, entries with an expiry,
      totals past 2^62, and no limit passed under concurrent threads.
    - `PROCESS_CASE_LIST`: stores shared by several processes. No limit
      passed under concurrent processes (`spawn` start method): `make_ledger`
      must be picklable (a module-level function, a `functools.partial`),
      and the ledgers it makes in each process must share one store.
    - `EXPIRY_CASE_LIST`: stores with `delete_expired(now)`: an entry is
      deleted at its expiry, not before; entries without one stay.
    - `ENTRY_KEY_PREFIX` starts every key, so a store's operator can tell
      the suite's entries from real ones.

Usage tips:
    import pytest
    from agentdiet.budgets import conformance

    @pytest.mark.parametrize("case", conformance.CASE_LIST + conformance.PROCESS_CASE_LIST)
    def test_my_ledger(case):
        case(make_my_ledger)   # a module-level function returning the store
"""

import multiprocessing
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from agentdiet.resource_server import resource_server as rs

# first characters of every key the suite spends against
ENTRY_KEY_PREFIX = "agentdiet-conformance:"

THREAD_COUNT = 8
PROCESS_COUNT = 4
CONCURRENT_LIMIT = 100
# spends each worker tries, more than its share of CONCURRENT_LIMIT
ATTEMPT_COUNT = 40


def make_entry(key, amount, limit, expires_at=None):
    """Return a budget entry, as the core lists them for a call."""
    return rs.BudgetEntry(key=key, amount=amount, limit=limit, expires_at=expires_at)


def make_key(name):
    """Return a key of the suite, unique to this run."""
    return f"{ENTRY_KEY_PREFIX}{name}:{uuid.uuid4().hex}"


def check_spends_up_to_the_limit(make_ledger):
    """Totals reach the limit exactly; a spend past it is refused, with the total."""
    ledger = make_ledger()
    key = make_key("limit")

    assert ledger.try_spend([make_entry(key, 4, 10)]) is None
    assert ledger.try_spend([make_entry(key, 4, 10)]) is None

    entry = make_entry(key, 4, 10)
    exhausted = ledger.try_spend([entry])
    assert exhausted is not None, "a total of 12 passed the limit of 10"
    assert (exhausted.entry, exhausted.spent) == (entry, 8)

    assert ledger.try_spend([make_entry(key, 2, 10)]) is None, "a total of 10 is at the limit"
    exhausted = ledger.try_spend([make_entry(key, 1, 10)])
    assert exhausted is not None and exhausted.spent == 10


def check_a_zero_amount_passes_at_the_limit(make_ledger):
    """A call that spends 0 passes on a budget spent to its limit."""
    ledger = make_ledger()
    key = make_key("zero")

    assert ledger.try_spend([make_entry(key, 5, 5)]) is None
    assert ledger.try_spend([make_entry(key, 0, 5)]) is None


def check_a_refused_spend_changes_nothing(make_ledger):
    """All or nothing: when one entry would pass its limit, no total changes."""
    ledger = make_ledger()
    wide_key, narrow_key = make_key("wide"), make_key("narrow")

    assert ledger.try_spend([make_entry(wide_key, 5, 10), make_entry(narrow_key, 5, 5)]) is None
    exhausted = ledger.try_spend([make_entry(wide_key, 1, 10), make_entry(narrow_key, 1, 5)])
    assert exhausted is not None and exhausted.entry.key == narrow_key

    assert ledger.try_spend([make_entry(wide_key, 5, 10)]) is None, (
        "the refused spend changed the total of the entry within its limit")
    exhausted = ledger.try_spend([make_entry(wide_key, 1, 10)])
    assert exhausted is not None and exhausted.spent == 10


def check_the_first_exhausted_entry_is_reported(make_ledger):
    """When several entries would pass their limits, the first of the list is reported."""
    ledger = make_ledger()
    first_key, second_key = make_key("first"), make_key("second")

    assert ledger.try_spend([make_entry(first_key, 3, 3), make_entry(second_key, 2, 2)]) is None
    first_entry, second_entry = make_entry(first_key, 1, 3), make_entry(second_key, 1, 2)
    exhausted = ledger.try_spend([second_entry, first_entry])
    assert exhausted is not None
    assert (exhausted.entry, exhausted.spent) == (second_entry, 2)


def check_keys_count_apart(make_ledger):
    """Each key has its own total."""
    ledger = make_ledger()
    first_key, second_key = make_key("apart"), make_key("apart")

    assert ledger.try_spend([make_entry(first_key, 10, 10)]) is None
    assert ledger.try_spend([make_entry(second_key, 10, 10)]) is None


def check_an_entry_with_an_expiry_counts(make_ledger):
    """An entry that expires later counts as any other until then."""
    ledger = make_ledger()
    key = make_key("expiry")
    expires_at = datetime.now(tz=UTC).replace(microsecond=0) + timedelta(days=1)

    assert ledger.try_spend([make_entry(key, 6, 10, expires_at)]) is None
    exhausted = ledger.try_spend([make_entry(key, 6, 10, expires_at)])
    assert exhausted is not None and exhausted.spent == 6


def check_large_totals(make_ledger):
    """Totals past 2^62, up to the int64 maximum, are exact."""
    ledger = make_ledger()
    key = make_key("large")
    limit = 2**63 - 1

    assert ledger.try_spend([make_entry(key, 2**62, limit)]) is None
    exhausted = ledger.try_spend([make_entry(key, 2**62, limit)])
    assert exhausted is not None and exhausted.spent == 2**62
    assert ledger.try_spend([make_entry(key, 2**62 - 1, limit)]) is None


def check_threads_never_overspend(make_ledger):
    """Concurrent threads spend exactly up to the limit, never past it."""
    ledger = make_ledger()
    key = make_key("threads")

    def spend_all():
        return sum(ledger.try_spend([make_entry(key, 1, CONCURRENT_LIMIT)]) is None
                   for _ in range(ATTEMPT_COUNT))

    with ThreadPoolExecutor(THREAD_COUNT) as executor:
        spent_count = sum(executor.map(lambda _: spend_all(), range(THREAD_COUNT)))
    assert spent_count == CONCURRENT_LIMIT, (
        f"{spent_count} spends of 1 passed a limit of {CONCURRENT_LIMIT}")


def check_processes_never_overspend(make_ledger):
    """Concurrent processes spend exactly up to the limit, never past it."""
    key = make_key("processes")
    context = multiprocessing.get_context("spawn")
    with context.Pool(PROCESS_COUNT) as pool:
        count_list = pool.starmap(_spend_in_process, [(make_ledger, key)] * PROCESS_COUNT)

    spent_count = sum(count_list)
    assert spent_count == CONCURRENT_LIMIT, (
        f"{spent_count} spends of 1 passed a limit of {CONCURRENT_LIMIT}")


def check_an_entry_is_deleted_at_its_expiry(make_ledger):
    """`delete_expired(now)` deletes an entry from its expiry on, not before."""
    ledger = make_ledger()
    key = make_key("deleted")
    expires_at = datetime.now(tz=UTC).replace(microsecond=0) + timedelta(days=1)

    assert ledger.try_spend([make_entry(key, 10, 10, expires_at)]) is None
    ledger.delete_expired(expires_at - timedelta(seconds=1))
    assert ledger.try_spend([make_entry(key, 1, 10, expires_at)]) is not None, (
        "the entry was deleted before its expiry")

    assert ledger.delete_expired(expires_at) >= 1
    assert ledger.try_spend([make_entry(key, 10, 10, expires_at)]) is None, (
        "the entry was kept past its expiry")


def check_an_entry_without_expiry_stays(make_ledger):
    """`delete_expired(now)` keeps entries without an expiry."""
    ledger = make_ledger()
    key = make_key("kept")

    assert ledger.try_spend([make_entry(key, 10, 10)]) is None
    ledger.delete_expired(datetime.now(tz=UTC) + timedelta(days=36500))
    assert ledger.try_spend([make_entry(key, 1, 10)]) is not None


def _spend_in_process(make_ledger, key):
    ledger = make_ledger()
    return sum(ledger.try_spend([make_entry(key, 1, CONCURRENT_LIMIT)]) is None
               for _ in range(ATTEMPT_COUNT))


CASE_LIST = [
    check_spends_up_to_the_limit,
    check_a_zero_amount_passes_at_the_limit,
    check_a_refused_spend_changes_nothing,
    check_the_first_exhausted_entry_is_reported,
    check_keys_count_apart,
    check_an_entry_with_an_expiry_counts,
    check_large_totals,
    check_threads_never_overspend,
]
PROCESS_CASE_LIST = [check_processes_never_overspend]
EXPIRY_CASE_LIST = [check_an_entry_is_deleted_at_its_expiry, check_an_entry_without_expiry_stays]
