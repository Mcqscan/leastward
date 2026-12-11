"""Budget ledgers: the running totals of the budgets a token declares.

The token holds each limit (`TotalAtMost`, `MaxCalls`) but cannot carry the
totals: the checker of the calls keeps them in a ledger and spends a call's
entries all or none, before the tool runs (section 7.6 of the profile). Ships
the `Ledger` interface, two stores, and the helper the modes share to decide a
call, spend its budgets and emit its audit event.

Implementation details:
    - entries come from the core (`rs.decide_call` with `has_ledger`): each
      `rs.BudgetEntry` has the `key`, `amount`, `limit` and `expires_at` of
      an entry of section 7.6. Totals are compared in Python integers, so a
      total plus an amount never overflows; a stored total never passes its
      limit, which fits an int64.
    - the amount is spent when the call is allowed, before the tool runs,
      and never refunded (section 7.6): a crash in between costs budget,
      the safe direction.
    - an entry expires with the token's authority block (`expires_at` of
      the core's entry). For a token without expiry, a store given a
      `retention` (a `timedelta`, the deployment's setting) makes the entry
      expire that long after its creation, the first spend against its
      key; without a retention, the entry is kept. A deployment that sets
      one accepts that the budgets of tokens without expiry start again
      after it.
    - expired entries are deleted only by `delete_expired(now)` of each
      shipped store, never during a spend; it is not part of `Ledger`, as a
      store with expiry of its own (e.g. Redis keys) needs none.
      Deployments call it from time to time.

Usage tips:
    from leastward.budgets import InMemoryLedger, SqliteLedger, decide_and_spend

    ledger = SqliteLedger("/var/lib/app/budgets.sqlite3",   # or InMemoryLedger()
                          retention=timedelta(days=90))      # tokens without expiry
    decision = decide_and_spend(token, "bank", "transfer", arguments_dict, schema_dict,
                                resource_uri, ledger, emitter)
    if not decision.is_allowed:
        ...   # decision.cause: "budget", "ledger_unavailable", "checks", ...
    ledger.delete_expired(datetime.now(tz=UTC))   # from time to time

    # on an event loop
    decision = await decide_and_spend_async(token, "bank", "transfer", arguments_dict,
                                            schema_dict, resource_uri, ledger, emitter)
"""

import asyncio
import logging
import math
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from leastward.resource_server import resource_server as rs

logger = logging.getLogger(__name__)

# how long a SqliteLedger spend waits for the write lock, in seconds
DEFAULT_SQLITE_TIMEOUT = 5.0

# seconds between two attempts to switch a new database to WAL
_JOURNAL_MODE_RETRY_DELAY = 0.01

_CREATE_TABLE_SQL = (
    "CREATE TABLE IF NOT EXISTS budget_ledger ("
    "key TEXT PRIMARY KEY, spent INTEGER NOT NULL, expires_at INTEGER)"
)


class LedgerUnavailableError(Exception):
    """The ledger cannot answer: the call is refused, cause `ledger_unavailable`."""


@dataclass(frozen=True)
class Exhausted:
    """The answer of a ledger that refused a spend.

    Attributes:
        entry (rs.BudgetEntry): The first entry whose limit the call would
            pass.
        spent (int): Its total before the call, in its units.
    """

    entry: rs.BudgetEntry
    spent: int


class Ledger(Protocol):
    """A store of budget totals; any store with an atomic conditional increment fits."""

    def try_spend(self, entry_list):
        """Add every entry's amount to its total, or none if a total would pass its limit.

        Entries of one call with the same key (not produced by the core,
        which keys each budget of a block once) are summed before the check.

        Args:
            entry_list (list[rs.BudgetEntry]): The entries of one call.

        Returns:
            Exhausted | None: The first entry whose limit would be passed,
            and its total; None once every amount is added.

        Raises:
            LedgerUnavailableError: The store cannot answer.
        """
        ...


class InMemoryLedger:
    """Totals in this process's memory: one process checks every call; a restart resets them.

    Totals are kept in a dict under a lock.
    """

    def __init__(self, retention=None):
        """Make an empty ledger.

        Args:
            retention (timedelta | None): How long an entry without expiry
                (of a token without one) is kept after its creation; None
                keeps it.

        Raises:
            ValueError: `retention` is not a positive `timedelta`.
        """
        self.retention = _check_retention(retention)
        self._lock = threading.Lock()
        # key -> [spent, expires_at]
        self._total_by_key_dict = {}

    def try_spend(self, entry_list):
        """See `Ledger.try_spend`."""
        amount_by_key_dict = _sum_amounts(entry_list)
        with self._lock:
            for entry in entry_list:
                spent = self._total_by_key_dict.get(entry.key, (0, None))[0]
                if spent + amount_by_key_dict[entry.key] > entry.limit:
                    return Exhausted(entry, spent)

            for entry in entry_list:
                if entry.key not in self._total_by_key_dict:
                    expires_at = _get_entry_expiry(entry, self.retention)
                    self._total_by_key_dict[entry.key] = [0, expires_at]
                self._total_by_key_dict[entry.key][0] += entry.amount

        return None

    def get_spent(self, key):
        """Return the total of `key`, 0 when it has none."""
        with self._lock:
            return self._total_by_key_dict.get(key, (0, None))[0]

    def delete_expired(self, now):
        """Delete the entries that expired at `now` (aware); return how many."""
        with self._lock:
            key_list = [key for key, (_, expires_at) in self._total_by_key_dict.items()
                        if expires_at is not None and expires_at <= now]
            for key in key_list:
                del self._total_by_key_dict[key]

        return len(key_list)


class SqliteLedger:
    """Totals in an SQLite database file, shared by the processes of one host.

    Table `budget_ledger(key, spent, expires_at)`, WAL journal (a new file
    is switched to it when opened, retried within `timeout`: concurrent
    switches fail at once, without waiting); each spend is one `BEGIN
    IMMEDIATE` transaction, which serializes spends across threads and
    processes; one connection per thread (`threading.local`), so the
    gateway and the embedded server can call it from worker threads. An
    `sqlite3.OperationalError` (locked past the timeout, an I/O error, a
    file that cannot be opened) raises `LedgerUnavailableError`; any other
    `sqlite3.DatabaseError` (a corrupt file, another table of the same
    name) propagates, as a fault of the deployment. `expires_at` is stored
    in whole seconds since the epoch, rounded up, so an entry is never
    deleted before its expiry; set when the entry is created (with the
    retention, for an entry without expiry), never changed by later spends.
    """

    def __init__(self, path, timeout=DEFAULT_SQLITE_TIMEOUT, retention=None):
        """Open (or create) the ledger at `path`.

        Args:
            path (str | os.PathLike): The database file.
            timeout (float): Seconds a spend waits for the write lock
                (`sqlite3.connect`) before the ledger is unavailable.
            retention (timedelta | None): How long an entry without expiry
                (of a token without one) is kept after its creation; None
                keeps it.

        Raises:
            LedgerUnavailableError: The database cannot be opened.
            ValueError: `retention` is not a positive `timedelta`.
        """
        self.retention = _check_retention(retention)
        self.path = path
        self.timeout = timeout
        self._local = threading.local()
        with self._unavailable_on_error():
            self._set_up(self._get_connection())

    def try_spend(self, entry_list):
        """See `Ledger.try_spend`."""
        amount_by_key_dict = _sum_amounts(entry_list)
        with self._unavailable_on_error():
            connection = self._get_connection()
            connection.execute("BEGIN IMMEDIATE")
            try:
                exhausted = self._spend(connection, entry_list, amount_by_key_dict)
            except BaseException:
                connection.execute("ROLLBACK")
                raise

            connection.execute("COMMIT" if exhausted is None else "ROLLBACK")

        return exhausted

    def get_spent(self, key):
        """Return the total of `key`, 0 when it has none."""
        with self._unavailable_on_error():
            row = self._get_connection().execute(
                "SELECT spent FROM budget_ledger WHERE key = ?", (key,)).fetchone()
        return 0 if row is None else row[0]

    def delete_expired(self, now):
        """Delete the entries that expired at `now` (aware); return how many."""
        with self._unavailable_on_error():
            connection = self._get_connection()
            cursor = connection.execute(
                "DELETE FROM budget_ledger WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (math.floor(now.timestamp()),))
        return cursor.rowcount

    def close(self):
        """Close this thread's connection; another call opens a new one."""
        connection = getattr(self._local, "connection", None)
        if connection is not None:
            connection.close()
            self._local.connection = None

    def _get_connection(self):
        connection = getattr(self._local, "connection", None)
        if connection is None:
            connection = sqlite3.connect(self.path, timeout=self.timeout, isolation_level=None)
            self._local.connection = connection
        return connection

    def _set_up(self, connection):
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(_CREATE_TABLE_SQL)
        connection.execute("COMMIT")

        deadline = time.monotonic() + self.timeout
        while connection.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            try:
                connection.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(_JOURNAL_MODE_RETRY_DELAY)

    def _spend(self, connection, entry_list, amount_by_key_dict):
        spent_by_key_dict = {}
        for entry in entry_list:
            if entry.key not in spent_by_key_dict:
                row = connection.execute("SELECT spent FROM budget_ledger WHERE key = ?",
                                         (entry.key,)).fetchone()
                spent_by_key_dict[entry.key] = 0 if row is None else row[0]

            spent = spent_by_key_dict[entry.key]
            if spent + amount_by_key_dict[entry.key] > entry.limit:
                return Exhausted(entry, spent)

        for entry in entry_list:
            expires_at = _get_entry_expiry(entry, self.retention)
            if expires_at is not None:
                expires_at = math.ceil(expires_at.timestamp())
            connection.execute(
                "INSERT INTO budget_ledger (key, spent, expires_at) VALUES (?, ?, ?) "
                "ON CONFLICT (key) DO UPDATE SET spent = spent + excluded.spent",
                (entry.key, entry.amount, expires_at))

        return None

    def _unavailable_on_error(self):
        return _UnavailableOnError(self.path)


class _UnavailableOnError:
    """Turn `sqlite3.OperationalError` into `LedgerUnavailableError`."""

    def __init__(self, path):
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, error_type, error, traceback):
        if error_type is not None and issubclass(error_type, sqlite3.OperationalError):
            raise LedgerUnavailableError(f"budget ledger {self.path}: {error}") from error
        return False


def spend(decision, ledger):
    """Return the final decision on a call once its budgets are spent in `ledger`.

    Skips the ledger for denied calls and for calls of tools without a
    budget. `Exhausted` becomes the core's refusal (`rs.get_budget_denial`,
    cause `budget`) and `LedgerUnavailableError`
    `rs.get_ledger_unavailable_denial()` (cause `ledger_unavailable`),
    logged at WARNING. Other exceptions of the store propagate.

    Args:
        decision (rs.CallDecision): The core's decision (`rs.decide_call`).
        ledger (Ledger | None): The ledger; None when the checker keeps
            none (an allowed decision then carries no entry).

    Returns:
        rs.CallDecision: `decision` when it is denied, carries no entry, or
        every entry is spent; else the denial, cause `budget` or
        `ledger_unavailable`.
    """
    if not decision.is_allowed or not decision.budget_entry_list:
        return decision

    try:
        exhausted = ledger.try_spend(list(decision.budget_entry_list))
    except LedgerUnavailableError as error:
        logger.warning("budget ledger unavailable: %s", error)
        return rs.CallDecision.from_denial(rs.get_ledger_unavailable_denial())

    if exhausted is None:
        return decision
    return rs.CallDecision.from_denial(rs.get_budget_denial(exhausted.entry, exhausted.spent))


def decide_and_spend(token, server_name, tool_name, arguments_dict, schema_dict, resource_uri,
                     ledger, emitter, issuer_key_id=None, copy_arguments=False, max_time=None,
                     now=None, validate=None):
    """Decide one tools/call, spend its budgets, and emit its `call_decided` event.

    Runs `rs.decide_call` (with `has_ledger` when a ledger is given),
    `spend`, then emits one `call_decided` with the final decision, so a
    call the ledger refuses is never logged as allowed. `TokenError` and
    `InvalidRequestError` of `decide_call` propagate: each mode reports
    them its own way.

    Args:
        token (Biscuit): Verified token of the request.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        arguments_dict (dict): Arguments of the call.
        schema_dict (dict | None): The tool's `inputSchema`; None when the
            server has no such tool.
        resource_uri (str): Canonical URI of the called endpoint.
        ledger (Ledger | None): The budget ledger; None refuses budgeted
            tools.
        emitter (audit.Emitter): The resource server's emitter.
        issuer_key_id (int | None): Root key id the token was verified with.
        copy_arguments (bool): Copy the arguments into the event.
        max_time (timedelta | None): Time limit of each authorization.
        now (datetime | None): Aware time of the call; None means the
            current time.
        validate (Callable[[dict], str | None] | None): The deployment's
            argument validation (see `rs.decide_call`).

    Returns:
        rs.CallDecision: The final decision.

    Raises:
        TokenError: The token expired, or is bound to another endpoint.
        InvalidRequestError: The arguments cannot be read.
        AuditError: The sink failed and the emitter is fail-closed (the
            budgets are spent already).
    """
    decision = rs.decide_call(token, server_name, tool_name, arguments_dict, schema_dict,
                              resource_uri, max_time=max_time, now=now, validate=validate,
                              has_ledger=ledger is not None)
    decision = spend(decision, ledger)

    emitter.call_decided(token, issuer_key_id, server_name, tool_name, resource_uri,
                         arguments_dict, decision, copy_arguments=copy_arguments)
    return decision


async def decide_and_spend_async(token, server_name, tool_name, arguments_dict, schema_dict,
                                 resource_uri, ledger, emitter, issuer_key_id=None,
                                 copy_arguments=False, max_time=None, now=None, validate=None):
    """`decide_and_spend` on an event loop: a store other than `InMemoryLedger` runs in a thread.

    For the modes on an event loop (the gateway, the embedded server): the
    decision on the loop, as before budgets, then `try_spend` called
    directly for an `InMemoryLedger` and in a worker thread
    (`asyncio.to_thread`) for any other store, so a SQLite or network store
    never blocks the loop. A request cancelled while its spend runs in the
    thread still spends.

    Arguments, return value and exceptions are those of `decide_and_spend`.
    """
    decision = rs.decide_call(token, server_name, tool_name, arguments_dict, schema_dict,
                              resource_uri, max_time=max_time, now=now, validate=validate,
                              has_ledger=ledger is not None)
    if (decision.is_allowed and decision.budget_entry_list
            and not isinstance(ledger, InMemoryLedger)):
        decision = await asyncio.to_thread(spend, decision, ledger)
    else:
        decision = spend(decision, ledger)

    emitter.call_decided(token, issuer_key_id, server_name, tool_name, resource_uri,
                         arguments_dict, decision, copy_arguments=copy_arguments)
    return decision


def _check_retention(retention):
    """Return `retention` if it is None or a positive `timedelta`."""
    if retention is not None and (not isinstance(retention, timedelta)
                                  or retention <= timedelta(0)):
        raise ValueError(f"retention must be a positive timedelta or None: {retention!r}")
    return retention


def _get_entry_expiry(entry, retention):
    """Return when a new entry expires: its token's expiry, else after the retention."""
    if entry.expires_at is not None or retention is None:
        return entry.expires_at
    return datetime.now(tz=UTC) + retention


def _sum_amounts(entry_list):
    amount_by_key_dict = {}
    for entry in entry_list:
        amount_by_key_dict[entry.key] = amount_by_key_dict.get(entry.key, 0) + entry.amount
    return amount_by_key_dict
