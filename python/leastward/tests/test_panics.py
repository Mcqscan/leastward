"""
Intention:
    Tests that a defect of the native core cannot get past the callers'
    `except Exception` handlers: a Rust panic in any call of the package
    raises `leastward.InternalError`, an `Exception` (pyo3's own
    `PanicException` is a `BaseException`). Inputs that used to panic or
    crash no longer do: a dict changed by Python code that the binding runs
    while it reads the dict (a property, a `Decimal` or `datetime` subclass),
    a cyclic or deeply nested JSON form given to `normalize_json_form`, an
    `Authorizer` used from another thread than the one that built it.

Implementation details:
    - `_core._panic_for_tests` panics inside a guarded entry point: the
      only way to raise a real panic, no input being known to cause one.
    - the hostile objects mutate the dict being read from a callback.

Usage tips:
    uv run pytest tests/test_panics.py -v
"""

import datetime
import decimal
import threading

import pytest
from leastward import InternalError, _core
from leastward.biscuit import AuthorizerBuilder, BiscuitBuilder, KeyPair
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts


def test_panic_raises_internal_error():
    with pytest.raises(InternalError, match="internal error of the core library: boom"):
        _core._panic_for_tests("boom")

    assert issubclass(InternalError, Exception)


def test_issuer_dict_changed_while_read():
    key_pair = KeyPair()
    issuer_by_key_id = {}

    class Issuer:
        name = "issuer"
        root_key_id = 1
        public_key = key_pair.public_key
        catalog = False

        @property
        def server_set(self):
            issuer_by_key_id[99] = None
            return frozenset()

    issuer_by_key_id[1] = Issuer()

    with pytest.raises(rs.TokenError):
        rs.verify_token("abc", issuer_by_key_id)


def test_json_dict_changed_while_read():
    value = {}

    class Changing(decimal.Decimal):
        def is_finite(self):
            value["other"] = 2
            return True

    value["a"] = Changing("1")

    assert ts.to_canonical_json(value) == '{"a":1}'


def test_parameter_dict_changed_while_read():
    parameters = {}

    class Changing(datetime.datetime):
        def timestamp(self):
            parameters["other"] = 1
            return 0.0

    parameters["t"] = Changing(2020, 1, 1, tzinfo=datetime.UTC)

    assert "time(1970-01-01T00:00:00Z);" in str(BiscuitBuilder("time({t});", parameters))


def test_constraint_dict_changed_while_read():
    data = {}

    class Changing:
        @property
        def __class__(self):
            data["other"] = 1
            return object

    data.update(type="equals", path=["a"], value=Changing())

    with pytest.raises(TypeError):
        _core.normalize_json_form("constraint", data)


def test_cyclic_constraint_member_is_refused():
    cycle = []
    cycle.append(cycle)

    with pytest.raises(ts.InvalidRequestError):
        _core.normalize_json_form("constraint", {"type": "equals", "path": ["a"], "value": 1,
                                                 "other": cycle})


def test_authorizer_runs_in_another_thread():
    authorizer = AuthorizerBuilder("allow if true;").build_unauthenticated()
    result_list = []

    thread = threading.Thread(target=lambda: result_list.append(authorizer.authorize()))
    thread.start()
    thread.join()

    assert result_list == [0]
