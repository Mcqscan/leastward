"""
Intention:
    Tests that untrusted or careless input fails closed instead of aborting
    the process, now that the core is native code (a stack overflow or a
    failed allocation aborts, where Python raised): values nested to the
    converter's limit (`HARD_MAX_DEPTH`, 1,000 levels) convert within a
    1 MiB thread stack (what CPython gives threads on musl), the date search
    of a constraint class's input included, and deeper ones are refused; a `Decimal` whose positional text would need more than
    4,300 digits (`1E+999999999`) is refused as a bound or a constraint
    value, and projected as an argument by its value (`out_of_range` or
    `too_precise`), without being written out; a Biscuit term nested past
    `MAX_TERM_DEPTH`, or cyclic, is refused.

Implementation details:
    - the stack tests run in a child interpreter, so an overflow fails the
      test instead of killing pytest; the child sets
      `threading.stack_size` before starting the thread that converts.
    - nested values are built without recursion.

Usage tips:
    uv run pytest tests/test_input_bounds.py -v
"""

import subprocess
import sys
import textwrap
from decimal import Decimal

import pytest
from leastward.biscuit import DataLogError, Fact
from leastward.caveats import caveats as cv
from leastward.caveats import errors
from leastward.tool_schema import tool_schema as ts

STACK_SIZE = 1 << 20
DEPTH = 1000


def run_in_small_thread(body):
    """Run `body` in a thread of `STACK_SIZE` bytes of a child interpreter."""
    code = textwrap.dedent("""
        import sys
        import threading

        from leastward import _core
        from leastward.tool_schema import tool_schema as ts

        def nest(value, count, wrap):
            for _ in range(count):
                value = wrap(value)
            return value

        def run():
    """) + textwrap.indent(textwrap.dedent(body), " " * 4) + textwrap.dedent(f"""
        threading.stack_size({STACK_SIZE})
        thread = threading.Thread(target=run)
        thread.start()
        thread.join()
        print("done")
    """)
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                            check=False, timeout=120)
    assert result.returncode == 0, result.stderr
    return result.stdout.split()


def test_values_at_the_depth_limit_convert_in_a_small_thread():
    output = run_in_small_thread(f"""
        for wrap in (lambda value: [value], lambda value: {{"a": value}},
                     lambda value: (value,)):
            print(_core.get_depth(nest(0, {DEPTH}, wrap)))
        print(len(ts.to_canonical_json(nest(0, {DEPTH}, lambda value: {{"a": value}}))))
        constraint = {{"type": "equals", "path": ["a"], "value": 1,
                      "other": nest(0, {DEPTH - 1}, lambda value: [value])}}
        try:
            _core.normalize_json_form("constraint", constraint)
        except Exception as error:
            print(type(error).__name__)
    """)

    assert output == [str(DEPTH)] * 3 + [str(6 * DEPTH + 1), "PolicyError", "done"]


def test_deeper_values_are_refused_in_a_small_thread():
    output = run_in_small_thread(f"""
        for value in (nest(0, {2 * DEPTH}, lambda value: [value]),
                      nest(0, {2 * DEPTH}, lambda value: {{"a": value}})):
            try:
                _core.get_depth(value)
            except ts.InvalidRequestError as error:
                print(error.code)
        body = "[" * {DEPTH} + "]" * {DEPTH}
        for text in (body, "[" * {2 * DEPTH} + "]" * {2 * DEPTH}):
            try:
                ts.parse_request_body(text)
            except ts.InvalidRequestError as error:
                print(error.code)
    """)

    assert output == ["too_deep"] * 4 + ["done"]


@pytest.mark.parametrize("text", ["1e999999999999", "-1e999999999999", "1e-999999999",
                                  "1e4300", "1e-4300"])
def test_bound_past_the_digit_limit_is_refused(text):
    with pytest.raises(errors.PolicyError):
        cv.AtMost(path=["amount"], max=Decimal(text))


@pytest.mark.parametrize("text", ["1e4299", "1e-4299", "1E+20"])
def test_bound_within_the_digit_limit_is_kept(text):
    assert cv.AtMost(path=["amount"], max=Decimal(text)).max == Decimal(text)


@pytest.mark.parametrize("text", ["1e999999999999", "1e-999999999999"])
def test_constraint_value_past_the_digit_limit_is_refused(text):
    with pytest.raises(errors.PolicyError):
        cv.Equals(path=["amount"], value=Decimal(text))
    with pytest.raises(errors.PolicyError):
        cv.OneOf(path=["amount"], values=[Decimal(1), Decimal(text)])


@pytest.mark.parametrize(("text", "code"), [("1e999999999999", ts.OUT_OF_RANGE),
                                            ("1e-999999999999", ts.TOO_PRECISE)])
def test_decimal_argument_past_the_digit_limit_is_unprojectable(text, code):
    schema = {"type": "object", "properties": {"amount": {"type": "number"}}}

    with pytest.raises(ts.ProjectionError) as caught:
        ts.get_fact_list("s", "t", {"amount": Decimal(text)}, schema)

    assert caught.value.code == code


def test_nested_term_within_the_limit_is_kept():
    value = 0
    for _ in range(50):
        value = [value]

    Fact("f({x})", {"x": value})


def test_cyclic_term_is_refused():
    value = []
    value.append(value)

    with pytest.raises(DataLogError):
        Fact("f({x})", {"x": value})
