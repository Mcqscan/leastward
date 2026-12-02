"""
Intention:
    Smoke test that every script in `examples/` still runs against the
    current API, so usage examples cannot silently go stale.

Implementation details:
    - each `examples/*.py` is executed with `runpy.run_path` as `__main__`;
      the test fails on any exception. Output is not checked: behaviour is
      asserted in the regular tests.

Usage tips:
    uv run pytest tests/test_examples.py
"""

import runpy
from pathlib import Path

import pytest

EXAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples"


@pytest.mark.parametrize(
    "script_path", sorted(EXAMPLE_DIR.glob("*.py")), ids=lambda path: path.name
)
def test_example_runs(script_path):
    runpy.run_path(str(script_path), run_name="__main__")
