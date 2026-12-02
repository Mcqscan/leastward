"""
Intention:
    Keep the README hero in sync with the library: the demo it records
    (`assets/hero/hero_demo.py`) must still run and show the outcomes the
    hero claims.

Implementation details:
    - runs the demo with `--no-pause` in a subprocess (it registers a
      function and sets the trusted issuers, global state of
      `leastward.functions` that must not leak into the other tests);
    - strips the ANSI colours and checks: exit 0, `pay(amount=15)` runs,
      `pay(amount=50)` is refused with `CallDeniedError`, the call with the
      forged token is refused with `TokenError`.

Usage tips:
    uv run pytest tests/test_hero_demo.py
"""

import re
import subprocess
import sys
from pathlib import Path

DEMO_PATH = Path(__file__).resolve().parents[3] / "assets" / "hero" / "hero_demo.py"
ANSI_PATTERN = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def _run_demo():
    completed = subprocess.run([sys.executable, str(DEMO_PATH), "--no-pause"],
                               capture_output=True, text=True, timeout=60, check=False)
    assert completed.returncode == 0, completed.stderr
    return ANSI_PATTERN.sub("", completed.stdout).splitlines()


def _result_of(line_list, code):
    line = next(line for line in line_list if line.strip().startswith(code))
    return line.split("  ")[-1].strip()


def test_hero_demo_shows_the_claimed_outcomes():
    line_list = _run_demo()

    assert _result_of(line_list, "pay(amount=15)") == "✓"
    assert _result_of(line_list, "pay(amount=50)") == "✗ CallDeniedError"
    assert _result_of(line_list, "pay(amount=10_000)") == "✗ TokenError"
