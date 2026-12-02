"""
Intention:
    Keep the README hero, MCP variant, in sync with the library: the demo it
    records (`assets/hero/mcp_hero_demo.py`) must still run and show the
    four outcomes the hero claims.

Implementation details:
    - runs the demo with `--no-pause` in a subprocess (it starts a uvicorn
      server in a thread, which must not outlive the test or share its
      event loop);
    - strips the ANSI colours and checks: exit 0; the listing with the
      narrowed token shows `pay` limited to 20 (description and
      `inputSchema`); `pay(15)` runs; `pay(50)` is a tool result with
      `isError` and the reason; the forged token gets HTTP 401.

Usage tips:
    uv run pytest tests/test_mcp_hero_demo.py
"""

import re
import subprocess
import sys
from pathlib import Path

DEMO_PATH = Path(__file__).resolve().parents[3] / "assets" / "hero" / "mcp_hero_demo.py"
ANSI_PATTERN = re.compile(r"\033\[[0-9;?]*[A-Za-z]")


def _run_demo():
    completed = subprocess.run([sys.executable, str(DEMO_PATH), "--no-pause"],
                               capture_output=True, text=True, timeout=60, check=False)
    assert completed.returncode == 0, completed.stderr
    return ANSI_PATTERN.sub("", completed.stdout).splitlines()


def _get_result_list(line_list, code):
    """Return the right-column lines of the step starting with `code`."""
    index = next(index for index, line in enumerate(line_list) if line.strip().startswith(code))
    column = line_list[index].index("  ✓") if "  ✓" in line_list[index] else (
        line_list[index].index("  ✗"))
    result_list = [line_list[index][column:].strip()]
    for line in line_list[index + 1:]:
        if line[:column].strip() or not line[column:].strip():
            break
        result_list.append(line[column:].strip())

    return result_list


def test_mcp_hero_demo_shows_the_claimed_outcomes():
    line_list = _run_demo()

    listing = " ".join(_get_result_list(line_list, "(await fetch_tool_list(URL, child"))
    assert listing.startswith("✓ tools/list: pay")
    assert "- `amount`: at most 20 (required)" in listing
    assert '"maximum": 20}' in listing

    assert _get_result_list(line_list, 'await client.call_tool("pay", {"amount": 15})') == [
        "✓ paid 15"]

    refusal = _get_result_list(line_list, 'await client.call_tool("pay", {"amount": 50})')
    assert refusal[0] == "✗ tool result, isError: true"
    assert " ".join(refusal[1:]) == (
        "call denied by token: attenuation block 1: `amount` = 50 is not at most 20")

    forged = _get_result_list(line_list, 'await client.call_tool("pay", {"amount": 10_000})')
    assert forged[0] == "✗ HTTP 401 Unauthorized"
    assert 'error="invalid_token"' in " ".join(forged[1:])
