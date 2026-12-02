"""
Intention:
    Animated hero of the README: a short Leastward snippet on the left, the
    real result of each of its steps on the right, revealed one step at a
    time so that a VHS recording plays as an animation. In about ten seconds
    a visitor sees that:
    1. an operator grants `pay` with `amount` at most 100;
    2. the agent narrows it to at most 20, offline, without the issuer;
    3. a call within the narrowed limit runs, a call above it is refused
       with a readable reason;
    4. a token the agent signs with its own key is refused.
    Every result on the right is produced by the run; nothing is hardcoded,
    and a message too long for its column is wrapped, never shortened.

Implementation details:
    - `SCRIPT` holds the snippet's own lines; each step is executed with
      `exec` in one shared namespace, so the left column is exactly the
      code that runs. Steps inside `with using(...)` are executed one by
      one under that context (the header line is derived from it), so that
      a refused call does not stop the ones after it.
    - Imports and `@ward` come first, dimmed, without a result.
    - Results: green `✓` (with the type of the value for an assignment), or
      red `✗` with the exception class, the message wrapped under it.
      Only `CallDeniedError` and `TokenError` are caught; any other
      exception ends the demo with a traceback and a non-zero exit.
    - Colours: green for allowed, red for refused, dim for setup lines and
      comments; nothing else.
    - With pauses (the default), the screen is cleared, the cursor hidden,
      and the final frame held for `HOLD_SECONDS` before exiting, so the
      shell prompt never enters the recording.

Usage tips:
    .venv/bin/python assets/hero/hero_demo.py             (animated)
    .venv/bin/python assets/hero/hero_demo.py --no-pause  (instant, tests)
    vhs assets/hero/hero_dark.tape && vhs assets/hero/hero_light.tape
    (from the repository root) renders the GIFs; the test is
    python/leastward/tests/test_hero_demo.py.
"""

import ast
import sys
import textwrap
import time

from leastward.functions import CallDeniedError, TokenError

SETUP_LIST = [
    ("from leastward.biscuit import KeyPair\n"
     "from leastward.functions import grant, narrow_to, set_trusted_issuers, using, ward\n"
     "from leastward.resource_server import TrustedIssuer"),
    "@ward()\ndef pay(amount: int): ...",
]

# each item is one step: (code, name of the token of its `with using(...)`
# block, or None); None alone is a blank line
STEP_LIST = [
    ("operator = KeyPair()", None),
    (('set_trusted_issuers([TrustedIssuer("operator", None, operator.public_key,\n'
      "                                   frozenset({pay.namespace}))])"), None),
    None,
    ('token = grant(pay.arg("amount").at_most(100), private_key=operator.private_key)', None),
    ('child = narrow_to(token, pay.arg("amount").at_most(20))    # offline, no issuer', None),
    None,
    ("pay(amount=15)     # runs", "child"),
    ("pay(amount=50)     # refused", "child"),
    None,
    ("forged = grant(pay, private_key=KeyPair().private_key)     # the agent's own key", None),
    ("pay(amount=10_000) # refused", "forged"),
]

GREEN = "\033[32m"
RED = "\033[31m"
DIM = "\033[2m"
RESET = "\033[0m"

LEFT_WIDTH = max(
    [len(line) for setup in SETUP_LIST for line in setup.splitlines()]
    + [len(line) + 4 * (step[1] is not None)
       for step in STEP_LIST if step is not None for line in step[0].splitlines()])
GAP = "  "
RIGHT_WIDTH = 36
STEP_PAUSE_SECONDS = 0.55
RESULT_PAUSE_SECONDS = 0.4
HOLD_SECONDS = 4.0


def main():
    pause = "--no-pause" not in sys.argv[1:]
    namespace = {"__name__": "__main__"}

    if pause:
        print("\033[2J\033[H\033[?25l", end="", flush=True)

    for setup in SETUP_LIST:
        exec(setup, namespace)  # noqa: S102 - the snippet shown is the code that runs
        for line in setup.splitlines():
            print(f"{DIM}{line}{RESET}")

        print()

    current_context = None
    for step in STEP_LIST:
        if step is None:
            print()
            current_context = None
            continue

        code, context = step
        if context is not None and context != current_context:
            _sleep(pause, STEP_PAUSE_SECONDS)
            print(f"with using({context}):", flush=True)

        current_context = context
        _run_step(code, context, namespace, pause)

    if pause:
        time.sleep(HOLD_SECONDS)
        print("\033[?25h", end="", flush=True)


def _run_step(code, context, namespace, pause):
    indent = "    " if context is not None else ""
    line_list = [indent + line for line in code.splitlines()]
    source = code if context is None else (
        f"with using({context}):\n" + textwrap.indent(code, "    "))

    _sleep(pause, STEP_PAUSE_SECONDS)
    print(_format_code(line_list[0]), end="", flush=True)
    _sleep(pause, RESULT_PAUSE_SECONDS)

    try:
        exec(source, namespace)  # noqa: S102
    except (CallDeniedError, TokenError) as error:
        message_list = textwrap.wrap(str(error), RIGHT_WIDTH - 2, break_long_words=False,
                                     break_on_hyphens=False)
        result_list = [f"{RED}✗ {type(error).__name__}{RESET}"]
        result_list += [f"  {line}" for line in message_list]
    else:
        result_list = [f"{GREEN}{_describe_success(code, namespace)}{RESET}"]

    print(GAP + result_list[0], flush=True)
    for index in range(1, max(len(line_list), len(result_list))):
        left = line_list[index] if index < len(line_list) else ""
        right = result_list[index] if index < len(result_list) else ""
        print(_format_code(left) + GAP + right if right else left)


def _describe_success(code, namespace):
    statement = ast.parse(code).body[-1]
    if isinstance(statement, ast.Assign) and isinstance(statement.targets[0], ast.Name):
        return f"✓ {type(namespace[statement.targets[0].id]).__name__}"
    return "✓"


def _format_code(line):
    padding = " " * (LEFT_WIDTH - len(line))
    comment_index = line.find(" # ")
    if comment_index < 0:
        return line + padding

    comment_index += 1
    return line[:comment_index] + DIM + line[comment_index:] + RESET + padding


def _sleep(pause, seconds):
    if pause:
        time.sleep(seconds)


if __name__ == "__main__":
    main()
