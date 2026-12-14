"""Quickstart example of the main README: a token for plain Python functions.

A `@ward` function is granted with a constraint on its argument, the token is
narrowed, and the function runs once within the constraints and is refused
once beyond them, without MCP.

Implementation details:
    - a throwaway `KeyPair()` signs the token; real deployments load the root
      key from secret storage.
    - the main README and the package's PyPI page
      (`python/leastward/README_PYPI.md`) show the same code without the
      `try`/`except` around the refused call; keep the three in step.

Usage tips:
    uv sync --package leastward
    uv run python python/leastward/examples/python_functions.py
"""

from leastward.biscuit import KeyPair
from leastward.functions import CallDeniedError, grant, narrow_by, using, ward


@ward()
def transfer(amount: int): ...


key_pair = KeyPair()
token = grant(transfer.arg("amount").at_most(10), private_key=key_pair.private_key)
token = narrow_by(token, transfer.arg("amount").at_most(5))

with using(token):
    transfer(amount=3)  # runs
    print("amount 3: runs")

    try:
        transfer(amount=7)
    except CallDeniedError as error:
        print(f"amount 7: denied ({error})")
