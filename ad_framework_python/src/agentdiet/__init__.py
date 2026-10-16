"""agentdiet package root.

Intention:
    Root package of the `agentdiet` Python project, managed with uv.

Implementation details:
    - src layout (`src/agentdiet`), built with the `uv_build` backend.
    - `py.typed` marker ships inline type information (PEP 561).
    - runtime dependency: `biscuit-python` (imported as `biscuit_auth`) for
      Biscuit authorization tokens.

Usage tips:
    uv sync                 # create .venv and install the package
    uv run python -c "import agentdiet"
    uv add <dependency>     # add a runtime dependency
"""
