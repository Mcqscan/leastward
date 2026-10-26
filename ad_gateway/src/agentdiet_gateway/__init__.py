"""agentdiet_gateway package root.

Intention:
    Root package of the `agentdiet-gateway` Python project, managed with uv:
    MCP (Model Context Protocol) gateway that authorizes tool calls with
    `agentdiet` Biscuit tokens.

Implementation details:
    - src layout (`src/agentdiet_gateway`), built with the `uv_build` backend.
    - runtime dependency: `agentdiet`, installed editable from
      `../ad_framework_python`.

Usage tips:
    uv sync                 # create .venv and install the package
    uv run python -c "import agentdiet_gateway"
    uv add <dependency>     # add a runtime dependency
"""
