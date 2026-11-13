"""agentdiet_adk package root.

Intention:
    Root package of the `agentdiet-adk` Python project, managed with uv:
    integration of the `agentdiet` framework with Google ADK (Agent
    Development Kit).

Implementation details:
    - src layout (`src/agentdiet_adk`), built with the `uv_build` backend.
    - runtime dependencies: `google-adk` (imported as `google.adk`) and
      `agentdiet`, installed editable from `../../python/agentdiet`.

Usage tips:
    uv sync                 # create .venv and install the package
    uv run python -c "import agentdiet_adk"
    uv add <dependency>     # add a runtime dependency
"""
