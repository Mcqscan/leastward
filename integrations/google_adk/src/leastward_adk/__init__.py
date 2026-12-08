"""Leastward integration with Google ADK (Agent Development Kit).

Root package of the `leastward-adk` uv project.

Implementation details:
    - src layout (`src/leastward_adk`), built with the `uv_build` backend.
    - runtime dependencies: `google-adk` (imported as `google.adk`) and
      `leastward`, installed editable from `../../python/leastward`.

Usage tips:
    uv sync                 # create .venv and install the package
    uv run python -c "import leastward_adk"
    uv add <dependency>     # add a runtime dependency
"""
