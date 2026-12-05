"""ADK agent package of the function agent, for `adk run` / `adk web`.

Exposes `agent.root_agent`, the agent whose tools are local Python functions
authorized by a Leastward token.

Implementation details:
    - ADK loads `<package>.agent.root_agent`; importing `agent` here is the
      convention it expects.

Usage tips:
    uv run adk run src/leastward_adk/function_agent
"""

from . import agent as agent  # ADK loads the package and reads .agent
