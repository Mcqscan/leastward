"""ADK agent package of the gateway agent, for `adk run` / `adk web`.

Exposes `agent.root_agent`, the agent connected to a Leastward MCP (Model
Context Protocol) gateway.

Implementation details:
    - ADK loads `<package>.agent.root_agent`; importing `agent` here is the
      convention it expects.

Usage tips:
    uv run adk run src/leastward_adk/gateway_agent
"""

from . import agent as agent  # ADK loads the package and reads .agent
