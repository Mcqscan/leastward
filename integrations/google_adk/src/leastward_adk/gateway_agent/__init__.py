"""
Intention:
    ADK agent package: exposes `agent.root_agent`, the agent connected to an
    Leastward MCP gateway, so `adk run` / `adk web` can load it.

Implementation details:
    - ADK loads `<package>.agent.root_agent`; importing `agent` here is the
      convention it expects.

Usage tips:
    uv run adk run src/leastward_adk/gateway_agent
"""

from . import agent as agent  # ADK loads the package and reads .agent
