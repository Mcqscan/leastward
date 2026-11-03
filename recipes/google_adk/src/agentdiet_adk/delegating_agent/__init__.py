"""
Intention:
    ADK agent package: exposes `agent.root_agent`, the root agent that
    delegates work to sub-agents holding attenuated Biscuit tokens, so
    `adk run` / `adk web` can load it.

Implementation details:
    - ADK loads `<package>.agent.root_agent`; importing `agent` here is the
      convention it expects.

Usage tips:
    uv run adk run src/agentdiet_adk/delegating_agent
"""

from . import agent as agent  # ADK loads the package and reads .agent
