"""
Intention:
    ADK agent package: exposes `agent.root_agent`, the root agent that
    decides the Biscuit token attenuation of each sub-agent it spawns, so
    `adk run` / `adk web` can load it.

Implementation details:
    - ADK loads `<package>.agent.root_agent`; importing `agent` here is the
      convention it expects.

Usage tips:
    uv run adk run src/leastward_adk/attenuating_agent
"""

from . import agent as agent  # ADK loads the package and reads .agent
