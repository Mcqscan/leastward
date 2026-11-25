"""agentdiet_gateway package root.

Intention:
    Root package of the `agentdiet-gateway` Python project, managed with uv:
    an MCP (Model Context Protocol) gateway that authorizes tool calls with
    `agentdiet` Biscuit tokens. It is deployed by the operator of one or
    several MCP servers, in front of them, as their only entry point.

Implementation details:
    - src layout (`src/agentdiet_gateway`), built with the `uv_build` backend.
    - modules: `config_loader` (configuration file), `upstream` (servers
      behind the gateway), `app` (HTTP endpoints and request pipeline).
      Token verification and call authorization come from the framework
      (`agentdiet.resource_server`), shared with embedded servers.
    - `main` is the `ad-gateway` console script: it loads the configuration
      from `AD_GATEWAY_CONFIG` and runs uvicorn, host and port from
      `AD_GATEWAY_HOST` / `AD_GATEWAY_PORT` (defaults 127.0.0.1:8100). It
      sends the gateway's own logs (e.g. one line per `tools/call`
      decision) to stderr at INFO level.
    - runtime dependencies: `agentdiet`, installed editable from
      `../../python/agentdiet` (Biscuit tokens included); the `mcp` SDK (client,
      header validation, types); `starlette` and `uvicorn`; `httpx2`;
      `jsonschema`.

Usage tips:
    uv sync
    AD_GATEWAY_CONFIG=gateway.json uv run ad-gateway
    AD_GATEWAY_CONFIG=gateway.json AD_GATEWAY_PORT=9000 uv run ad-gateway
"""

import logging
import os

import uvicorn

from agentdiet_gateway.app import create_app
from agentdiet_gateway.config_loader import load_config


def main():
    """Load the configuration and run the gateway."""
    path = os.environ.get("AD_GATEWAY_CONFIG")
    if not path:
        raise SystemExit("AD_GATEWAY_CONFIG is not set: path to the gateway configuration file")
    # uvicorn configures only its own loggers: show the gateway's call log
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    uvicorn.run(
        create_app(load_config(path)),
        host=os.environ.get("AD_GATEWAY_HOST", "127.0.0.1"),
        port=int(os.environ.get("AD_GATEWAY_PORT", "8100")),
    )
