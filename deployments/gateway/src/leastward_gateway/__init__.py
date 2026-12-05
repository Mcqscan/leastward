"""leastward_gateway package root.

Intention:
    Root package of the `leastward-gateway` Python project, managed with uv:
    an MCP (Model Context Protocol) gateway that authorizes tool calls with
    `leastward` Biscuit tokens. It is deployed by the operator of one or
    several MCP servers, in front of them, as their only entry point.

Implementation details:
    - src layout (`src/leastward_gateway`), built with the `uv_build` backend.
    - modules: `config_loader` (configuration file), `upstream` (servers
      behind the gateway), `app` (HTTP endpoints and request pipeline).
      Token verification and call authorization come from the framework
      (`leastward.resource_server`), shared with embedded servers.
    - `main` is the `lw-gateway` console script. Environment:
      `LW_GATEWAY_CONFIG` (configuration file), `LW_GATEWAY_HOST` /
      `LW_GATEWAY_PORT` (defaults 127.0.0.1:8100).
    - runtime dependencies: `leastward`, installed editable from
      `../../python/leastward` (Biscuit tokens included); the `mcp` SDK (client,
      header validation, types); `starlette` and `uvicorn`; `httpx2`;
      `jsonschema`.

Usage tips:
    uv sync
    LW_GATEWAY_CONFIG=gateway.json uv run lw-gateway
    LW_GATEWAY_CONFIG=gateway.json LW_GATEWAY_PORT=9000 uv run lw-gateway
"""

import logging
import os

import uvicorn

from leastward_gateway.app import create_app
from leastward_gateway.config_loader import load_config


def main():
    """Load the configuration and run the gateway.

    Loads the configuration from `LW_GATEWAY_CONFIG` and runs uvicorn on
    `LW_GATEWAY_HOST` / `LW_GATEWAY_PORT`. Sends the gateway's own logs
    (e.g. one line per `tools/call` decision) to stderr at INFO level.
    """
    path = os.environ.get("LW_GATEWAY_CONFIG")
    if not path:
        raise SystemExit("LW_GATEWAY_CONFIG is not set: path to the gateway configuration file")
    # uvicorn configures only its own loggers: show the gateway's call log
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    uvicorn.run(
        create_app(load_config(path)),
        host=os.environ.get("LW_GATEWAY_HOST", "127.0.0.1"),
        port=int(os.environ.get("LW_GATEWAY_PORT", "8100")),
    )
