"""Stub MCP server behind the gateway in the service-level load test.

Intention:
    An MCP (Model Context Protocol) server that answers at once, so the
    service-level test measures the gateway and not the server behind it:
    one tool, `send(to, cc, bcc)`, the shape of the token cases
    (`cases.py`), which does nothing and returns a short text.

Implementation details:
    - MCP SDK `MCPServer`, Streamable HTTP at `/mcp`, protocol revision
      2026-07-28 (what the gateway speaks), as the demo's notes server.
    - no authentication: it listens on the loopback only, for the gateway
      started next to it; uvicorn's access log is off, to spend its CPU on
      answers.

Usage tips:
    uv run python -m agentdiet_load.upstream --port 8401
    # gateway config: "servers": {"mail": {"url": "http://127.0.0.1:8401/mcp"}}
"""

import argparse

import uvicorn
from mcp.server.mcpserver import MCPServer


def make_server():
    """Return the stub server with its one tool."""
    server = MCPServer("mail")

    @server.tool()
    def send(to: list[str], cc: list[str], bcc: list[str]) -> str:
        """Send a message to the given addresses (the stub sends nothing)."""
        return f"sent to {len(to) + len(cc) + len(bcc)} addresses"

    return server


def main():
    parser = argparse.ArgumentParser(description="Stub MCP server for the load test.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8401)
    argument_namespace = parser.parse_args()

    app = make_server().streamable_http_app(host=argument_namespace.host)
    uvicorn.run(app, host=argument_namespace.host, port=argument_namespace.port,
                log_level="warning", access_log=False)


if __name__ == "__main__":
    main()
