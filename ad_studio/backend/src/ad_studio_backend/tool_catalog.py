"""
Intention:
    Provide the MCP (Model Context Protocol) tool descriptions ad_studio
    works on. For now they come from a JSON file standing in for real MCP
    servers, so the studio can be developed and tested without any server.

Implementation details:
    - file format: an object mapping each server name to the result that
      server's `tools/list` would return, i.e.
      `{"<server>": {"tools": [{"name", "description", "inputSchema"}]}}`.
      Swapping the file for live `tools/list` calls later keeps the same
      in-memory shape.
    - `ToolCatalog` keeps the raw per-server tool lists and a
      `(server, tool) -> inputSchema` dict, the form the caveat compiler
      takes.
    - path from `AD_STUDIO_TOOLS_FILE`, default `backend/examples/
      mcp_tools.json`. The file is re-read on every `load_tool_catalog()`
      call, so edits apply without restarting the server.
    - a file with the wrong structure raises `ToolCatalogError` (a
      `ValueError`: bad data, not a programming error) naming the problem;
      invalid JSON raises `json.JSONDecodeError`, also a `ValueError`.

Usage tips:
    AD_STUDIO_TOOLS_FILE=/path/to/tools.json uv run ad-studio-backend

    catalog = load_tool_catalog()
    catalog.schema_by_tool_dict[("orders.b.com", "query_orders")]
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TOOLS_FILE = Path(__file__).resolve().parents[2] / "examples" / "mcp_tools.json"


class ToolCatalogError(ValueError):
    """The tools file does not have the expected structure."""


@dataclass(frozen=True)
class ToolCatalog:
    """tool descriptions per server, plus schemas keyed by (server, tool)."""

    tool_list_by_server_dict: dict
    schema_by_tool_dict: dict


def get_tools_file_path():
    """return the tools file path from the environment or the default."""
    return Path(os.environ.get("AD_STUDIO_TOOLS_FILE", DEFAULT_TOOLS_FILE))


def load_tool_catalog(path=None):
    """read and validate a tools file; return a ToolCatalog."""
    path = Path(path) if path is not None else get_tools_file_path()
    with path.open(encoding="utf-8") as tools_file:
        data_dict = json.load(tools_file)
    if not isinstance(data_dict, dict):
        raise ToolCatalogError(f"{path}: top level must map server names to tools/list results")

    tool_list_by_server_dict = {}
    schema_by_tool_dict = {}
    for server_name, result_dict in data_dict.items():
        tool_list = result_dict.get("tools") if isinstance(result_dict, dict) else None
        if not isinstance(tool_list, list):
            raise ToolCatalogError(f"{path}: server {server_name!r} needs a 'tools' list")
        for tool_dict in tool_list:
            name = tool_dict.get("name") if isinstance(tool_dict, dict) else None
            if not isinstance(name, str) or not isinstance(tool_dict.get("inputSchema"), dict):
                raise ToolCatalogError(f"{path}: server {server_name!r} has a tool without "
                                       "'name' or 'inputSchema'")
            schema_by_tool_dict[(server_name, name)] = tool_dict["inputSchema"]
        tool_list_by_server_dict[server_name] = tool_list
    return ToolCatalog(tool_list_by_server_dict, schema_by_tool_dict)
