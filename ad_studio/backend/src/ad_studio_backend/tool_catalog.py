"""
Intention:
    Provide the MCP (Model Context Protocol) tool descriptions ad_studio
    works on, from a JSON file of servers. A server either has a URL, and its
    tools are listed live over MCP, or carries its `tools/list` result inline,
    so the studio can also be developed and tested without any server.

Implementation details:
    - file format: an object mapping each server name to one of
        `{"url": "<Streamable HTTP endpoint>", "bearer_token_env": "<VAR>"}`
        (`bearer_token_env` optional: the environment variable holding a
        static bearer token, so secrets stay out of the file), or
        `{"tools": [{"name", "description", "inputSchema"}]}`, the result
        that server's `tools/list` would return.
      The server name is the one grants and caveats use (`right(server,
      tool)`), so it must match what the enforcement side checks.
    - live servers are queried with the `mcp` SDK client (handshake, then
      `tools/list` following pagination cursors). Tools are dumped back to
      the wire shape (`inputSchema`, ...), so both sources give the same
      in-memory shape.
    - `ToolCatalog` keeps the raw per-server tool lists and a
      `(server, tool) -> inputSchema` dict, the form the caveat compiler
      takes.
    - path from `AD_STUDIO_TOOLS_FILE`, default `backend/examples/
      mcp_tools.json`. Every `load_tool_catalog()` call re-reads the file and
      re-queries the servers; caching is up to the caller.
    - errors are `ValueError`s (bad data, not programming errors): a file
      with the wrong structure or an unset token variable raises
      `ToolCatalogError`; a server whose tools cannot be listed raises
      `ToolServerError` (a `ToolCatalogError`), with a hint when the server
      rejected the token (HTTP 401/403), which the SDK's own error hides;
      invalid JSON raises `json.JSONDecodeError`.

Usage tips:
    AD_STUDIO_TOOLS_FILE=examples/mcp_servers.json AD_STUDIO_MCP_TOKEN=<token> \\
        AD_STUDIO_PORT=8001 uv run ad-studio-backend

    catalog = await load_tool_catalog()
    catalog.schema_by_tool_dict[("orders.b.com", "query_orders")]
"""

import json
import os
from dataclasses import dataclass
from pathlib import Path

from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

DEFAULT_TOOLS_FILE = Path(__file__).resolve().parents[2] / "examples" / "mcp_tools.json"


class ToolCatalogError(ValueError):
    """The tools file does not have the expected structure."""


class ToolServerError(ToolCatalogError):
    """A live MCP server's tools could not be listed."""


@dataclass(frozen=True)
class ToolCatalog:
    """tool descriptions per server, plus schemas keyed by (server, tool)."""

    tool_list_by_server_dict: dict
    schema_by_tool_dict: dict


def get_tools_file_path():
    """return the tools file path from the environment or the default."""
    return Path(os.environ.get("AD_STUDIO_TOOLS_FILE", DEFAULT_TOOLS_FILE))


async def load_tool_catalog(path=None):
    """read and validate a tools file, listing live servers; return a ToolCatalog."""
    path = Path(path) if path is not None else get_tools_file_path()
    with path.open(encoding="utf-8") as tools_file:
        data_dict = json.load(tools_file)
    if not isinstance(data_dict, dict):
        raise ToolCatalogError(f"{path}: top level must map server names to server entries")

    tool_list_by_server_dict = {}
    schema_by_tool_dict = {}
    for server_name, entry_dict in data_dict.items():
        if not isinstance(entry_dict, dict):
            raise ToolCatalogError(f"{path}: server {server_name!r} must be an object")
        if "url" in entry_dict:
            tool_list = await _fetch_tool_list(path, server_name, entry_dict)
        else:
            tool_list = entry_dict.get("tools")
            if not isinstance(tool_list, list):
                raise ToolCatalogError(f"{path}: server {server_name!r} needs a 'url' or "
                                       "a 'tools' list")
        for tool_dict in tool_list:
            name = tool_dict.get("name") if isinstance(tool_dict, dict) else None
            if not isinstance(name, str) or not isinstance(tool_dict.get("inputSchema"), dict):
                raise ToolCatalogError(f"{path}: server {server_name!r} has a tool without "
                                       "'name' or 'inputSchema'")
            schema_by_tool_dict[(server_name, name)] = tool_dict["inputSchema"]
        tool_list_by_server_dict[server_name] = tool_list
    return ToolCatalog(tool_list_by_server_dict, schema_by_tool_dict)


async def _fetch_tool_list(path, server_name, entry_dict):
    """list the tools of a live server, in the tools/list wire shape."""
    url = entry_dict["url"]
    if not isinstance(url, str):
        raise ToolCatalogError(f"{path}: server {server_name!r} needs a string 'url'")
    header_dict = {}
    token_env = entry_dict.get("bearer_token_env")
    if token_env is not None:
        token = os.environ.get(token_env)
        if not token:
            raise ToolCatalogError(f"server {server_name!r}: environment variable "
                                   f"{token_env} is not set")
        header_dict["Authorization"] = f"Bearer {token}"

    # the SDK reports an HTTP 401 as a generic error, so record it here
    auth_status_list = []

    async def record_auth_status(response):
        if response.status_code in (401, 403):
            auth_status_list.append(response.status_code)

    tool_list = []
    try:
        async with create_mcp_http_client(headers=header_dict) as http_client:
            http_client.event_hooks["response"].append(record_auth_status)
            async with Client(streamable_http_client(url, http_client=http_client)) as client:
                cursor = None
                while True:
                    result = await client.list_tools(cursor=cursor)
                    tool_list.extend(tool.model_dump(by_alias=True, exclude_none=True,
                                                     mode="json")
                                     for tool in result.tools)
                    cursor = result.next_cursor
                    if cursor is None:
                        break
    # broad on purpose: the SDK raises transport, protocol and HTTP errors,
    # wrapped in (nested) exception groups by its task groups
    except Exception as error:
        message = f"server {server_name!r} at {url}: cannot list tools: {_describe_error(error)}"
        if auth_status_list:
            message += (f" (HTTP {auth_status_list[-1]}: token rejected, check "
                        f"{token_env or 'bearer_token_env'})")
        raise ToolServerError(message) from error
    return tool_list


def _describe_error(error):
    """join the messages of the leaf exceptions of a (nested) exception group."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_describe_error(sub_error) for sub_error in error.exceptions)
    return str(error) or type(error).__name__
