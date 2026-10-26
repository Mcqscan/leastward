"""
Intention:
    Provide the MCP (Model Context Protocol) tool descriptions ad_studio
    works on, from a JSON file of servers, from an ad_gateway, or both. In
    the file, a server either has a URL, and its tools are listed live over
    MCP (directly, or through an ad_gateway endpoint with a catalog token
    studio signs itself), or carries its `tools/list` result inline, so the
    studio can also be developed and tested without any server. With a
    gateway, no file is needed: studio asks the gateway which servers it may
    see and lists their tools through it.

Implementation details:
    - sources, from the environment: `AD_STUDIO_TOOLS_FILE` (path) and
      `AD_STUDIO_GATEWAY_URL` (gateway base URL, e.g. `http://gw:8100`).
      Either or both; with neither, the sample file
      `backend/examples/mcp_tools.json`. So setting only the gateway URL
      opts out of any file. A server name found in both sources is an
      error.
    - file format: an object mapping each server name to one of
        `{"url": "<Streamable HTTP endpoint>", "bearer_token_env": "<VAR>"}`
        (`bearer_token_env` optional: the environment variable holding a
        static bearer token, so secrets stay out of the file),
        `{"url": "<ad_gateway endpoint>", "catalog": true}`, or
        `{"tools": [{"name", "description", "inputSchema"}]}`, the result
        that server's `tools/list` would return.
      The server name is the one grants and caveats use (`right(server,
      tool)`), so it must match what the enforcement side checks (for a
      gateway, its server name, the `<server>` of `/<server>/mcp`).
    - `"catalog": true`: each listing signs a fresh token with the root
      private key and root key id (`keys.py`), holding `catalog(server)` and
      expiring after `CATALOG_TOKEN_LIFETIME`. ad_gateway lists every tool
      of the server for it, but allows no call. Excludes `bearer_token_env`;
      needs both the private key and the key id, and the gateway must trust
      that key for the server.
    - gateway source: `GET <gateway>/servers` with a fresh token holding
      `catalog_index(true)` (same keys and lifetime) returns the servers the
      gateway trusts this key for; each becomes a catalog entry
      `{"url": "<gateway>/<server>/mcp", "catalog": true}`.
    - live servers are queried with the `mcp` SDK client (handshake, then
      `tools/list` following pagination cursors); the server list with the
      SDK's HTTP client. Tools are dumped back to the wire shape
      (`inputSchema`, ...), so all sources give the same in-memory shape.
    - `ToolCatalog` keeps the raw per-server tool lists and a
      `(server, tool) -> inputSchema` dict, the form the caveat compiler
      takes.
    - every `load_tool_catalog()` call re-reads the file and re-queries the
      gateway and servers; caching is up to the caller.
    - errors are `ValueError`s (bad data, not programming errors): a file
      with the wrong structure or an unset token variable raises
      `ToolCatalogError`, so does a catalog entry or gateway source without
      usable keys, or a server name in both sources; a gateway or server
      that cannot be queried, or answers garbage, raises `ToolServerError`
      (a `ToolCatalogError`), with a hint when it rejected the token (HTTP
      401/403), which the SDK's own error hides; invalid JSON in the file
      raises `json.JSONDecodeError`.

Usage tips:
    AD_STUDIO_TOOLS_FILE=examples/mcp_servers.json AD_STUDIO_MCP_TOKEN=<token> \\
        AD_STUDIO_PORT=8001 uv run ad-studio-backend

    # every server of a gateway, no file (keys and root_key_id in the config)
    AD_STUDIO_GATEWAY_URL=http://127.0.0.1:8100 \\
        uv run ad-studio-backend --config config.local.json

    # one server through a gateway, from the file:
    # {"orders": {"url": "http://<gateway>/orders/mcp", "catalog": true}}

    catalog = await load_tool_catalog()
    catalog.schema_by_tool_dict[("orders.b.com", "query_orders")]
"""

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

from biscuit_auth import BiscuitBuilder, Check
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from ad_studio_backend.keys import KeyConfigError, load_root_key_id, load_root_private_key

DEFAULT_TOOLS_FILE = Path(__file__).resolve().parents[2] / "examples" / "mcp_tools.json"
CATALOG_TOKEN_LIFETIME = timedelta(minutes=5)
_GATEWAY_AUTH_HINT = "check root_key_id and that the gateway trusts this key"


class ToolCatalogError(ValueError):
    """The tool sources do not have the expected structure."""


class ToolServerError(ToolCatalogError):
    """A gateway's servers or a live MCP server's tools could not be listed."""


@dataclass(frozen=True)
class ToolCatalog:
    """tool descriptions per server, plus schemas keyed by (server, tool)."""

    tool_list_by_server_dict: dict
    schema_by_tool_dict: dict


def get_tool_sources():
    """return (tools file path or None, gateway URL or None) from the environment."""
    tools_file = os.environ.get("AD_STUDIO_TOOLS_FILE")
    gateway_url = os.environ.get("AD_STUDIO_GATEWAY_URL")
    if not tools_file and not gateway_url:
        return DEFAULT_TOOLS_FILE, None
    return Path(tools_file) if tools_file else None, gateway_url or None


async def load_tool_catalog(path=None, gateway_url=None):
    """List the tools of a tools file and/or a gateway; return a ToolCatalog.

    Args:
        path (str | Path | None): Tools file.
        gateway_url (str | None): ad_gateway base URL.
        With neither, both come from the environment (`get_tool_sources`).
    """
    if path is None and gateway_url is None:
        path, gateway_url = get_tool_sources()

    # (where, server name, entry), where names the source in error messages
    entry_list = []
    if path is not None:
        entry_list.extend((str(path), server_name, entry_dict)
                          for server_name, entry_dict in _read_tools_file(Path(path)).items())
    if gateway_url is not None:
        gateway_url = gateway_url.rstrip("/")
        file_server_set = {server_name for _, server_name, _ in entry_list}
        for server_name in await _fetch_gateway_server_list(gateway_url):
            if server_name in file_server_set:
                raise ToolCatalogError(f"server {server_name!r} is both in {path} and on the "
                                       f"gateway at {gateway_url}")
            entry_list.append((gateway_url, server_name, {
                "url": f"{gateway_url}/{quote(server_name, safe='')}/mcp", "catalog": True,
            }))

    tool_list_by_server_dict = {}
    schema_by_tool_dict = {}
    for where, server_name, entry_dict in entry_list:
        if not isinstance(entry_dict, dict):
            raise ToolCatalogError(f"{where}: server {server_name!r} must be an object")
        if "url" in entry_dict:
            tool_list = await _fetch_tool_list(where, server_name, entry_dict)
        else:
            tool_list = entry_dict.get("tools")
            if not isinstance(tool_list, list):
                raise ToolCatalogError(f"{where}: server {server_name!r} needs a 'url' or "
                                       "a 'tools' list")
        for tool_dict in tool_list:
            name = tool_dict.get("name") if isinstance(tool_dict, dict) else None
            if not isinstance(name, str) or not isinstance(tool_dict.get("inputSchema"), dict):
                raise ToolCatalogError(f"{where}: server {server_name!r} has a tool without "
                                       "'name' or 'inputSchema'")
            schema_by_tool_dict[(server_name, name)] = tool_dict["inputSchema"]
        tool_list_by_server_dict[server_name] = tool_list
    return ToolCatalog(tool_list_by_server_dict, schema_by_tool_dict)


def _read_tools_file(path):
    """return the tools file's server entries by server name."""
    with path.open(encoding="utf-8") as tools_file:
        data_dict = json.load(tools_file)
    if not isinstance(data_dict, dict):
        raise ToolCatalogError(f"{path}: top level must map server names to server entries")
    return data_dict


async def _fetch_gateway_server_list(gateway_url):
    """return the names of the servers a gateway lists for this studio's key."""
    token = make_catalog_index_token(*_load_signing_keys(f"gateway at {gateway_url}"))
    where = f"gateway at {gateway_url}: cannot list servers"
    try:
        async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}
                                          ) as http_client:
            response = await http_client.get(f"{gateway_url}/servers")
    # broad on purpose: transport errors of the SDK's HTTP client
    except Exception as error:
        raise ToolServerError(f"{where}: {_describe_error(error)}") from error
    if response.status_code in (401, 403):
        raise ToolServerError(f"{where}: HTTP {response.status_code}: token rejected, "
                              f"{_GATEWAY_AUTH_HINT}")
    if response.status_code != 200:
        raise ToolServerError(f"{where}: HTTP {response.status_code}")
    try:
        server_list = response.json()["servers"]
    except (ValueError, KeyError, TypeError):
        server_list = None
    if not isinstance(server_list, list) or not all(isinstance(s, str) for s in server_list):
        raise ToolServerError(f"{where}: expected {{\"servers\": [<name>, ...]}}")
    return server_list


async def _fetch_tool_list(where, server_name, entry_dict):
    """list the tools of a live server, in the tools/list wire shape."""
    url = entry_dict["url"]
    if not isinstance(url, str):
        raise ToolCatalogError(f"{where}: server {server_name!r} needs a string 'url'")
    header_dict = {}
    token_env = entry_dict.get("bearer_token_env")
    is_catalog = entry_dict.get("catalog", False)
    if not isinstance(is_catalog, bool):
        raise ToolCatalogError(f"{where}: server {server_name!r}: 'catalog' must be a boolean")
    if is_catalog and token_env is not None:
        raise ToolCatalogError(f"{where}: server {server_name!r}: use either 'catalog' or "
                               "'bearer_token_env', not both")
    if is_catalog:
        token = make_catalog_token(server_name,
                                   *_load_signing_keys(f"server {server_name!r}: 'catalog'"))
        header_dict["Authorization"] = f"Bearer {token}"
        auth_hint = f"{_GATEWAY_AUTH_HINT} for the server"
    elif token_env is not None:
        token = os.environ.get(token_env)
        if not token:
            raise ToolCatalogError(f"server {server_name!r}: environment variable "
                                   f"{token_env} is not set")
        header_dict["Authorization"] = f"Bearer {token}"
        auth_hint = f"check {token_env}"
    else:
        auth_hint = "check bearer_token_env"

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
            message += f" (HTTP {auth_status_list[-1]}: token rejected, {auth_hint})"
        raise ToolServerError(message) from error
    return tool_list


def make_catalog_token(server_name, private_key, root_key_id, now=None):
    """Return a base64 token that lets ad_gateway list every tool of a server.

    Args:
        server_name (str): Gateway name of the server.
        private_key (PrivateKey): Root private key signing the token.
        root_key_id (int): Root key id, for the gateway to pick the key.
        now (datetime | None): Aware current time, for the expiry check.

    Returns:
        str: The token, holding `catalog(server_name)` and expiring after
            `CATALOG_TOKEN_LIFETIME`.
    """
    return _make_token("catalog({server})", {"server": server_name}, private_key, root_key_id,
                       now)


def make_catalog_index_token(private_key, root_key_id, now=None):
    """Return a base64 token that lets ad_gateway list its servers for this key.

    Args:
        private_key (PrivateKey): Root private key signing the token.
        root_key_id (int): Root key id, for the gateway to pick the key.
        now (datetime | None): Aware current time, for the expiry check.

    Returns:
        str: The token, holding `catalog_index(true)` and expiring after
            `CATALOG_TOKEN_LIFETIME`.
    """
    return _make_token("catalog_index(true)", None, private_key, root_key_id, now)


def _make_token(source, parameter_dict, private_key, root_key_id, now):
    """sign a short-lived token whose authority block holds source."""
    now = now if now is not None else datetime.now(tz=UTC)
    builder = BiscuitBuilder(source, parameter_dict)
    builder.add_check(Check("check if time($t), $t <= {expires_at}",
                            {"expires_at": now + CATALOG_TOKEN_LIFETIME}))
    builder.set_root_key_id(root_key_id)
    return builder.build(private_key).to_base64()


def _load_signing_keys(where):
    """return (root private key, root key id), or raise ToolCatalogError."""
    try:
        private_key = load_root_private_key()
        root_key_id = load_root_key_id()
    except KeyConfigError as error:
        raise ToolCatalogError(f"{where}: {error}") from None
    if private_key is None or root_key_id is None:
        raise ToolCatalogError(f"{where}: needs the root private key and root_key_id "
                               "(see keys.py)")
    return private_key, root_key_id


def _describe_error(error):
    """join the messages of the leaf exceptions of a (nested) exception group."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_describe_error(sub_error) for sub_error in error.exceptions)
    return str(error) or type(error).__name__
