"""
Intention:
    Provide the MCP (Model Context Protocol) tool descriptions of the servers
    the issuer grants: read through the gateway, or from embedded servers
    directly, with short-lived catalog tokens the issuer signs and never
    hands out, or, for development and tests, from a file of inline
    `tools/list` results.

Implementation details:
    - moved from Studio's `tool_catalog.py`, without the
      `bearer_token_env` and plain-URL sources: the issuer holds no
      credential able to call tools, and reads servers only through the
      gateway.
    - gateway source (`gateway_url`, the gateway's internal base URL):
      `GET <gateway>/servers` with a fresh `catalog_index(true)` token gives
      the servers the gateway trusts the issuer for; `tools/list` on
      `<gateway>/<server>/mcp` with a fresh `catalog(server)` token gives
      every tool of a server (the gateway allows no call with it). Both
      tokens are signed with the active signing key (`make_catalog_token`,
      `make_catalog_index_token`). The gateway must list the issuer with
      `"catalog": true` and the servers.
    - resource server source (`resource_server_url_by_name_dict`, embedded
      servers with a `url`): `tools/list` on that URL with a fresh
      `catalog(server)` token, as through the gateway. The server must
      trust the issuer with catalog access (`TrustedIssuer(...,
      catalog=True)`).
    - tools file source: an object mapping each server name to
      `{"tools": [{"name", "description", "inputSchema"}, ...]}`, the result
      that server's `tools/list` would return.
    - every call re-reads the file. Gateway answers (the server list, each
      server's tools) are kept `cache_seconds` (0: not kept; the issuer
      uses `GATEWAY_CACHE_SECONDS`), so unauthenticated `/authorize`
      requests cannot make the issuer query the gateway at their own rate.
      Tool lists are kept only for configured resource servers and servers
      the gateway lists, so the cache stays as small as the configuration
      and the gateway. Resource server answers are kept the same way.

Usage tips:
    catalog = Catalog(config.gateway.url, config.tools_file,
                      config.get_active_signing_key(),
                      cache_seconds=GATEWAY_CACHE_SECONDS,
                      resource_server_url_by_name_dict={"notes": "http://10.0.0.5:8300/mcp"})
    await catalog.get_server_name_list()     # ["orders", ...]
    tool_list = await catalog.get_tool_list("orders")   # None if unknown
    get_schema_by_tool_dict("orders", tool_list)
"""

import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from leastward import compression
from leastward.audit import audit
from leastward.biscuit import BiscuitBuilder, Check
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

CATALOG_TOKEN_LIFETIME = timedelta(minutes=5)
GATEWAY_CACHE_SECONDS = 60
_GATEWAY_AUTH_HINT = ("check that the gateway lists this issuer's key with \"catalog\": true "
                      "and the server")
_RESOURCE_SERVER_AUTH_HINT = ("check that the server trusts this issuer's key, with catalog "
                              "access")


class CatalogError(ValueError):
    """The tool sources do not have the expected structure (a `ValueError`)."""


class CatalogServerError(CatalogError):
    """The gateway's servers or a server's tools could not be listed.

    Raised for a server that cannot be queried, or answers garbage, with a
    hint when it rejected the token (HTTP 401/403), which the SDK's own
    error hides.
    """


class Catalog:
    """Tool descriptions of the servers, from the gateway, the servers and/or a file."""

    def __init__(self, gateway_url, tools_file, signing_key, cache_seconds=0,
                 clock=time.monotonic, resource_server_url_by_name_dict=None, emitter=None):
        """Configure the sources.

        Args:
            gateway_url (str | None): Gateway base URL to read through.
            tools_file (Path | None): File of inline tools/list results.
            signing_key (SigningKey): Key signing the catalog tokens.
            cache_seconds (float): How long server answers are kept; 0
                queries the servers on every call.
            clock (Callable[[], float]): Monotonic seconds, replaceable in
                tests.
            resource_server_url_by_name_dict (dict[str, str] | None): MCP
                endpoints of embedded servers to read tools from, by server
                name.
            emitter (audit.Emitter | None): Emitter of the `token_issued`
                events of catalog tokens; None emits none.
        """
        self.gateway_url = gateway_url
        self.resource_server_url_by_name_dict = resource_server_url_by_name_dict or {}
        self.tools_file = tools_file
        self.signing_key = signing_key
        self.emitter = emitter
        self.cache_seconds = cache_seconds
        self.clock = clock
        self._entry_by_key_dict = {}

    async def get_server_name_list(self):
        """Return the server names of every source: file, resource servers, gateway.

        Raises:
            CatalogError: A server name is found in two sources, or the
                tools file is malformed.
            CatalogServerError: The gateway cannot list its servers.
            json.JSONDecodeError: The tools file is not valid JSON.
            OSError: The tools file cannot be read.
        """
        file_server_list = list(self._read_tools_file()) if self.tools_file else []
        server_list = list(file_server_list)
        for server_name in self.resource_server_url_by_name_dict:
            if server_name in file_server_list:
                raise CatalogError(f"server {server_name!r} is both in {self.tools_file} and "
                                   "a resource server with a url")
            server_list.append(server_name)
        if self.gateway_url is None:
            return server_list

        gateway_server_list = await self._get_cached("servers", self._fetch_gateway_server_list)
        for server_name in gateway_server_list:
            if server_name in server_list:
                raise CatalogError(f"server {server_name!r} is on the gateway at "
                                   f"{self.gateway_url} and in another source")
        return server_list + gateway_server_list

    async def get_tool_list(self, server_name):
        """Return the tools of one server in the tools/list wire shape.

        Looks in the tools file, then the resource servers, then the
        gateway; every call re-reads the file.

        Returns:
            list[dict] | None: The tools, or None if no source has the
            server.

        Raises:
            CatalogError: The tools file or the tool list is malformed.
            CatalogServerError: The server cannot be queried.
            json.JSONDecodeError: The tools file is not valid JSON.
            OSError: The tools file cannot be read.
        """
        if self.tools_file is not None:
            entry_by_server_dict = self._read_tools_file()
            if server_name in entry_by_server_dict:
                return _get_inline_tool_list(str(self.tools_file), server_name,
                                             entry_by_server_dict[server_name])
        url = self.resource_server_url_by_name_dict.get(server_name)
        if url is not None:
            return await self._get_cached(("tools", server_name), lambda: self._fetch_tool_list(
                server_name, url, _RESOURCE_SERVER_AUTH_HINT))
        if self.gateway_url is None:
            return None
        if server_name not in await self._get_cached("servers",
                                                     self._fetch_gateway_server_list):
            return None
        url = f"{self.gateway_url}/{quote(server_name, safe='')}/mcp"
        return await self._get_cached(("tools", server_name), lambda: self._fetch_tool_list(
            server_name, url, _GATEWAY_AUTH_HINT))

    async def _get_cached(self, key, fetch):
        """Return the kept answer for key, or fetch and keep a new one.

        Failures are not kept. Concurrent misses may query a server more
        than once.
        """
        entry = self._entry_by_key_dict.get(key)
        if entry is not None and self.clock() - entry[0] < self.cache_seconds:
            return entry[1]
        value = await fetch()
        if self.cache_seconds > 0:
            self._entry_by_key_dict[key] = (self.clock(), value)
        return value

    def _read_tools_file(self):
        """Return the tools file's server entries by server name."""
        with self.tools_file.open(encoding="utf-8") as tools_file:
            data_dict = json.load(tools_file)
        if not isinstance(data_dict, dict):
            raise CatalogError(f"{self.tools_file}: top level must map server names to "
                               "server entries")
        return data_dict

    async def _fetch_gateway_server_list(self):
        """Return the names of the servers the gateway lists for this issuer.

        `GET <gateway>/servers` with the SDK's HTTP client and a fresh
        catalog index token.
        """
        token = make_catalog_index_token(self.signing_key, emitter=self.emitter)
        where = f"gateway at {self.gateway_url}: cannot list servers"
        try:
            async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}
                                              ) as http_client:
                response = await http_client.get(f"{self.gateway_url}/servers")
        # broad on purpose: transport errors of the SDK's HTTP client
        except Exception as error:
            raise CatalogServerError(f"{where}: {_describe_error(error)}") from error
        if response.status_code in (401, 403):
            raise CatalogServerError(f"{where}: HTTP {response.status_code}: token rejected, "
                                     f"{_GATEWAY_AUTH_HINT}")
        if response.status_code != 200:
            raise CatalogServerError(f"{where}: HTTP {response.status_code}")
        try:
            server_list = response.json()["servers"]
        except (ValueError, KeyError, TypeError):
            server_list = None
        if not isinstance(server_list, list) or not all(isinstance(s, str)
                                                        for s in server_list):
            raise CatalogServerError(f"{where}: expected {{\"servers\": [<name>, ...]}}")
        return server_list

    async def _fetch_tool_list(self, server_name, url, auth_hint):
        """List every tool of a server at url with a catalog token.

        Uses the `mcp` SDK client (`tools/list` following pagination
        cursors). Tools are dumped back to the wire shape (`inputSchema`,
        ...), so live servers and the tools file give the same shape.
        """
        token = make_catalog_token(server_name, self.signing_key, emitter=self.emitter)

        # the SDK reports an HTTP 401 as a generic error, so record it here
        auth_status_list = []

        async def record_auth_status(response):
            if response.status_code in (401, 403):
                auth_status_list.append(response.status_code)

        tool_list = []
        try:
            async with create_mcp_http_client(headers={"Authorization": f"Bearer {token}"}
                                              ) as http_client:
                http_client.event_hooks["response"].append(record_auth_status)
                async with Client(streamable_http_client(url, http_client=http_client)
                                  ) as client:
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
            message = (f"server {server_name!r} at {url}: cannot list tools: "
                       f"{_describe_error(error)}")
            if auth_status_list:
                message += f" (HTTP {auth_status_list[-1]}: token rejected, {auth_hint})"
            raise CatalogServerError(message) from error
        _check_tool_list(url, server_name, tool_list)
        return tool_list


def get_schema_by_tool_dict(server_name, tool_list):
    """Return `{(server_name, tool): inputSchema}`, the caveat compiler's form."""
    return {(server_name, tool_dict["name"]): tool_dict["inputSchema"]
            for tool_dict in tool_list}


def make_catalog_token(server_name, signing_key, now=None, emitter=None):
    """Return a compressed token that lets the holder list every tool of a server.

    Args:
        server_name (str): Name of the server (gateway or embedded).
        signing_key (SigningKey): Key signing the token.
        now (datetime | None): Aware current time, for the expiry check.
        emitter (audit.Emitter | None): Emitter of its `token_issued` event;
            None emits none.

    Returns:
        str: The token, holding `catalog(server_name)` and expiring after
        `CATALOG_TOKEN_LIFETIME`.

    Raises:
        CatalogServerError: The fail-closed audit sink failed.
    """
    return _make_token("catalog({server})", {"server": server_name}, signing_key, now,
                       emitter, server_name)


def make_catalog_index_token(signing_key, now=None, emitter=None):
    """Return a compressed token that lets the gateway list its servers for this key.

    Args:
        signing_key (SigningKey): Key signing the token.
        now (datetime | None): Aware current time, for the expiry check.
        emitter (audit.Emitter | None): Emitter of its `token_issued` event;
            None emits none.

    Returns:
        str: The token, holding `catalog_index(true)` and expiring after
        `CATALOG_TOKEN_LIFETIME`.

    Raises:
        CatalogServerError: The fail-closed audit sink failed.
    """
    return _make_token("catalog_index(true)", None, signing_key, now, emitter)


def _make_token(source, parameter_dict, signing_key, now, emitter, server_name=None):
    """Sign a short-lived token whose authority block holds source, and emit its event.

    The token is signed with signing_key, carries its root key id and
    expires after `CATALOG_TOKEN_LIFETIME`. Its `token_issued` audit event
    (`catalog` or `catalog_index` true) is emitted when there is an emitter.
    `server_name` is the server of a catalog token; None for the index token.
    """
    now = now if now is not None else datetime.now(tz=UTC)
    expires_at = now + CATALOG_TOKEN_LIFETIME
    builder = BiscuitBuilder(source, parameter_dict)
    builder.add_check(Check("check if time($t), $t <= {expires_at}",
                            {"expires_at": expires_at}))
    builder.set_root_key_id(signing_key.root_key_id)
    token = builder.build(signing_key.private_key)
    if emitter is not None:
        try:
            emitter.token_issued(token, signing_key.root_key_id, None, server_name, None, [],
                                 [], expires_at, catalog=server_name is not None,
                                 catalog_index=server_name is None)
        except audit.AuditError as error:
            raise CatalogServerError(f"catalog token not issued: {error}") from None
    return compression.compress_token(token)


def _get_inline_tool_list(where, server_name, entry_dict):
    """Return the inline tools of a tools file entry."""
    if not isinstance(entry_dict, dict) or not isinstance(entry_dict.get("tools"), list):
        raise CatalogError(f"{where}: server {server_name!r} needs a 'tools' list")
    tool_list = entry_dict["tools"]
    _check_tool_list(where, server_name, tool_list)
    return tool_list


def _check_tool_list(where, server_name, tool_list):
    """Raise unless every tool has a string name and an inputSchema object."""
    for tool_dict in tool_list:
        name = tool_dict.get("name") if isinstance(tool_dict, dict) else None
        if not isinstance(name, str) or not isinstance(tool_dict.get("inputSchema"), dict):
            raise CatalogError(f"{where}: server {server_name!r} has a tool without 'name' "
                               "or 'inputSchema'")


def _describe_error(error):
    """Join the messages of the leaf exceptions of a (nested) exception group."""
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_describe_error(sub_error) for sub_error in error.exceptions)
    return str(error) or type(error).__name__
