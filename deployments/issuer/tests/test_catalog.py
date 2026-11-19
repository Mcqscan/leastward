"""
Intention:
    Tests for the catalog's tools file source, its cache of gateway answers,
    and the internal catalog tokens: server and tool lists from the file,
    unknown servers, malformed entries, gateway answers kept for
    `cache_seconds` (failures not kept), resource servers read at their own
    URL (cached too), a server name in two sources, and the content of
    `catalog(server)` / `catalog_index(true)` tokens (active key, root key
    id, short expiry).

Implementation details:
    - reads through the gateway are tested end to end, with a live gateway,
      in `tests/test_end_to_end.py`. The cache tests replace the gateway
      queries of a catalog instance with counting stubs and its clock with
      a settable one.
    - async methods run with `anyio.run`.

Usage tips:
    uv run pytest tests/test_catalog.py -v
"""

import json
from datetime import UTC, datetime

import anyio
import pytest
from agentdiet import compression
from agentdiet_issuer.catalog import (
    Catalog,
    CatalogError,
    CatalogServerError,
    get_schema_by_tool_dict,
    make_catalog_index_token,
    make_catalog_token,
)
from agentdiet_issuer.config_loader import load_config
from conftest import SCHEMA_BY_TOOL_DICT, verify


@pytest.fixture
def config(config_dict, write_config):
    return load_config(write_config(config_dict))


def make_catalog(config):
    return Catalog(config.gateway.url, config.tools_file, config.get_active_signing_key())


def test_tools_file_source(config):
    catalog = make_catalog(config)
    assert anyio.run(catalog.get_server_name_list) == ["orders"]
    tool_list = anyio.run(catalog.get_tool_list, "orders")
    assert [tool_dict["name"] for tool_dict in tool_list] == ["query_orders", "refund_order"]
    assert get_schema_by_tool_dict("orders", tool_list) == SCHEMA_BY_TOOL_DICT


def test_unknown_server_is_none(config):
    assert anyio.run(make_catalog(config).get_tool_list, "billing") is None


@pytest.mark.parametrize("data", [
    {"orders": {"url": "http://127.0.0.1:9000/mcp"}},
    {"orders": {"tools": [{"name": "query_orders"}]}},
])
def test_malformed_tools_file(config, data):
    config.tools_file.write_text(json.dumps(data))
    with pytest.raises(CatalogError):
        anyio.run(make_catalog(config).get_tool_list, "orders")


def make_counting_gateway_catalog(config, clock):
    """Return a gateway-only catalog whose gateway answers count their calls."""
    catalog = Catalog("http://gateway.invalid", None, config.get_active_signing_key(),
                      cache_seconds=60, clock=clock)
    call_list = []

    async def fetch_server_list():
        call_list.append("servers")
        return ["orders"]

    async def fetch_tool_list(server_name, url, auth_hint):
        call_list.append(server_name)
        return [{"name": "query_orders", "inputSchema": {"type": "object"}}]

    catalog._fetch_gateway_server_list = fetch_server_list
    catalog._fetch_tool_list = fetch_tool_list
    return catalog, call_list


def test_gateway_answers_are_cached(config):
    now = [0.0]
    catalog, call_list = make_counting_gateway_catalog(config, lambda: now[0])
    for _ in range(3):
        assert anyio.run(catalog.get_tool_list, "orders")[0]["name"] == "query_orders"
        assert anyio.run(catalog.get_tool_list, "billing") is None
    assert call_list == ["servers", "orders"]
    now[0] = 61.0
    anyio.run(catalog.get_tool_list, "orders")
    assert call_list == ["servers", "orders", "servers", "orders"]


def test_gateway_failures_are_not_cached(config):
    catalog, call_list = make_counting_gateway_catalog(config, lambda: 0.0)

    async def fail(server_name, url, auth_hint):
        call_list.append(server_name)
        raise CatalogServerError("down")

    catalog._fetch_tool_list = fail
    for _ in range(2):
        with pytest.raises(CatalogServerError):
            anyio.run(catalog.get_tool_list, "orders")
    assert call_list == ["servers", "orders", "orders"]


def test_resource_server_source(config):
    catalog = Catalog("http://gateway.invalid", None, config.get_active_signing_key(),
                      cache_seconds=60, resource_server_url_by_name_dict={
                          "notes": "http://notes.invalid/mcp"})
    fetch_list = []

    async def fetch_server_list():
        return ["orders"]

    async def fetch_tool_list(server_name, url, auth_hint):
        fetch_list.append((server_name, url))
        return [{"name": "list_notes", "inputSchema": {"type": "object"}}]

    catalog._fetch_gateway_server_list = fetch_server_list
    catalog._fetch_tool_list = fetch_tool_list
    assert anyio.run(catalog.get_server_name_list) == ["notes", "orders"]
    for _ in range(2):
        assert anyio.run(catalog.get_tool_list, "notes")[0]["name"] == "list_notes"
    anyio.run(catalog.get_tool_list, "orders")
    assert fetch_list == [("notes", "http://notes.invalid/mcp"),
                          ("orders", "http://gateway.invalid/orders/mcp")]


def test_server_in_two_sources_is_an_error(config):
    catalog = Catalog("http://gateway.invalid", config.tools_file,
                      config.get_active_signing_key(),
                      resource_server_url_by_name_dict={"notes": "http://notes.invalid/mcp"})

    async def fetch_server_list():
        return ["notes"]

    catalog._fetch_gateway_server_list = fetch_server_list
    with pytest.raises(CatalogError, match="'notes'"):
        anyio.run(catalog.get_server_name_list)

    catalog.resource_server_url_by_name_dict = {"orders": "http://orders.invalid/mcp"}
    with pytest.raises(CatalogError, match="'orders'"):
        anyio.run(catalog.get_server_name_list)


def test_catalog_tokens(config, signing_key_pair):
    signing_key = config.get_active_signing_key()
    now = datetime.now(tz=UTC)
    for token_b64, fact in ((make_catalog_token("orders", signing_key, now),
                             'catalog("orders")'),
                            (make_catalog_index_token(signing_key, now), "catalog_index(true)")):
        assert token_b64.startswith(compression.PREFIX)
        token, root_key_id = verify(token_b64, signing_key_pair)
        assert root_key_id == 1
        source = token.block_source(0)
        assert fact in source
        assert "check if time($t), $t <= " in source
        assert "right(" not in source
