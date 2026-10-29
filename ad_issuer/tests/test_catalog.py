"""
Intention:
    Tests for the catalog's tools file source and for the internal catalog
    tokens: server and tool lists from the file, unknown servers, malformed
    entries, and the content of `catalog(server)` / `catalog_index(true)`
    tokens (active key, root key id, short expiry).

Implementation details:
    - reads through the gateway are tested end to end, with a live gateway,
      in a later step of the issuer shift plan.
    - async methods run with `anyio.run`.

Usage tips:
    uv run pytest tests/test_catalog.py -v
"""

import json
from datetime import UTC, datetime

import anyio
import pytest
from conftest import SCHEMA_BY_TOOL_DICT, verify

from agentdiet_issuer.catalog import (
    Catalog,
    CatalogError,
    get_schema_by_tool_dict,
    make_catalog_index_token,
    make_catalog_token,
)
from agentdiet_issuer.config_loader import load_config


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


def test_catalog_tokens(config, signing_key_pair):
    signing_key = config.get_active_signing_key()
    now = datetime.now(tz=UTC)
    for token_b64, fact in ((make_catalog_token("orders", signing_key, now),
                             'catalog("orders")'),
                            (make_catalog_index_token(signing_key, now), "catalog_index(true)")):
        token, root_key_id = verify(token_b64, signing_key_pair)
        assert root_key_id == 1
        source = token.block_source(0)
        assert fact in source
        assert "check if time($t), $t <= " in source
        assert "right(" not in source
