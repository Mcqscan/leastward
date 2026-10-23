"""
Intention:
    Shared pytest fixtures for the ad_studio API tests: the sample tools
    file's catalog and a `TestClient` serving it.

Implementation details:
    - the sample file (`examples/mcp_tools.json`) has inline tools only, so
      loading it needs no MCP server; it is loaded once per session.
    - both catalog dependencies (cached and fresh) are overridden, so
      `AD_STUDIO_TOOLS_FILE` in the environment cannot change test results.

Usage tips:
    def test_x(client, sample_catalog): ...
"""

import asyncio

import pytest
from fastapi.testclient import TestClient

from ad_studio_backend.app import app, get_fresh_tool_catalog, get_tool_catalog
from ad_studio_backend.tool_catalog import DEFAULT_TOOLS_FILE, load_tool_catalog


@pytest.fixture(scope="session")
def sample_catalog():
    return asyncio.run(load_tool_catalog(DEFAULT_TOOLS_FILE))


@pytest.fixture
def client(sample_catalog):
    async def get_sample_catalog():
        return sample_catalog

    app.dependency_overrides[get_tool_catalog] = get_sample_catalog
    app.dependency_overrides[get_fresh_tool_catalog] = get_sample_catalog
    yield TestClient(app)
    app.dependency_overrides.clear()
