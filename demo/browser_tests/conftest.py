"""
Intention:
    Fixtures of the browser tests of the Leastward demo: stop the run at
    once, with the command to start it, when the demo is not running.

Implementation details:
    - one request to the issuer's authorization server metadata, once per
      session; any failure ends the run with `pytest.exit` (exit code 1),
      so a forgotten demo is not reported as one error per test.
    - the browser (`page`) comes from pytest-playwright: a fresh context
      per test, so every test signs in at Keycloak anew.

Usage tips:
    # from this folder, with the demo running
    uv run pytest                      # Studio and MCP SDK client tests
    uv run pytest -m live              # Claude Code test (real model)
"""

import httpx2
import pytest
from demo_flow import HTTP_TIMEOUT_SECONDS, ISSUER_URL


@pytest.fixture(scope="session", autouse=True)
def demo_running():
    """Exit the session unless the demo's issuer answers."""
    url = f"{ISSUER_URL}/.well-known/oauth-authorization-server"
    try:
        httpx2.get(url, timeout=HTTP_TIMEOUT_SECONDS).raise_for_status()
    except httpx2.HTTPError as error:
        pytest.exit(f"the demo is not running ({url}: {error}); start it from the repository "
                    "root: docker compose -f demo/compose.yaml up --build -d", returncode=1)
