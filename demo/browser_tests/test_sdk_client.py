"""
Intention:
    Check that a standard MCP (Model Context Protocol) client, the official
    Python SDK's, finds and runs the authorization by itself against each
    demo server, the way MCP Inspector or Claude Code do: 401 with
    `resource_metadata`, protected resource and authorization server
    metadata, PKCE (Proof Key for Code Exchange) S256 with `resource`,
    sign-in and consent in the browser, token, then the listing showing
    the user's constraint, and calls allowed and refused by what the user
    chose.

Implementation details:
    - the client is the SDK's `Client` over Streamable HTTP, with
      `OAuthClientProvider` as the HTTP client's auth; the pre-registered
      `demo-cli` is given through the token storage (the issuer has no
      dynamic client registration).
    - the SDK flow runs in a worker thread (its own event loop), the browser
      in the test's thread (pytest-playwright's sync `page`). They meet in
      two queues: the SDK's redirect handler hands over the authorization
      URL, its callback handler waits for the redirect the browser caught.
      If the browser part fails, `None` is handed over so the SDK side
      stops instead of waiting for its timeout.
    - the user approves `notes_list` with `limit` at most 5 and `notes_get`
      on the consent page, as in `demo/scripts/smoke_test.py`.

Usage tips:
    uv run pytest test_sdk_client.py -v
"""

import asyncio
import queue
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit

import anyio
import pytest
from demo_flow import (
    CLIENT_ID,
    REDIRECT_URI,
    SERVER_NAME_LIST,
    ConsentPage,
    catch_redirects,
    get_resource_uri,
    sign_in,
)
from mcp import Client
from mcp.client.auth import OAuthClientProvider, OAuthFlowError
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata

HANDOVER_TIMEOUT_SECONDS = 120


class MemoryTokenStorage:
    """SDK `TokenStorage` in memory, holding the pre-registered client."""

    def __init__(self, client_info):
        self.client_info = client_info
        self.tokens = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client_info

    async def set_client_info(self, client_info):
        self.client_info = client_info


async def run_client(resource_uri, url_queue, redirect_queue):
    """Connect with the SDK client, authorizing on the way; return what it saw."""
    client_metadata = OAuthClientMetadata(redirect_uris=[REDIRECT_URI],
                                          token_endpoint_auth_method="none",
                                          grant_types=["authorization_code"],
                                          response_types=["code"],
                                          client_name="Leastward browser tests")
    client_info = OAuthClientInformationFull(client_id=CLIENT_ID,
                                             **client_metadata.model_dump())

    async def redirect_handler(authorization_url):
        url_queue.put(authorization_url)

    async def callback_handler():
        redirect_url = await anyio.to_thread.run_sync(redirect_queue.get, True,
                                                      HANDOVER_TIMEOUT_SECONDS)
        if redirect_url is None:
            raise OAuthFlowError("the browser part of the test failed")
        param_dict = {key: value_list[0] for key, value_list
                      in parse_qs(urlsplit(redirect_url).query).items()}
        return AuthorizationCodeResult(code=param_dict.get("code", ""),
                                       state=param_dict.get("state"),
                                       iss=param_dict.get("iss"))

    provider = OAuthClientProvider(server_url=resource_uri, client_metadata=client_metadata,
                                   storage=MemoryTokenStorage(client_info),
                                   redirect_handler=redirect_handler,
                                   callback_handler=callback_handler)
    http_client = create_mcp_http_client(auth=provider)
    async with http_client, Client(streamable_http_client(resource_uri,
                                                          http_client=http_client)) as client:
        tool_list = (await client.list_tools()).tools
        allowed = await client.call_tool("notes_list", {"limit": 3})
        refused = await client.call_tool("notes_list", {"limit": 9})

    return tool_list, allowed, refused


def wait_for_authorization_url(url_queue, future):
    """Return the URL the client hands over; raise the client's error if it stops first."""
    for _ in range(HANDOVER_TIMEOUT_SECONDS):
        try:
            return url_queue.get(timeout=1)
        except queue.Empty:
            if future.done():
                future.result()
                raise AssertionError("the client finished without asking for authorization")

    raise AssertionError("the client did not ask for authorization in time")


@pytest.mark.parametrize("server_name", SERVER_NAME_LIST)
def test_sdk_client_authorizes_and_calls(page, server_name):
    resource_uri = get_resource_uri(server_name)
    url_queue = queue.Queue()
    redirect_queue = queue.Queue()

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(asyncio.run,
                                 run_client(resource_uri, url_queue, redirect_queue))
        redirect_url = None
        try:
            authorization_url = wait_for_authorization_url(url_queue, future)
            param_dict = {key: value_list[0] for key, value_list
                          in parse_qs(urlsplit(authorization_url).query).items()}
            assert param_dict["client_id"] == CLIENT_ID
            assert param_dict["resource"] == resource_uri
            assert param_dict["code_challenge_method"] == "S256"

            captured_list = catch_redirects(page)
            page.goto(authorization_url)
            sign_in(page, "alice")
            consent = ConsentPage(page)
            consent.allow("notes_list")
            consent.add_constraint("notes_list", "limit (integer)", "at_most", max_text="5")
            consent.allow("notes_get")
            consent.approve()
            page.wait_for_url(f"{REDIRECT_URI}*")
            redirect_url = captured_list[0]
        finally:
            redirect_queue.put(redirect_url)

        tool_list, allowed, refused = future.result(timeout=HANDOVER_TIMEOUT_SECONDS)

    assert sorted(tool.name for tool in tool_list) == ["notes_get", "notes_list"]
    list_tool = next(tool for tool in tool_list if tool.name == "notes_list")
    assert "- `limit`: at most 5 (required)" in list_tool.description
    assert list_tool.input_schema["properties"]["limit"]["maximum"] == 5
    assert "limit" in list_tool.input_schema["required"]
    assert not allowed.is_error
    # the listed maximum does not stop the client: the token refuses the call
    assert refused.is_error
