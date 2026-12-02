"""
Intention:
    Tests of the holder helpers (`leastward.holder`) that run without a
    server or an issuer: the server a root token is for, the token storage
    of the login, and the loopback receiver of the authorization response.

Implementation details:
    - tokens are built as the issuer builds them (`cv.compile_grant_block`),
      signed with a throwaway `KeyPair`; a token with no `right` facts is
      built from Datalog source.
    - the token storage writes under pytest's `tmp_path`.
    - the loopback receiver listens on a free port; the browser
      is replaced by `webbrowser.open` patched out, and the redirect is a
      plain HTTP request from `httpx2`.
    - the parts that need a running server and issuer (the authorization
      flow, the JWKS, `fetch_tool_list`, `TokenAttenuator`) are covered by
      the live tests of the Google ADK integration.

Usage tips:
    uv run pytest tests/test_holder.py
"""

import asyncio
import os
import socket
import stat

import httpx2
import pytest
from leastward.biscuit import BiscuitBuilder, KeyPair
from leastward.caveats import caveats as cv
from leastward.holder import FileTokenStorage, LoopbackCallback, get_server_name, login
from mcp.client.auth import OAuthFlowError
from mcp.shared.auth import OAuthToken

SCHEMA = {"type": "object", "properties": {"note_id": {"type": "string"}}}


def build_grant(server_name_list):
    policy_list = [cv.ToolPolicy(server=server_name, tool="notes_get", constraints=[])
                   for server_name in server_name_list]
    schema_by_tool_dict = {(server_name, "notes_get"): SCHEMA
                           for server_name in server_name_list}
    return cv.compile_grant_block(policy_list, schema_by_tool_dict).build(
        KeyPair().private_key)


def test_server_name_of_a_grant():
    assert get_server_name(build_grant(["notes"])) == "notes"


def test_server_name_ignores_appended_blocks():
    token = build_grant(["notes"])
    token = token.append(cv.compile_caveat_block(
        [cv.ToolPolicy(server="notes", tool="notes_get", constraints=[])],
        {("notes", "notes_get"): SCHEMA}))

    assert get_server_name(token) == "notes"


@pytest.mark.parametrize("server_name_list", [[], ["notes", "wiki"]])
def test_server_name_needs_exactly_one_server(server_name_list):
    if server_name_list:
        token = build_grant(server_name_list)
    else:
        token = BiscuitBuilder('user("alice");').build(KeyPair().private_key)

    with pytest.raises(ValueError, match="one server"):
        get_server_name(token)


def test_storage_keeps_a_token_privately(tmp_path):
    storage = FileTokenStorage(tmp_path / "tokens" / "server.json", None)
    assert storage.get_valid_token() is None

    asyncio.run(storage.set_tokens(OAuthToken(access_token="text", token_type="Bearer",
                                              expires_in=600)))

    assert storage.get_valid_token().access_token == "text"
    assert stat.S_IMODE(os.stat(storage.path).st_mode) == 0o600


@pytest.mark.parametrize("expires_in", [0, 30])
def test_storage_drops_a_token_about_to_expire(tmp_path, expires_in):
    storage = FileTokenStorage(tmp_path / "server.json", None)
    asyncio.run(storage.set_tokens(OAuthToken(access_token="text", token_type="Bearer",
                                              expires_in=expires_in)))

    assert storage.get_valid_token() is None


def test_storage_keeps_a_token_without_expiry(tmp_path):
    storage = FileTokenStorage(tmp_path / "server.json", None)
    asyncio.run(storage.set_tokens(OAuthToken(access_token="text", token_type="Bearer")))

    assert storage.get_valid_token().access_token == "text"


def test_token_dir_follows_xdg_cache_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert login.get_token_dir() == tmp_path / "leastward" / "tokens"


@pytest.mark.parametrize("redirect_uri", ["https://127.0.0.1:8765/callback",
                                          "http://example.com/callback"])
def test_callback_needs_a_loopback_uri(redirect_uri):
    with pytest.raises(ValueError, match="loopback"):
        LoopbackCallback(redirect_uri)


def get_free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def receive(callback, query):
    await callback.open_browser("https://issuer.example/authorize")
    port = callback.port
    async with httpx2.AsyncClient() as client:
        not_found = await client.get(f"http://127.0.0.1:{port}/elsewhere?code=c")
        response = await client.get(f"http://127.0.0.1:{port}/callback?{query}")

    assert not_found.status_code == 404
    assert response.status_code == 200
    return await callback.wait_for_code()


def test_callback_returns_the_authorization_response(monkeypatch):
    monkeypatch.setattr(login.webbrowser, "open", lambda url: True)
    callback = LoopbackCallback(f"http://127.0.0.1:{get_free_port()}/callback")

    result = asyncio.run(receive(callback, "code=c1&state=s1&iss=https%3A%2F%2Fissuer.example"))

    assert (result.code, result.state, result.iss) == ("c1", "s1", "https://issuer.example")


def test_callback_raises_on_an_error_response(monkeypatch):
    monkeypatch.setattr(login.webbrowser, "open", lambda url: True)
    callback = LoopbackCallback(f"http://127.0.0.1:{get_free_port()}/callback")

    with pytest.raises(OAuthFlowError, match="access_denied"):
        asyncio.run(receive(callback, "error=access_denied&state=s1"))
