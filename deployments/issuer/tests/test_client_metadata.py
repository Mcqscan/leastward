"""
Intention:
    Tests of client metadata documents (CIMD) on their own: a valid document
    becomes a client, invalid client id URLs and documents are refused, the
    fetch refuses other statuses (redirects included) and oversized bodies,
    the cache follows `Cache-Control`, and the SSRF guard connects only to
    public addresses, to the address it checked.

Implementation details:
    - fixtures and helpers come from `tests/conftest.py`: `make_resolver`
      (resolver on a recording mock backend, no guard), `RecordingBackend`,
      `make_http_response`, `make_document_dict`, `CIMD_CLIENT_ID`.
    - guard tests wrap a `RecordingBackend` in `GuardedNetworkBackend` and
      replace `anyio.getaddrinfo` to control DNS answers. One test uses the
      default resolver with a loopback client id: refused before any
      connection, so it needs no network.
    - async calls run with `anyio.run`; cache expiry is simulated with the
      resolver's `clock`.

Usage tips:
    uv run pytest tests/test_client_metadata.py -v
"""

import socket

import anyio
import httpcore2
import pytest
from leastward_issuer import client_metadata
from leastward_issuer.client_metadata import (
    DEFAULT_CACHE_SECONDS,
    MAX_CACHE_SECONDS,
    MAX_DOCUMENT_BYTES,
    ClientMetadataError,
    ClientMetadataResolver,
    GuardedNetworkBackend,
    is_metadata_document_client_id,
)
from conftest import (
    CIMD_CLIENT_ID,
    REDIRECT_URI,
    RecordingBackend,
    make_document_dict,
    make_http_response,
    make_resolver,
)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def get_client(resolver, client_id=CIMD_CLIENT_ID):
    return anyio.run(resolver.get_client, client_id)


def assert_refused(resolver, fragment, client_id=CIMD_CLIENT_ID):
    with pytest.raises(ClientMetadataError, match=fragment):
        get_client(resolver, client_id)


# documents

def test_valid_document_is_a_client():
    resolver, backend = make_resolver(make_http_response(make_document_dict()))
    client = get_client(resolver)
    assert client.client_id == CIMD_CLIENT_ID
    assert client.name == "Example MCP Client"
    assert client.redirect_uri_list == [REDIRECT_URI]
    assert client.has_metadata_document is True
    assert backend.address_list == [("client.example", 443)]


def test_minimal_document_is_a_client():
    document_dict = make_document_dict(grant_types=None, response_types=None,
                                       token_endpoint_auth_method=None)
    resolver, _backend = make_resolver(make_http_response(document_dict))
    assert get_client(resolver).name == "Example MCP Client"


@pytest.mark.parametrize("client_id", [
    "https://client.example",
    "https://client.example/",
    "http://client.example/client.json",
    "https://user@client.example/client.json",
    "https://client.example/client.json?x=1",
    "https://client.example/client.json#x",
    "https://client.example/a/../client.json",
    "https://client.example/./client.json",
    "https://client.example:port/client.json",
])
def test_invalid_client_id_url_is_refused_without_fetch(client_id):
    resolver, backend = make_resolver(make_http_response(make_document_dict(
        client_id=client_id)))
    assert_refused(resolver, "client_id must be an https URL", client_id)
    assert backend.address_list == []


@pytest.mark.parametrize(("document", "fragment"), [
    (make_document_dict(client_id="https://other.example/client.json"), "is not its URL"),
    (make_document_dict(client_id=None), "is not its URL"),
    (make_document_dict(client_name=None), "no client_name"),
    (make_document_dict(client_name=" "), "no client_name"),
    (make_document_dict(redirect_uris=[]), "redirect_uris"),
    (make_document_dict(redirect_uris=REDIRECT_URI), "redirect_uris"),
    (make_document_dict(redirect_uris=["http://client.example/callback"]), "redirect_uris"),
    (make_document_dict(redirect_uris=["https://client.example/cb#x"]), "redirect_uris"),
    (make_document_dict(client_secret="s"), "client secret"),
    (make_document_dict(client_secret_expires_at=0), "client secret"),
    (make_document_dict(token_endpoint_auth_method="client_secret_basic"),
     "token_endpoint_auth_method"),
    (make_document_dict(token_endpoint_auth_method="private_key_jwt"),
     "token_endpoint_auth_method"),
    (make_document_dict(grant_types=["client_credentials"]), "grant_types"),
    (make_document_dict(response_types=["token"]), "response_types"),
    ("not json", "not valid JSON"),
    ([make_document_dict()], "not a JSON object"),
])
def test_invalid_document_is_refused(document, fragment):
    resolver, _backend = make_resolver(make_http_response(document))
    assert_refused(resolver, fragment)


@pytest.mark.parametrize("status", [404, 500, 302])
def test_other_status_is_refused(status):
    resolver, _backend = make_resolver(make_http_response(
        make_document_dict(), status=status,
        header_dict={"Location": "https://client.example/elsewhere.json"}))
    assert_refused(resolver, f"HTTP {status}")


def test_oversized_document_is_refused():
    document_dict = make_document_dict(padding="x" * MAX_DOCUMENT_BYTES)
    resolver, _backend = make_resolver(make_http_response(document_dict))
    assert_refused(resolver, "larger than")


def test_failures_are_not_cached():
    resolver, backend = make_resolver(make_http_response({}, status=404))
    assert_refused(resolver, "HTTP 404")
    assert_refused(resolver, "HTTP 404")
    assert len(backend.address_list) == 2


# cache

@pytest.mark.parametrize(("header_dict", "cache_seconds"), [
    ({}, DEFAULT_CACHE_SECONDS),
    ({"Cache-Control": "public, max-age=60"}, 60),
    ({"Cache-Control": "max-age=999999"}, MAX_CACHE_SECONDS),
])
def test_document_is_cached_for_max_age(header_dict, cache_seconds):
    clock = FakeClock()
    resolver, backend = make_resolver(make_http_response(make_document_dict(),
                                                         header_dict=header_dict), clock)
    get_client(resolver)
    clock.now += cache_seconds - 1
    get_client(resolver)
    assert len(backend.address_list) == 1
    clock.now += 1
    get_client(resolver)
    assert len(backend.address_list) == 2


@pytest.mark.parametrize("cache_control", ["no-store", "no-cache", "max-age=0",
                                           "max-age=soon"])
def test_document_is_not_cached(cache_control):
    resolver, backend = make_resolver(make_http_response(
        make_document_dict(), header_dict={"Cache-Control": cache_control}))
    get_client(resolver)
    get_client(resolver)
    assert len(backend.address_list) == 2


def serve_document(resolver, client_id):
    """Point resolver at a fresh backend serving client_id's document."""
    other_resolver, backend = make_resolver(make_http_response(make_document_dict(
        client_id=client_id)))
    resolver.pool = other_resolver.pool
    return backend


def test_cache_entries_are_bounded(monkeypatch):
    monkeypatch.setattr(client_metadata, "MAX_CACHE_ENTRIES", 2)
    id_list = [f"https://client.example/{index}.json" for index in range(3)]
    resolver = ClientMetadataResolver()
    for client_id in id_list:
        serve_document(resolver, client_id)
        get_client(resolver, client_id)
    # the oldest entry was dropped; the two newest come from the cache
    backend = serve_document(resolver, id_list[0])
    get_client(resolver, id_list[1])
    get_client(resolver, id_list[2])
    assert backend.address_list == []
    get_client(resolver, id_list[0])
    assert len(backend.address_list) == 1


# SSRF guard

def make_guarded_resolver(monkeypatch, address_list):
    """Return (resolver, inner backend) with DNS answering address_list."""
    async def getaddrinfo(host, port, type=0):
        assert type == socket.SOCK_STREAM
        return [(socket.AF_INET6 if ":" in address else socket.AF_INET, type, 6, "",
                 (address, port)) for address in address_list]

    monkeypatch.setattr(client_metadata.anyio, "getaddrinfo", getaddrinfo)
    inner = RecordingBackend(make_http_response(make_document_dict()))
    pool = httpcore2.AsyncConnectionPool(network_backend=GuardedNetworkBackend(inner))
    return ClientMetadataResolver(pool=pool), inner


def test_guard_connects_to_the_checked_public_address(monkeypatch):
    resolver, inner = make_guarded_resolver(monkeypatch, ["93.184.215.14"])
    assert get_client(resolver).name == "Example MCP Client"
    assert inner.address_list == [("93.184.215.14", 443)]


@pytest.mark.parametrize("address_list", [
    ["127.0.0.1"],
    ["10.0.0.4"],
    ["192.168.1.10"],
    ["169.254.169.254"],
    ["100.64.0.1"],
    ["0.0.0.0"],
    ["224.0.0.1"],
    ["::1"],
    ["fe80::1%eth0"],
    ["fd00::1"],
    ["::ffff:127.0.0.1"],
    ["93.184.215.14", "10.0.0.4"],
    [],
])
def test_guard_refuses_non_public_addresses(monkeypatch, address_list):
    resolver, inner = make_guarded_resolver(monkeypatch, address_list)
    assert_refused(resolver, "cannot fetch the document")
    assert inner.address_list == []


def test_guard_refuses_unresolvable_host(monkeypatch):
    async def getaddrinfo(host, port, type=0):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(client_metadata.anyio, "getaddrinfo", getaddrinfo)
    resolver = ClientMetadataResolver()
    assert_refused(resolver, "does not resolve")


def test_guard_refuses_unix_sockets():
    with pytest.raises(httpcore2.ConnectError):
        anyio.run(GuardedNetworkBackend().connect_unix_socket, "/run/x.sock")


def test_default_resolver_refuses_loopback_client_id():
    resolver = ClientMetadataResolver()
    assert_refused(resolver, "non-public address", "https://127.0.0.1:8443/client.json")


def test_is_metadata_document_client_id():
    assert is_metadata_document_client_id(CIMD_CLIENT_ID)
    assert not is_metadata_document_client_id("inspector")
    assert not is_metadata_document_client_id("http://client.example/client.json")
