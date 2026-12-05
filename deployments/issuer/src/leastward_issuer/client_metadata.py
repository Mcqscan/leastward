"""
Intention:
    Accept OAuth clients the operator did not register: MCP (Model Context
    Protocol) clients identified by a Client ID Metadata Document (CIMD,
    draft-ietf-oauth-client-id-metadata-document-00), an HTTPS URL that
    serves the client's metadata. The issuer fetches and validates the
    document, guarding against server-side request forgery (SSRF), and
    caches it.

Implementation details:
    - a client id starting with `https://` that is not pre-registered is a
      metadata document URL. `ClientMetadataResolver.get_client` checks the
      URL (`_check_client_id_url`), fetches it (`_fetch`) through the SSRF
      guard (`GuardedNetworkBackend`), checks the document
      (`_load_document`) and caches it (`_get_cache_seconds`, `_store`).

Usage tips:
    resolver = ClientMetadataResolver()
    if is_metadata_document_client_id(client_id):
        client = await resolver.get_client(client_id)   # ClientConfig

    # tests: a pool on httpcore2's mock backend, no network
    resolver = ClientMetadataResolver(pool=httpcore2.AsyncConnectionPool(
        network_backend=httpcore2.AsyncMockBackend([b"HTTP/1.1 200 OK\\r\\n..."])))
"""

import ipaddress
import json
import socket
import time
from urllib.parse import urlsplit

import anyio
import httpcore2

from leastward_issuer.config_loader import ClientConfig, is_allowed_redirect_uri

MAX_DOCUMENT_BYTES = 5120
FETCH_TIMEOUT_SECONDS = 5
DEFAULT_CACHE_SECONDS = 300
MAX_CACHE_SECONDS = 3600
MAX_CACHE_ENTRIES = 1000

_HTTPCORE_ERROR_TUPLE = (httpcore2.NetworkError, httpcore2.TimeoutException,
                         httpcore2.ProtocolError, httpcore2.UnsupportedProtocol)


class ClientMetadataError(Exception):
    """The client metadata document cannot be fetched or is invalid.

    Its reason is meant for the error page: it names no internal address.
    """


def is_metadata_document_client_id(client_id):
    """Return whether a client id names a client metadata document.

    Only for client ids that are not pre-registered: those starting with
    `https://` are metadata document URLs.
    """
    return client_id.startswith("https://")


class GuardedNetworkBackend(httpcore2.AsyncNetworkBackend):
    """httpcore2 network backend that connects to public addresses only.

    The host is resolved once, every address it resolves to must be public
    (`is_global`, not multicast; IPv4-mapped IPv6 addresses are checked as
    IPv4), and the connection goes to the checked address, so a DNS answer
    changed between check and connect (DNS rebinding) cannot reach an
    internal address. Unix sockets are refused.
    """

    def __init__(self, inner=None):
        self.inner = inner or httpcore2.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        address = await _resolve_public_address(host, port)
        return await self.inner.connect_tcp(address, port, timeout=timeout,
                                            local_address=local_address,
                                            socket_options=socket_options)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore2.ConnectError("unix sockets are not allowed")

    async def sleep(self, seconds):
        await self.inner.sleep(seconds)


class ClientMetadataResolver:
    """Fetch, validate and cache client metadata documents."""

    def __init__(self, pool=None, clock=time.monotonic):
        if pool is None:
            pool = httpcore2.AsyncConnectionPool(network_backend=GuardedNetworkBackend(),
                                                max_keepalive_connections=0)
        self.pool = pool
        self.clock = clock
        self._entry_by_client_id_dict = {}

    async def get_client(self, client_id):
        """Return the client a metadata document URL describes.

        Failures are not cached.

        Raises:
            ClientMetadataError: The URL is not a valid client id, or its
                document cannot be fetched or is invalid.
        """
        entry = self._entry_by_client_id_dict.get(client_id)
        if entry is not None and entry[1] > self.clock():
            return entry[0]
        _check_client_id_url(client_id)
        status, header_list, body = await self._fetch(client_id)
        if status != 200:
            raise ClientMetadataError(f"the document URL answered HTTP {status}")
        client = _load_document(client_id, body)
        self._store(client, _get_cache_seconds(header_list))
        return client

    async def _fetch(self, url):
        """GET url; return (status, header list, body), body size-limited.

        One `GET` with `Accept: application/json`, through the connection
        pool (no proxy from the environment, no redirects followed: the
        caller refuses any status other than 200). The body is read up to
        `MAX_DOCUMENT_BYTES`; the whole fetch must end within
        `FETCH_TIMEOUT_SECONDS`. TLS certificates are verified against the
        URL's host and the system trust store.
        """
        timeout_dict = {name: FETCH_TIMEOUT_SECONDS
                        for name in ("connect", "read", "write", "pool")}
        try:
            with anyio.fail_after(FETCH_TIMEOUT_SECONDS):
                async with self.pool.stream("GET", url, headers=[(b"Accept", b"application/json")],
                                            extensions={"timeout": timeout_dict}) as response:
                    body = b""
                    async for chunk in response.aiter_stream():
                        body += chunk
                        if len(body) > MAX_DOCUMENT_BYTES:
                            raise ClientMetadataError(
                                f"the document is larger than {MAX_DOCUMENT_BYTES} bytes")
                    return response.status, response.headers, body
        except TimeoutError:
            raise ClientMetadataError("the document URL did not answer in time") from None
        except _HTTPCORE_ERROR_TUPLE as error:
            raise ClientMetadataError(f"cannot fetch the document: {error}") from None

    def _store(self, client, cache_seconds):
        """Cache a client for cache_seconds, within the entry limit.

        At most `MAX_CACHE_ENTRIES` entries, the oldest dropped first.
        """
        if cache_seconds <= 0:
            return
        now = self.clock()
        for client_id, (_client, expires_at) in list(self._entry_by_client_id_dict.items()):
            if expires_at <= now:
                del self._entry_by_client_id_dict[client_id]
        self._entry_by_client_id_dict.pop(client.client_id, None)
        while len(self._entry_by_client_id_dict) >= MAX_CACHE_ENTRIES:
            del self._entry_by_client_id_dict[next(iter(self._entry_by_client_id_dict))]
        self._entry_by_client_id_dict[client.client_id] = (client, now + cache_seconds)


async def _resolve_public_address(host, port):
    """Resolve host; return one address, if every address is public.

    Raises:
        httpcore2.ConnectError: The host does not resolve, or resolves to a
            non-public address.
    """
    try:
        info_list = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise httpcore2.ConnectError("the host does not resolve") from None
    address_list = [info[4][0] for info in info_list]
    if not address_list or not all(_is_public_address(address) for address in address_list):
        raise httpcore2.ConnectError("the host resolves to a non-public address")
    return address_list[0]


def _is_public_address(address):
    """Return whether an IP address (string, maybe with a scope) is public."""
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def _check_client_id_url(client_id):
    """Raise unless client_id is a valid client metadata document URL.

    It must have a host and a path other than `/`, and no user info,
    invalid port, query, fragment, or `.` / `..` path segment.
    """
    message = ("client_id must be an https URL with a path, without user info, query, "
               "fragment or dot segments")
    parts = urlsplit(client_id)
    try:
        _ = parts.port  # ValueError on an invalid port
    except ValueError:
        raise ClientMetadataError(message) from None
    if (not client_id.startswith("https://") or not parts.hostname or "@" in parts.netloc
            or "?" in client_id or "#" in client_id or parts.path in ("", "/")
            or any(segment in (".", "..") for segment in parts.path.split("/"))):
        raise ClientMetadataError(message)


def _load_document(client_id, body):
    """Validate a client metadata document; return its client.

    A JSON object; `client_id` equal to the URL (string comparison);
    `client_name` a non-empty string; `redirect_uris` a non-empty list of
    https or loopback http URIs without fragment (as for pre-registered
    clients); no `client_secret` / `client_secret_expires_at`;
    `token_endpoint_auth_method`, when present, `none` (public clients
    only, so no `private_key_jwt`); `grant_types` and `response_types`,
    when present, must include `authorization_code` and `code`. Other
    fields are ignored.
    """
    try:
        document_dict = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ClientMetadataError("the document is not valid JSON") from None
    if not isinstance(document_dict, dict):
        raise ClientMetadataError("the document is not a JSON object")
    if document_dict.get("client_id") != client_id:
        raise ClientMetadataError("the document's client_id is not its URL")
    client_name = document_dict.get("client_name")
    if not isinstance(client_name, str) or not client_name.strip():
        raise ClientMetadataError("the document has no client_name")
    redirect_uri_list = document_dict.get("redirect_uris")
    if (not isinstance(redirect_uri_list, list) or not redirect_uri_list
            or not all(is_allowed_redirect_uri(uri) for uri in redirect_uri_list)):
        raise ClientMetadataError("redirect_uris must be a non-empty list of https or "
                                  "loopback http URIs without fragment")
    if "client_secret" in document_dict or "client_secret_expires_at" in document_dict:
        raise ClientMetadataError("the document must not hold a client secret")
    if document_dict.get("token_endpoint_auth_method", "none") != "none":
        raise ClientMetadataError("token_endpoint_auth_method must be none (public client)")
    if not _includes_or_absent(document_dict, "grant_types", "authorization_code"):
        raise ClientMetadataError("grant_types must include authorization_code")
    if not _includes_or_absent(document_dict, "response_types", "code"):
        raise ClientMetadataError("response_types must include code")
    return ClientConfig(client_id, client_name, list(redirect_uri_list),
                        has_metadata_document=True)


def _includes_or_absent(document_dict, key, value):
    """Return whether an optional list field is absent or contains value."""
    if key not in document_dict:
        return True
    field_value = document_dict[key]
    return isinstance(field_value, list) and value in field_value


def _get_cache_seconds(header_list):
    """Return how long to cache a document, from its Cache-Control header.

    The `max-age` of `Cache-Control` (capped at `MAX_CACHE_SECONDS`),
    `DEFAULT_CACHE_SECONDS` without one, 0 (not cached) with `no-store`,
    `no-cache` or `max-age=0`.
    """
    cache_seconds = DEFAULT_CACHE_SECONDS
    for name, value in header_list:
        if name.lower() != b"cache-control":
            continue
        for directive in value.decode("latin-1").lower().split(","):
            directive = directive.strip()
            if directive in ("no-store", "no-cache"):
                return 0
            if directive.startswith("max-age="):
                age = directive[len("max-age="):].strip('"')
                if not age.isdigit():
                    return 0
                cache_seconds = int(age)
    return min(cache_seconds, MAX_CACHE_SECONDS)
