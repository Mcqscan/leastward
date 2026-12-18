"""Load and validate the gateway configuration.

The configuration names the gateway's public base URL, the OAuth authorization
server MCP (Model Context Protocol) clients get tokens from, the Biscuit token
issuers it trusts, the MCP servers it protects and the ledger that keeps the
totals of the tokens' budgets.

Implementation details:
    - JSON file:
        {"public_base_url": "https://gateway.example.com",
         "authorization_server": "https://issuer.example.com",
         "authorizer_max_time_ms": 200,
         "listing_constraint_description": true,
         "listing_constraint_keywords": true,
         "listing_constraint_description_max_length": 600,
         "audit_fail_closed": false,
         "token_cache": true,
         "token_cache_size": 4194304,
         "token_max_blocks": 32,
         "budget_ledger": {"type": "sqlite",
                           "path": "/var/lib/gateway/budgets.sqlite3",
                           "timeout_seconds": 5,
                           "cleanup_seconds": 3600,
                           "retention_seconds": 7776000},
         "issuers": {"<issuer>": {"root_key_id": 1,
                                  "public_key": "ed25519/<hex>",
                                  "servers": ["<server>", ...],
                                  "catalog": false}},
         "servers": {"<server>": {"url": "<Streamable HTTP endpoint>",
                                  "bearer_token_env": "<VAR>",
                                  "passthrough": false,
                                  "audit_arguments": false,
                                  "protocol_versions": ["2026-07-28"],
                                  "session": "per_token",
                                  "max_sessions": 100,
                                  "max_sessions_per_user": 10,
                                  "session_idle_seconds": 600}}}
      Unknown keys are rejected, so a typo cannot silently drop a setting.
    - `public_base_url` is the URL agents reach the gateway at (behind any
      reverse proxy). Each server's canonical resource URI (RFC 8707) is
      `<public_base_url>/<server>/mcp` (`GatewayConfig.get_resource_uri`);
      the gateway adds it as `mcp:resource(uri)` so tokens can be bound to
      one server. It must be in canonical form, compared byte for byte with
      the URI the issuer writes in tokens: http(s), lowercase scheme and
      host, no user info, query, fragment or trailing slash.
    - `authorization_server` is the issuer identifier (RFC 8414 `issuer`) of
      the OAuth authorization server (the issuer) MCP clients get tokens
      from, published in each server's protected resource metadata (RFC
      9728). Clients compare it byte for byte with the authorization
      server's metadata, so the same canonical form is required. Its
      signing keys still need an entry in `issuers`.
    - `authorizer_max_time_ms` (optional, default 200, from
      `leastward.tool_schema.AUTHORIZER_MAX_TIME`): time limit of one
      authorization (a call, or one tool of a listing), a positive integer
      of milliseconds. Authorization runs on the event loop, so it pauses
      every other request meanwhile; a request that reaches it gets HTTP
      503, the host being too busy (section 7.5 of the profile). Loaded as
      `GatewayConfig.authorizer_max_time` (a `timedelta`).
    - constraint-aware listing (`leastward.resource_server.listing`), for
      every server: `listing_constraint_description` (optional boolean,
      default true) appends the token's constraints to the description of
      each listed tool, `listing_constraint_keywords` (optional boolean,
      default true) adds them as JSON Schema keywords to each listed
      `inputSchema`, `listing_constraint_description_max_length` (optional
      positive integer, default 600) caps the description suffix. Both off
      lists the servers' tools unchanged.
    - audit events (`leastward.audit`): `audit_fail_closed` (optional
      boolean, default false) refuses a request whose audit event the sink
      could not take (JSON-RPC internal error) instead of logging the
      failure and serving it; `audit_arguments` (optional boolean per
      server, default false) copies the arguments of that server's calls
      into their `call_decided` events, next to their hash. Loaded as
      `GatewayConfig.audit_fail_closed` and `ServerConfig.audit_arguments`.
    - verified tokens (`leastward.resource_server.TokenCache`, one for every
      server of the gateway): `token_cache` (optional boolean, default
      true) keeps the tokens the gateway verified, so a token seen before
      has only its expiry checked; `token_cache_size` (optional positive
      integer, default `DEFAULT_TOKEN_CACHE_SIZE`, 4 MiB) is the most
      bytes the cached tokens hold, counted decompressed (about 17 times
      that in memory). Loaded as
      `GatewayConfig.token_cache` and `GatewayConfig.token_cache_size`.
    - `token_max_blocks` (optional positive integer, default
      `DEFAULT_MAX_TOKEN_BLOCKS`, 32): the most blocks a token may hold,
      the authority block included; a token past it is rejected as too
      costly before its signature is verified (section 7.5 of the profile).
      An issued token holds two, and each attenuation adds one. Loaded as
      `GatewayConfig.token_max_blocks`.
    - `budget_ledger` (optional): the ledger of the tokens' budgets
      (`total_at_most`, `max_calls`; `leastward.budgets`), one for every
      server of the gateway (its keys name the server). Without it, calls
      of budgeted tools are refused (section 7.6 of the profile): no
      in-memory ledger is chosen silently. `type` is `"memory"`
      (`InMemoryLedger`: one gateway process, totals lost on restart) or
      `"sqlite"` (`SqliteLedger`: gateway processes of one host share the
      file at `path`, relative to the working directory, and totals
      survive restarts; `timeout_seconds`, optional positive number,
      default 5, is how long a spend waits for the write lock before the
      ledger is unavailable). Replicas of the
      gateway behind one URL must share one ledger (section 7.6 of the
      profile). `cleanup_seconds` (optional positive integer, default
      3600) is the interval between two deletions of expired entries. An
      entry expires with its token's authority block; `retention_seconds`
      (optional positive integer, no default) is how long the entry of a
      token without expiry is kept after its creation: without it, such
      entries are kept, and with it, the budgets of tokens without expiry
      start again after it.
      Loaded as `GatewayConfig.budget_ledger` (`BudgetLedgerConfig`, None
      without the key); `BudgetLedgerConfig.open()` opens the ledger, at
      startup (`create_app`).
    - a token selects its issuer by its `root_key_id` (a u32 set by the issuer
      when building the token), so ids are unique across issuers. An issuer
      may only grant the servers it lists, which must all be configured.
      Issuers load as `leastward.resource_server.TrustedIssuer`, the type
      the framework's token verification reads.
    - `catalog` (optional, default false) trusts the issuer with catalog
      access (section 7.2 of the profile). Only issuers that need it to
      read tool schemas should have it.
    - the server name is the `mcp:server` value tokens are checked against and
      the first segment of its endpoint path (`/<server>/mcp`), so it is
      limited to URL-path-safe characters.
    - `bearer_token_env` (optional) names the environment variable holding the
      gateway's own static bearer token for that server (credential
      translation). It is read here, so an unset variable fails at startup.
      The token is kept out of `repr`.
    - `passthrough` (optional, default false) forwards non-tool methods
      (resources, prompts, completion, subscriptions) to the server for a
      token that lists at least one of its tools (section 7.4 of the
      profile), not restricted method by method.
    - handshake revisions: servers on revisions before 2026-07-28 (the
      code in the sections marked "handshake revisions"; removing it means
      deleting those sections, `_HANDSHAKE_KEY_SET` in `_load_server` and
      the `ServerConfig.handshake` field). Its keys go to
      `ServerConfig.handshake` (`HandshakeConfig`), None for a 2026-07-28
      server; `ServerConfig.uses_handshake` tells which kind a server is:
      - `protocol_versions` (optional, default `["2026-07-28"]`): the
        revisions the gateway accepts from the server, named as in
        `MCP-Protocol-Version`. Either 2026-07-28 alone, or handshake
        revisions only (any of 2025-03-26, 2025-06-18, 2025-11-25): the
        server is then reached through `initialize`, and the revision it
        answers must be listed. Mixing both kinds is refused (a failed
        `server/discover` probe would downgrade silently), so are 2024-11-05
        (HTTP+SSE transport), unknown values and an empty list. Kept newest
        first, without duplicates.
      - `session` (optional, default `"per_token"`): one server session per
        token, or `"shared"`: one session for every token, for servers
        known to keep no per-session state.
      - `max_sessions` (optional, default 100): open agent sessions for the
        server; `max_sessions_per_user` (optional, default 10): per token
        `user`, at most `max_sessions`; `session_idle_seconds` (optional,
        default 600): idle timeout of an agent session. Positive integers;
        ignored with `"shared"`.
      - the session keys are validated for 2026-07-28 servers too, where
        they have no effect, so a mistake is caught before the revision
        changes.

Usage tips:
    config = load_config("gateway.json")
    issuer = config.issuer_by_key_id_dict[1]
    server = config.server_by_name_dict["orders"]
    config.get_resource_uri("orders")   # "https://gateway.example.com/orders/mcp"
    config.get_resource_metadata_url("orders")
    # "https://gateway.example.com/.well-known/oauth-protected-resource/orders/mcp"
    ledger = config.budget_ledger.open()   # when the file has `budget_ledger`
"""

import json
import os
import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from leastward.biscuit import PublicKey
from leastward.budgets import DEFAULT_SQLITE_TIMEOUT, InMemoryLedger, SqliteLedger
from leastward.resource_server import (
    DEFAULT_MAX_TOKEN_BLOCKS,
    DEFAULT_TOKEN_CACHE_SIZE,
    DESCRIPTION_MAX_LENGTH,
    TrustedIssuer,
)
from leastward.tool_schema import AUTHORIZER_MAX_TIME
from mcp_types.version import (
    HANDSHAKE_PROTOCOL_VERSIONS,
    KNOWN_PROTOCOL_VERSIONS,
    MODERN_PROTOCOL_VERSIONS,
)

_SERVER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._~-]+$")
_ROOT_KEY_ID_MAX = 2**32 - 1

# handshake revisions (servers before 2026-07-28)
# 2024-11-05 is a handshake revision, but its transport is HTTP+SSE
_HTTP_SSE_PROTOCOL_VERSION = "2024-11-05"
ACCEPTED_HANDSHAKE_VERSIONS = tuple(version for version in HANDSHAKE_PROTOCOL_VERSIONS
                                    if version != _HTTP_SSE_PROTOCOL_VERSION)
SESSION_MODES = ("per_token", "shared")
_SESSION_LIMIT_DEFAULT_DICT = {"max_sessions": 100, "max_sessions_per_user": 10,
                               "session_idle_seconds": 600}
_HANDSHAKE_KEY_SET = {"protocol_versions", "session", *_SESSION_LIMIT_DEFAULT_DICT}
BUDGET_LEDGER_TYPES = ("memory", "sqlite")
DEFAULT_LEDGER_CLEANUP_SECONDS = 3600
_LISTING_DEFAULT_DICT = {"listing_constraint_description": True,
                         "listing_constraint_keywords": True,
                         "listing_constraint_description_max_length": DESCRIPTION_MAX_LENGTH}


class ConfigError(ValueError):
    """The configuration file does not have the expected structure."""


@dataclass(frozen=True)
class HandshakeConfig:
    """How the gateway reaches a server on handshake revisions."""

    protocol_versions: tuple
    session: str
    max_sessions: int
    max_sessions_per_user: int
    session_idle_seconds: int


@dataclass(frozen=True)
class ServerConfig:
    """An MCP server behind the gateway."""

    name: str
    url: str
    bearer_token: str | None = field(repr=False)
    passthrough: bool
    # handshake revisions: None for a 2026-07-28 server
    handshake: HandshakeConfig | None = None
    audit_arguments: bool = False

    @property
    def uses_handshake(self):
        """Whether the server is reached through `initialize` (older revisions)."""
        return self.handshake is not None


@dataclass(frozen=True)
class BudgetLedgerConfig:
    """The ledger of the tokens' budgets: in memory, or an SQLite file."""

    type: str
    path: str | None = None
    timeout_seconds: float = DEFAULT_SQLITE_TIMEOUT
    cleanup_seconds: int = DEFAULT_LEDGER_CLEANUP_SECONDS
    retention_seconds: int | None = None

    def open(self):
        """Return a new ledger of this configuration.

        Raises:
            LedgerUnavailableError: The SQLite file cannot be opened.
        """
        retention = (None if self.retention_seconds is None
                     else timedelta(seconds=self.retention_seconds))
        if self.type == "memory":
            return InMemoryLedger(retention=retention)
        return SqliteLedger(self.path, timeout=self.timeout_seconds, retention=retention)


@dataclass(frozen=True)
class GatewayConfig:
    """Public URLs, issuers keyed by root key id, servers keyed by name."""

    public_base_url: str
    authorization_server: str
    issuer_by_key_id_dict: dict
    server_by_name_dict: dict
    authorizer_max_time: timedelta = AUTHORIZER_MAX_TIME
    listing_constraint_description: bool = True
    listing_constraint_keywords: bool = True
    listing_constraint_description_max_length: int = DESCRIPTION_MAX_LENGTH
    audit_fail_closed: bool = False
    budget_ledger: BudgetLedgerConfig | None = None
    token_cache: bool = True
    token_cache_size: int = DEFAULT_TOKEN_CACHE_SIZE
    token_max_blocks: int = DEFAULT_MAX_TOKEN_BLOCKS

    def get_resource_uri(self, server_name):
        """Return the canonical resource URI of a server's endpoint.

        `<public_base_url>/<server>/mcp` (RFC 8707).
        """
        return f"{self.public_base_url}/{server_name}/mcp"

    def get_resource_metadata_url(self, server_name):
        """Return the URL of a server's protected resource metadata.

        `<origin>/.well-known/oauth-protected-resource<path>/<server>/mcp`,
        where `<origin>` and `<path>` split `public_base_url` (RFC 9728
        inserts the well-known segment between host and path).
        """
        parts = urlsplit(self.public_base_url)
        return (f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource"
                f"{parts.path}/{server_name}/mcp")


def load_config(path):
    """Read and validate a configuration file.

    Args:
        path (str | Path): Path to the JSON configuration file.

    Returns:
        GatewayConfig: The validated configuration.

    Raises:
        ConfigError: The file does not have the expected structure, a key
            is invalid, or a `bearer_token_env` variable is not set.
        json.JSONDecodeError: The file is not valid JSON.
        OSError: The file cannot be read.
    """
    path = Path(path)
    with path.open(encoding="utf-8") as config_file:
        data_dict = json.load(config_file)
    _check_object(data_dict, {"public_base_url", "authorization_server", "issuers", "servers"},
                  {"authorizer_max_time_ms", "audit_fail_closed", "budget_ledger",
                   "token_cache", "token_cache_size", "token_max_blocks",
                   *_LISTING_DEFAULT_DICT},
                  f"{path}")
    public_base_url = _load_canonical_url(data_dict["public_base_url"], "public_base_url",
                                          f"{path}")
    authorization_server = _load_canonical_url(data_dict["authorization_server"],
                                               "authorization_server", f"{path}")
    max_time_ms = data_dict.get("authorizer_max_time_ms",
                                AUTHORIZER_MAX_TIME // timedelta(milliseconds=1))
    # bool is an int subclass: reject it explicitly
    if isinstance(max_time_ms, bool) or not isinstance(max_time_ms, int) or max_time_ms <= 0:
        raise ConfigError(f"{path}: 'authorizer_max_time_ms' must be a positive integer")
    listing_dict = _load_listing_settings(data_dict, f"{path}")
    audit_fail_closed = data_dict.get("audit_fail_closed", False)
    if not isinstance(audit_fail_closed, bool):
        raise ConfigError(f"{path}: 'audit_fail_closed' must be a boolean")
    token_cache = data_dict.get("token_cache", True)
    if not isinstance(token_cache, bool):
        raise ConfigError(f"{path}: 'token_cache' must be a boolean")
    token_cache_size = data_dict.get("token_cache_size", DEFAULT_TOKEN_CACHE_SIZE)
    if (isinstance(token_cache_size, bool) or not isinstance(token_cache_size, int)
            or token_cache_size <= 0):
        raise ConfigError(f"{path}: 'token_cache_size' must be a positive integer")
    token_max_blocks = data_dict.get("token_max_blocks", DEFAULT_MAX_TOKEN_BLOCKS)
    if (isinstance(token_max_blocks, bool) or not isinstance(token_max_blocks, int)
            or token_max_blocks <= 0):
        raise ConfigError(f"{path}: 'token_max_blocks' must be a positive integer")
    budget_ledger = None
    if "budget_ledger" in data_dict:
        budget_ledger = _load_budget_ledger(data_dict["budget_ledger"],
                                            f"{path}: 'budget_ledger'")

    server_by_name_dict = {}
    for name, entry_dict in _get_object(data_dict, "servers", f"{path}").items():
        server_by_name_dict[name] = _load_server(name, entry_dict, f"{path}: server {name!r}")

    issuer_by_key_id_dict = {}
    for name, entry_dict in _get_object(data_dict, "issuers", f"{path}").items():
        issuer = _load_issuer(name, entry_dict, server_by_name_dict, f"{path}: issuer {name!r}")
        if issuer.root_key_id in issuer_by_key_id_dict:
            other_name = issuer_by_key_id_dict[issuer.root_key_id].name
            raise ConfigError(f"{path}: issuers {other_name!r} and {name!r} share root_key_id "
                              f"{issuer.root_key_id}")
        issuer_by_key_id_dict[issuer.root_key_id] = issuer
    return GatewayConfig(public_base_url, authorization_server, issuer_by_key_id_dict,
                         server_by_name_dict, timedelta(milliseconds=max_time_ms),
                         **listing_dict, audit_fail_closed=audit_fail_closed,
                         budget_ledger=budget_ledger, token_cache=token_cache,
                         token_cache_size=token_cache_size, token_max_blocks=token_max_blocks)


def _load_budget_ledger(entry_dict, where):
    """Validate the budget ledger entry."""
    _check_object(entry_dict, {"type"},
                  {"path", "timeout_seconds", "cleanup_seconds", "retention_seconds"}, where)
    ledger_type = entry_dict["type"]
    if ledger_type not in BUDGET_LEDGER_TYPES:
        raise ConfigError(f"{where}: 'type' must be one of {list(BUDGET_LEDGER_TYPES)!r}")
    if ledger_type == "memory":
        sqlite_key_list = sorted(entry_dict.keys() & {"path", "timeout_seconds"})
        if sqlite_key_list:
            raise ConfigError(f"{where}: {sqlite_key_list!r} only apply to type 'sqlite'")

    path = entry_dict.get("path")
    if ledger_type == "sqlite" and (not isinstance(path, str) or not path):
        raise ConfigError(f"{where}: type 'sqlite' needs 'path', a non-empty string")
    timeout_seconds = entry_dict.get("timeout_seconds", DEFAULT_SQLITE_TIMEOUT)
    # bool is an int subclass: reject it explicitly
    if (isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
            or not timeout_seconds > 0):
        raise ConfigError(f"{where}: 'timeout_seconds' must be a positive number")
    cleanup_seconds = entry_dict.get("cleanup_seconds", DEFAULT_LEDGER_CLEANUP_SECONDS)
    if (isinstance(cleanup_seconds, bool) or not isinstance(cleanup_seconds, int)
            or cleanup_seconds <= 0):
        raise ConfigError(f"{where}: 'cleanup_seconds' must be a positive integer")
    retention_seconds = entry_dict.get("retention_seconds")
    if retention_seconds is not None and (isinstance(retention_seconds, bool)
                                          or not isinstance(retention_seconds, int)
                                          or retention_seconds <= 0):
        raise ConfigError(f"{where}: 'retention_seconds' must be a positive integer")
    return BudgetLedgerConfig(ledger_type, path, float(timeout_seconds), cleanup_seconds,
                              retention_seconds)


def _load_listing_settings(data_dict, where):
    """Validate the constraint-aware listing keys, with their defaults."""
    listing_dict = {}
    for key, default in _LISTING_DEFAULT_DICT.items():
        value = data_dict.get(key, default)
        if isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"{where}: '{key}' must be a boolean")
        # bool is an int subclass: reject it explicitly
        elif isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{where}: '{key}' must be a positive integer")
        listing_dict[key] = value

    return listing_dict


def _load_canonical_url(value, key, where):
    """Validate a URL compared byte for byte, which must be canonical."""
    message = (f"{where}: '{key}' must be a canonical http(s) URL: lowercase scheme and "
               "host, no user info, query, fragment or trailing slash")
    # urlsplit lowercases the scheme: check the raw prefix instead
    if not isinstance(value, str) or not value.startswith(("http://", "https://")):
        raise ConfigError(message)
    parsed = urlsplit(value)
    try:
        _ = parsed.port  # ValueError on an invalid port
    except ValueError:
        raise ConfigError(message) from None
    if (not parsed.hostname or "@" in parsed.netloc or parsed.netloc != parsed.netloc.lower()
            or "?" in value or "#" in value or value.endswith("/")):
        raise ConfigError(message)
    return value


def _load_server(name, entry_dict, where):
    """Validate one server entry and read its bearer token."""
    if not _SERVER_NAME_PATTERN.fullmatch(name):
        raise ConfigError(f"{where}: name must only use letters, digits and . _ ~ -")
    _check_object(entry_dict, {"url"},
                  {"bearer_token_env", "passthrough", "audit_arguments", *_HANDSHAKE_KEY_SET},
                  where)
    url = entry_dict["url"]
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ConfigError(f"{where}: 'url' must be an http(s) URL")
    passthrough = entry_dict.get("passthrough", False)
    if not isinstance(passthrough, bool):
        raise ConfigError(f"{where}: 'passthrough' must be a boolean")
    audit_arguments = entry_dict.get("audit_arguments", False)
    if not isinstance(audit_arguments, bool):
        raise ConfigError(f"{where}: 'audit_arguments' must be a boolean")
    handshake = _load_handshake_config(entry_dict, where)

    bearer_token = None
    token_env = entry_dict.get("bearer_token_env")
    if token_env is not None:
        if not isinstance(token_env, str):
            raise ConfigError(f"{where}: 'bearer_token_env' must be a string")
        bearer_token = os.environ.get(token_env)
        if not bearer_token:
            raise ConfigError(f"{where}: environment variable {token_env} is not set")
    return ServerConfig(name, url, bearer_token, passthrough, handshake, audit_arguments)


# handshake revisions (servers before 2026-07-28)

def _load_handshake_config(entry_dict, where):
    """Validate the handshake revision keys of a server entry.

    Returns:
        HandshakeConfig | None: None for a 2026-07-28 server.
    """
    protocol_versions = _load_protocol_versions(
        entry_dict.get("protocol_versions", list(MODERN_PROTOCOL_VERSIONS)), where)
    session = entry_dict.get("session", "per_token")
    if session not in SESSION_MODES:
        raise ConfigError(f"{where}: 'session' must be one of {list(SESSION_MODES)!r}")
    limit_dict = {}
    for key, default in _SESSION_LIMIT_DEFAULT_DICT.items():
        value = entry_dict.get(key, default)
        # bool is an int subclass: reject it explicitly
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{where}: '{key}' must be a positive integer")
        limit_dict[key] = value
    if limit_dict["max_sessions_per_user"] > limit_dict["max_sessions"]:
        raise ConfigError(f"{where}: 'max_sessions_per_user' must be at most 'max_sessions'")
    if protocol_versions[0] in MODERN_PROTOCOL_VERSIONS:
        return None
    return HandshakeConfig(protocol_versions, session, **limit_dict)


def _load_protocol_versions(value, where):
    """Validate the revisions accepted from a server: modern or handshake ones."""
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: 'protocol_versions' must be a non-empty list of strings")
    if _HTTP_SSE_PROTOCOL_VERSION in value:
        raise ConfigError(f"{where}: protocol revision {_HTTP_SSE_PROTOCOL_VERSION} is not "
                          "supported (HTTP+SSE transport)")
    unknown_list = [version for version in value
                    if version not in MODERN_PROTOCOL_VERSIONS + ACCEPTED_HANDSHAKE_VERSIONS]
    if unknown_list:
        raise ConfigError(f"{where}: unknown protocol revisions {unknown_list!r}")
    modern_set = set(value) & set(MODERN_PROTOCOL_VERSIONS)
    if modern_set and len(modern_set) < len(set(value)):
        raise ConfigError(f"{where}: 'protocol_versions' cannot mix "
                          f"{', '.join(sorted(modern_set))} with handshake revisions")
    # newest first, without duplicates
    return tuple(version for version in reversed(KNOWN_PROTOCOL_VERSIONS) if version in value)


def _load_issuer(name, entry_dict, server_by_name_dict, where):
    """Validate one issuer entry against the configured servers."""
    _check_object(entry_dict, {"root_key_id", "public_key", "servers"}, {"catalog"}, where)
    root_key_id = entry_dict["root_key_id"]
    # bool is an int subclass: reject it explicitly
    if (isinstance(root_key_id, bool) or not isinstance(root_key_id, int)
            or not 0 <= root_key_id <= _ROOT_KEY_ID_MAX):
        raise ConfigError(f"{where}: 'root_key_id' must be an integer in [0, 2^32 - 1]")
    try:
        public_key = PublicKey(entry_dict["public_key"])
    except (ValueError, TypeError) as error:
        raise ConfigError(f"{where}: invalid 'public_key': {error}") from None
    catalog = entry_dict.get("catalog", False)
    if not isinstance(catalog, bool):
        raise ConfigError(f"{where}: 'catalog' must be a boolean")

    server_list = entry_dict["servers"]
    if not isinstance(server_list, list) or not all(isinstance(s, str) for s in server_list):
        raise ConfigError(f"{where}: 'servers' must be a list of server names")
    unknown_list = [server for server in server_list if server not in server_by_name_dict]
    if unknown_list:
        raise ConfigError(f"{where}: unknown servers {unknown_list!r}")
    return TrustedIssuer(name, root_key_id, public_key, frozenset(server_list), catalog)


def _get_object(parent_dict, key, where):
    """Return parent_dict[key], which must be an object."""
    value = parent_dict[key]
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: '{key}' must be an object")
    return value


def _check_object(value, required_set, optional_set, where):
    """Raise unless value is an object with all required and no unknown keys."""
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: must be an object")
    missing_list = sorted(required_set - value.keys())
    if missing_list:
        raise ConfigError(f"{where}: missing keys {missing_list!r}")
    unknown_list = sorted(value.keys() - required_set - optional_set)
    if unknown_list:
        raise ConfigError(f"{where}: unknown keys {unknown_list!r}")
