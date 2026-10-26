"""
Intention:
    Load and validate the gateway configuration: the Biscuit token issuers the
    gateway trusts, and the MCP (Model Context Protocol) servers it protects.

Implementation details:
    - JSON file:
        {"issuers": {"<issuer>": {"root_key_id": 1,
                                  "public_key": "ed25519/<hex>",
                                  "servers": ["<server>", ...]}},
         "servers": {"<server>": {"url": "<Streamable HTTP endpoint>",
                                  "bearer_token_env": "<VAR>",
                                  "passthrough": false}}}
      Unknown keys are rejected, so a typo cannot silently drop a setting.
    - a token selects its issuer by its `root_key_id` (a u32 set by the issuer
      when building the token), so ids are unique across issuers. An issuer
      may only grant the servers it lists, which must all be configured.
    - the server name is the `mcp:server` value tokens are checked against and
      the first segment of its endpoint path (`/<server>/mcp`), so it is
      limited to URL-path-safe characters.
    - `bearer_token_env` (optional) names the environment variable holding the
      gateway's own static bearer token for that server (credential
      translation). It is read here, so an unset variable fails at startup.
      The token is kept out of `repr`.
    - `passthrough` (optional, default false) forwards non-tool methods
      (resources, prompts, completion, subscriptions) to the server for any
      verified token, unrestricted by the token's checks.
    - errors raise `ConfigError` (a `ValueError`); invalid JSON raises
      `json.JSONDecodeError`; an unreadable file raises `OSError`.

Usage tips:
    config = load_config("gateway.json")
    issuer = config.issuer_by_key_id_dict[1]
    server = config.server_by_name_dict["orders"]
"""

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from biscuit_auth import PublicKey

_SERVER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._~-]+$")
_ROOT_KEY_ID_MAX = 2**32 - 1


class ConfigError(ValueError):
    """The configuration file does not have the expected structure."""


@dataclass(frozen=True)
class IssuerConfig:
    """A trusted token issuer and the servers it may grant."""

    name: str
    root_key_id: int
    public_key: PublicKey
    server_set: frozenset


@dataclass(frozen=True)
class ServerConfig:
    """An MCP server behind the gateway."""

    name: str
    url: str
    bearer_token: str | None = field(repr=False)
    passthrough: bool


@dataclass(frozen=True)
class GatewayConfig:
    """Issuers keyed by root key id, servers keyed by name."""

    issuer_by_key_id_dict: dict
    server_by_name_dict: dict


def load_config(path):
    """Read and validate a configuration file.

    Args:
        path (str | Path): Path to the JSON configuration file.

    Returns:
        GatewayConfig: The validated configuration.

    Raises:
        ConfigError: The file does not have the expected structure, a key
            is invalid, or a `bearer_token_env` variable is not set.
    """
    path = Path(path)
    with path.open(encoding="utf-8") as config_file:
        data_dict = json.load(config_file)
    _check_object(data_dict, {"issuers", "servers"}, set(), f"{path}")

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
    return GatewayConfig(issuer_by_key_id_dict, server_by_name_dict)


def _load_server(name, entry_dict, where):
    """Validate one server entry and read its bearer token."""
    if not _SERVER_NAME_PATTERN.fullmatch(name):
        raise ConfigError(f"{where}: name must only use letters, digits and . _ ~ -")
    _check_object(entry_dict, {"url"}, {"bearer_token_env", "passthrough"}, where)
    url = entry_dict["url"]
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ConfigError(f"{where}: 'url' must be an http(s) URL")
    passthrough = entry_dict.get("passthrough", False)
    if not isinstance(passthrough, bool):
        raise ConfigError(f"{where}: 'passthrough' must be a boolean")

    bearer_token = None
    token_env = entry_dict.get("bearer_token_env")
    if token_env is not None:
        if not isinstance(token_env, str):
            raise ConfigError(f"{where}: 'bearer_token_env' must be a string")
        bearer_token = os.environ.get(token_env)
        if not bearer_token:
            raise ConfigError(f"{where}: environment variable {token_env} is not set")
    return ServerConfig(name, url, bearer_token, passthrough)


def _load_issuer(name, entry_dict, server_by_name_dict, where):
    """Validate one issuer entry against the configured servers."""
    _check_object(entry_dict, {"root_key_id", "public_key", "servers"}, set(), where)
    root_key_id = entry_dict["root_key_id"]
    # bool is an int subclass: reject it explicitly
    if (isinstance(root_key_id, bool) or not isinstance(root_key_id, int)
            or not 0 <= root_key_id <= _ROOT_KEY_ID_MAX):
        raise ConfigError(f"{where}: 'root_key_id' must be an integer in [0, 2^32 - 1]")
    try:
        public_key = PublicKey(entry_dict["public_key"])
    except (ValueError, TypeError) as error:
        raise ConfigError(f"{where}: invalid 'public_key': {error}") from None

    server_list = entry_dict["servers"]
    if not isinstance(server_list, list) or not all(isinstance(s, str) for s in server_list):
        raise ConfigError(f"{where}: 'servers' must be a list of server names")
    unknown_list = [server for server in server_list if server not in server_by_name_dict]
    if unknown_list:
        raise ConfigError(f"{where}: unknown servers {unknown_list!r}")
    return IssuerConfig(name, root_key_id, public_key, frozenset(server_list))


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
