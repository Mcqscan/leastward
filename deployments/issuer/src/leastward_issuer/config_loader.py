"""Load and validate the issuer configuration.

The configuration names the issuer's public URL, its signing keys, the servers
it issues tokens for (behind a gateway, and/or embedded MCP (Model Context
Protocol) servers that authorize their own calls), the tool and rights sources,
the maximum token lifetime, the operator's identity provider (IdP) and the
pre-registered OAuth clients.

Implementation details:
    - JSON file:
        {"public_url": "https://issuer.example.com",
         "signing_keys": [{"root_key_id": 1,
                           "private_key_file": "issuer-1.key",
                           "active": true}],
         "gateway": {"public_base_url": "https://gateway.example.com",
                     "url": "http://10.0.0.4:8100"},
         "resource_servers": {"notes": {"resource": "https://notes.example.com/mcp",
                                        "url": "http://10.0.0.5:8300/mcp"}},
         "tools_file": "tools.json",
         "policy_file": "rights.json",
         "max_lifetime_seconds": 86400,
         "audit_fail_closed": false,
         "session_secret_env": "LW_ISSUER_SESSION_SECRET",
         "idp": {"issuer": "https://idp.example.com/realms/leastward",
                 "client_id": "lw-issuer",
                 "client_secret_env": "LW_ISSUER_IDP_CLIENT_SECRET",
                 "groups_claim": "groups"},
         "clients": [{"client_id": "inspector", "name": "MCP Inspector",
                      "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"]}]}
      Unknown keys are rejected, so a typo cannot silently drop a setting.
      Relative file paths are resolved against the configuration file's
      directory.
    - `public_url` is the issuer identifier (RFC 8414 `issuer`, RFC 9207
      `iss`), compared byte for byte by clients, so it must be canonical:
      http(s), lowercase scheme and host, no user info, query, fragment or
      trailing slash. Same rule for `gateway.public_base_url`, which must
      equal the gateway's own `public_base_url`: resource URIs (RFC 8707)
      are `<gateway.public_base_url>/<server>/mcp`, and the gateway adds the
      same URI as `mcp:resource` when authorizing.
    - `signing_keys`: unique `root_key_id`s, each with exactly one of
      `private_key_file` / `private_key_env`; exactly one key has
      `"active": true` (see `keys.py`). Keys are read here, so a missing key
      fails at startup.
    - `gateway` and `resource_servers` are both optional, but at least one
      is required.
    - `gateway.url` (optional): where the issuer reads tool schemas through
      the gateway, with catalog tokens; defaults to nothing, so tools come
      from `tools_file` only. With a gateway, at least one of `gateway.url`
      and `tools_file` is required. `tools_file` (inline `tools/list`
      results, see `catalog.py`) is for development and tests.
    - `resource_servers` (optional): embedded servers, by server name (the
      `mcp:server` value of their tokens). `resource` is the canonical URI
      of the server's MCP endpoint (same rules as `public_url`), the
      resource clients request and the `mcp:resource` the server
      authorizes with; unique across resource servers, and never a gateway
      server's URI (`<gateway.public_base_url>/<name>/mcp`), so a URI names
      one server. `url` (optional, http(s)): where the issuer reads the
      server's tools with a catalog token (`tools/list`, as through the
      gateway), e.g. an internal address; without it, tools come from
      `tools_file`, which is then required. A gateway server named like a
      resource server is not issued for; the catalog reports the conflict.
    - `policy_file` (optional): operator rights by IdP group (see
      `policy.py`); without it, every signed-in user gets every tool of the
      requested server. It is loaded here.
    - `session_secret_env` names the variable holding the key that signs the
      login session cookie (at least 32 characters); `idp.client_secret_env`
      the IdP client secret. Both are read here and kept out of `repr`.
      `groups_claim` (an ID token claim holding a list of group names)
      defaults to `"groups"`.
    - `clients` (optional): public clients (no secret; PKCE is required at
      the authorization endpoint). Redirect URIs must be https, or http on a
      loopback host, without fragment (`is_allowed_redirect_uri`, also used
      for clients with a metadata document, see `client_metadata.py`);
      client ids are unique.

Usage tips:
    config = load_config("issuer_config.json")
    config.get_active_signing_key()          # SigningKey that signs tokens
    config.get_resource_uri("orders")        # "https://gateway.example.com/orders/mcp"
    config.get_server_name("https://gateway.example.com/orders/mcp")   # "orders"
    config.get_server_name("https://notes.example.com/mcp")            # "notes"
"""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from leastward_issuer.keys import SigningKeyError, load_signing_key
from leastward_issuer.policy import RightsPolicyError, load_rights_policy

_ROOT_KEY_ID_MAX = 2**32 - 1
_LOOPBACK_HOST_SET = {"127.0.0.1", "::1", "localhost"}
_SESSION_SECRET_MIN_LENGTH = 32


class ConfigError(ValueError):
    """The configuration file does not have the expected structure."""


@dataclass(frozen=True)
class GatewayConfig:
    """The gateway tokens are issued for."""

    public_base_url: str
    url: str | None


@dataclass(frozen=True)
class ResourceServerConfig:
    """An embedded MCP server tokens are issued for, without a gateway."""

    name: str
    resource_uri: str
    url: str | None


@dataclass(frozen=True)
class IdpConfig:
    """The operator's identity provider, which the issuer is a client of."""

    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    groups_claim: str


@dataclass(frozen=True)
class ClientConfig:
    """A public OAuth client, pre-registered or from a metadata document."""

    client_id: str
    name: str
    redirect_uri_list: list
    has_metadata_document: bool = False


@dataclass(frozen=True)
class IssuerConfig:
    """The validated issuer configuration."""

    public_url: str
    signing_key_list: list
    gateway: GatewayConfig | None
    resource_server_by_name_dict: dict
    tools_file: Path | None
    rights_policy: object
    max_lifetime_seconds: int
    session_secret: str = field(repr=False)
    idp: IdpConfig
    client_by_id_dict: dict
    audit_fail_closed: bool = False

    def get_active_signing_key(self):
        """Return the signing key that signs new tokens."""
        return next(signing_key for signing_key in self.signing_key_list
                    if signing_key.is_active)

    def get_resource_uri(self, server_name):
        """Return the canonical resource URI of a server, or None without a gateway."""
        resource_server = self.resource_server_by_name_dict.get(server_name)
        if resource_server is not None:
            return resource_server.resource_uri
        if self.gateway is None:
            return None
        return f"{self.gateway.public_base_url}/{server_name}/mcp"

    def get_server_name(self, resource_uri):
        """Return the server named by a resource URI, or None if it names none.

        A gateway server named like a resource server is not issued for:
        its URI gives None.
        """
        for resource_server in self.resource_server_by_name_dict.values():
            if resource_server.resource_uri == resource_uri:
                return resource_server.name
        server_name = _get_gateway_server_name(self.gateway, resource_uri)
        # the name belongs to a resource server: refused, not confused
        if server_name in self.resource_server_by_name_dict:
            return None
        return server_name


def load_config(path):
    """Read and validate a configuration file.

    Args:
        path (str | Path): Path to the JSON configuration file.

    Returns:
        IssuerConfig: The validated configuration.

    Raises:
        ConfigError: The file does not have the expected structure, a value
            is invalid, or a key, secret or policy cannot be loaded.
        json.JSONDecodeError: The file is not valid JSON.
        OSError: The file cannot be read.
    """
    path = Path(path)
    with path.open(encoding="utf-8") as config_file:
        data_dict = json.load(config_file)
    where = f"{path}"
    _check_object(data_dict, {"public_url", "signing_keys", "max_lifetime_seconds",
                              "session_secret_env", "idp"},
                  {"gateway", "resource_servers", "tools_file", "policy_file", "clients",
                   "audit_fail_closed"}, where)
    base_dir = path.parent

    public_url = _load_canonical_url(data_dict["public_url"], "public_url", where)
    signing_key_list = _load_signing_key_list(data_dict["signing_keys"], base_dir, where)
    if "gateway" not in data_dict and "resource_servers" not in data_dict:
        raise ConfigError(f"{where}: needs 'gateway' or 'resource_servers'")
    gateway = None
    if "gateway" in data_dict:
        gateway = _load_gateway(data_dict["gateway"], f"{where}: gateway")
    tools_file = _load_path(data_dict.get("tools_file"), "tools_file", base_dir, where)
    if gateway is not None and gateway.url is None and tools_file is None:
        raise ConfigError(f"{where}: needs 'gateway.url' or 'tools_file' to read tools from")
    resource_server_by_name_dict = _load_resource_server_dict(
        data_dict.get("resource_servers", {}), gateway, tools_file, where)

    rights_policy = None
    policy_file = _load_path(data_dict.get("policy_file"), "policy_file", base_dir, where)
    if policy_file is not None:
        try:
            rights_policy = load_rights_policy(policy_file)
        except (OSError, RightsPolicyError) as error:
            raise ConfigError(f"{where}: policy_file: {error}") from None

    max_lifetime_seconds = data_dict["max_lifetime_seconds"]
    # bool is an int subclass: reject it explicitly
    if (isinstance(max_lifetime_seconds, bool) or not isinstance(max_lifetime_seconds, int)
            or max_lifetime_seconds <= 0):
        raise ConfigError(f"{where}: 'max_lifetime_seconds' must be a positive integer")

    session_secret = _read_secret(_get_str(data_dict, "session_secret_env", where), where)
    if len(session_secret) < _SESSION_SECRET_MIN_LENGTH:
        raise ConfigError(f"{where}: the session secret must have at least "
                          f"{_SESSION_SECRET_MIN_LENGTH} characters")
    idp = _load_idp(data_dict["idp"], f"{where}: idp")
    client_by_id_dict = _load_client_dict(data_dict.get("clients", []), where)
    audit_fail_closed = data_dict.get("audit_fail_closed", False)
    if not isinstance(audit_fail_closed, bool):
        raise ConfigError(f"{where}: 'audit_fail_closed' must be a boolean")
    return IssuerConfig(public_url, signing_key_list, gateway, resource_server_by_name_dict,
                        tools_file, rights_policy, max_lifetime_seconds, session_secret, idp,
                        client_by_id_dict, audit_fail_closed)


def _load_signing_key_list(value, base_dir, where):
    """Validate the signing key entries and read their private keys."""
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{where}: 'signing_keys' must be a non-empty list")
    signing_key_list = []
    for index, entry_dict in enumerate(value):
        entry_where = f"{where}: signing_keys[{index}]"
        _check_object(entry_dict, {"root_key_id"},
                      {"private_key_file", "private_key_env", "active"}, entry_where)
        root_key_id = entry_dict["root_key_id"]
        if (isinstance(root_key_id, bool) or not isinstance(root_key_id, int)
                or not 0 <= root_key_id <= _ROOT_KEY_ID_MAX):
            raise ConfigError(f"{entry_where}: 'root_key_id' must be an integer in "
                              "[0, 2^32 - 1]")
        if any(signing_key.root_key_id == root_key_id for signing_key in signing_key_list):
            raise ConfigError(f"{entry_where}: root_key_id {root_key_id} is used twice")
        is_active = entry_dict.get("active", False)
        if not isinstance(is_active, bool):
            raise ConfigError(f"{entry_where}: 'active' must be a boolean")
        if ("private_key_file" in entry_dict) == ("private_key_env" in entry_dict):
            raise ConfigError(f"{entry_where}: needs exactly one of 'private_key_file' and "
                              "'private_key_env'")
        key_path = _load_path(entry_dict.get("private_key_file"), "private_key_file", base_dir,
                              entry_where)
        env_name = entry_dict.get("private_key_env")
        if key_path is None and not isinstance(env_name, str):
            raise ConfigError(f"{entry_where}: 'private_key_env' must be a string")
        try:
            signing_key_list.append(load_signing_key(root_key_id, key_path, env_name, is_active,
                                                     entry_where))
        except SigningKeyError as error:
            raise ConfigError(str(error)) from None
    active_count = sum(signing_key.is_active for signing_key in signing_key_list)
    if active_count != 1:
        raise ConfigError(f"{where}: exactly one signing key must be active, found "
                          f"{active_count}")
    return signing_key_list


def _load_gateway(entry_dict, where):
    """Validate the gateway entry."""
    _check_object(entry_dict, {"public_base_url"}, {"url"}, where)
    public_base_url = _load_canonical_url(entry_dict["public_base_url"], "public_base_url",
                                          where)
    url = entry_dict.get("url")
    if url is not None:
        url = _load_http_url(url, "url", where).rstrip("/")
    return GatewayConfig(public_base_url, url)


def _load_resource_server_dict(value, gateway, tools_file, where):
    """Validate the resource server entries; return them by server name."""
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: 'resource_servers' must map server names to entries")
    resource_server_by_name_dict = {}
    for name, entry_dict in value.items():
        entry_where = f"{where}: resource_servers.{name}"
        if not name:
            raise ConfigError(f"{where}: resource server names must be non-empty")
        _check_object(entry_dict, {"resource"}, {"url"}, entry_where)
        resource_uri = _load_canonical_url(entry_dict["resource"], "resource", entry_where)
        if _get_gateway_server_name(gateway, resource_uri) is not None:
            raise ConfigError(f"{entry_where}: 'resource' is a gateway server's URI")
        if any(other.resource_uri == resource_uri
               for other in resource_server_by_name_dict.values()):
            raise ConfigError(f"{entry_where}: resource {resource_uri!r} is used twice")
        url = entry_dict.get("url")
        if url is not None:
            url = _load_http_url(url, "url", entry_where)
        elif tools_file is None:
            raise ConfigError(f"{entry_where}: needs 'url' or a 'tools_file' to read tools from")
        resource_server_by_name_dict[name] = ResourceServerConfig(name, resource_uri, url)

    return resource_server_by_name_dict


def _get_gateway_server_name(gateway, resource_uri):
    """Return the gateway server named by a resource URI, or None."""
    if gateway is None:
        return None
    prefix = f"{gateway.public_base_url}/"
    if not resource_uri.startswith(prefix) or not resource_uri.endswith("/mcp"):
        return None
    server_name = resource_uri[len(prefix):-len("/mcp")]
    if not server_name or "/" in server_name:
        return None
    return server_name


def _load_http_url(value, key, where):
    """Validate an http(s) URL the issuer connects to."""
    if not isinstance(value, str) or not value.startswith(("http://", "https://")):
        raise ConfigError(f"{where}: '{key}' must be an http(s) URL")
    return value


def _load_idp(entry_dict, where):
    """Validate the IdP entry and read its client secret."""
    _check_object(entry_dict, {"issuer", "client_id", "client_secret_env"}, {"groups_claim"},
                  where)
    issuer = entry_dict["issuer"]
    if not isinstance(issuer, str) or not issuer.startswith(("http://", "https://")):
        raise ConfigError(f"{where}: 'issuer' must be an http(s) URL")
    client_id = _get_str(entry_dict, "client_id", where)
    groups_claim = entry_dict.get("groups_claim", "groups")
    if not isinstance(groups_claim, str) or not groups_claim:
        raise ConfigError(f"{where}: 'groups_claim' must be a non-empty string")
    client_secret = _read_secret(_get_str(entry_dict, "client_secret_env", where), where)
    return IdpConfig(issuer, client_id, client_secret, groups_claim)


def _read_secret(env_name, where):
    """Return the value of a secret's environment variable, which must be set."""
    secret = os.environ.get(env_name)
    if not secret:
        raise ConfigError(f"{where}: environment variable {env_name} is not set")
    return secret


def _load_client_dict(value, where):
    """Validate the pre-registered clients; return them by client id."""
    if not isinstance(value, list):
        raise ConfigError(f"{where}: 'clients' must be a list")
    client_by_id_dict = {}
    for index, entry_dict in enumerate(value):
        entry_where = f"{where}: clients[{index}]"
        _check_object(entry_dict, {"client_id", "name", "redirect_uris"}, set(), entry_where)
        client_id = _get_str(entry_dict, "client_id", entry_where)
        if client_id in client_by_id_dict:
            raise ConfigError(f"{entry_where}: client_id {client_id!r} is used twice")
        redirect_uri_list = entry_dict["redirect_uris"]
        if not isinstance(redirect_uri_list, list) or not redirect_uri_list:
            raise ConfigError(f"{entry_where}: 'redirect_uris' must be a non-empty list")
        for redirect_uri in redirect_uri_list:
            if not is_allowed_redirect_uri(redirect_uri):
                raise ConfigError(f"{entry_where}: redirect URI {redirect_uri!r} must be "
                                  "https, or http on a loopback host, without fragment")
        client_by_id_dict[client_id] = ClientConfig(
            client_id, _get_str(entry_dict, "name", entry_where), list(redirect_uri_list))
    return client_by_id_dict


def is_allowed_redirect_uri(value):
    """Return whether value is an https or loopback http URI without fragment.

    Loopback hosts: `127.0.0.1`, `[::1]`, `localhost` (RFC 8252).
    """
    if not isinstance(value, str) or "#" in value:
        return False
    parsed = urlsplit(value)
    try:
        hostname = parsed.hostname
        _ = parsed.port  # ValueError on an invalid port
    except ValueError:
        return False
    if not hostname:
        return False
    return parsed.scheme == "https" or (parsed.scheme == "http"
                                        and hostname in _LOOPBACK_HOST_SET)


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


def _load_path(value, key, base_dir, where):
    """Return value as a path relative to base_dir, or None if not set."""
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where}: '{key}' must be a non-empty string")
    return base_dir / value


def _get_str(entry_dict, key, where):
    """Return entry_dict[key], which must be a non-empty string."""
    value = entry_dict[key]
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where}: '{key}' must be a non-empty string")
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
