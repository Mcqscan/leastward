"""
Intention:
    Tests for loading the gateway configuration: a valid file (including
    the issuer `catalog` flag, and the resource URIs and resource metadata
    URLs built from `public_base_url`), and the `ConfigError`s for shared
    root key ids,
    issuers naming unknown servers, unknown keys, invalid root key ids,
    path-unsafe server names, invalid public keys, unset bearer token
    variables, a non-boolean `catalog`, a missing or non-canonical
    `public_base_url` or `authorization_server`, an invalid
    `authorizer_max_time_ms` (its default and a set value are loaded), and
    the `listing_constraint_*` settings (defaults, set values, invalid
    types), and `budget_ledger` (absent, in memory, SQLite with its
    defaults and set values, opened as the matching store; invalid types,
    paths, timeouts, intervals, keys of SQLite on a memory ledger).

Implementation details:
    - starts from the `config_dict` fixture of `tests/conftest.py` (which
      needs the upstream server only for its URL) and breaks one field per
      test.

Usage tips:
    uv run pytest tests/test_config.py -v
"""

from datetime import timedelta

import pytest
from leastward.budgets import InMemoryLedger, SqliteLedger
from leastward.tool_schema.tool_schema import AUTHORIZER_MAX_TIME
from leastward_gateway.config_loader import BudgetLedgerConfig, ConfigError, load_config


def test_valid_config(config_dict, write_config):
    config = load_config(write_config(config_dict))
    assert config.issuer_by_key_id_dict[1].server_set == {"orders", "billing"}
    assert config.server_by_name_dict["billing"].passthrough is True
    assert config.server_by_name_dict["orders"].passthrough is False
    assert config.issuer_by_key_id_dict[1].catalog is True
    assert config.issuer_by_key_id_dict[2].catalog is False
    assert config.get_resource_uri("orders") == "https://gateway.example/orders/mcp"
    assert config.authorization_server == "https://issuer.example"
    assert "upstream-secret" not in repr(config)


@pytest.mark.parametrize(("public_base_url", "metadata_url"), [
    ("http://127.0.0.1:8100",
     "http://127.0.0.1:8100/.well-known/oauth-protected-resource/orders/mcp"),
    ("https://gateway.example/prefix",
     "https://gateway.example/.well-known/oauth-protected-resource/prefix/orders/mcp"),
])
def test_valid_public_base_url(config_dict, write_config, public_base_url, metadata_url):
    config_dict["public_base_url"] = public_base_url
    config = load_config(write_config(config_dict))
    assert config.get_resource_uri("orders") == f"{public_base_url}/orders/mcp"
    assert config.get_resource_metadata_url("orders") == metadata_url


NON_CANONICAL_URL_LIST = [
    "https://gateway.example/",
    "HTTPS://gateway.example",
    "https://Gateway.example",
    "https://user@gateway.example",
    "https://gateway.example?x=1",
    "https://gateway.example#x",
    "https://gateway.example:port",
    "ftp://gateway.example",
    "https://",
    42,
]


@pytest.mark.parametrize("key", ["public_base_url", "authorization_server"])
@pytest.mark.parametrize("value", NON_CANONICAL_URL_LIST)
def test_non_canonical_url(config_dict, write_config, key, value):
    config_dict[key] = value
    with pytest.raises(ConfigError, match=f"'{key}' must be a canonical"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("key", ["public_base_url", "authorization_server"])
def test_missing_url(config_dict, write_config, key):
    del config_dict[key]
    with pytest.raises(ConfigError, match="missing keys"):
        load_config(write_config(config_dict))


def test_non_boolean_catalog(config_dict, write_config):
    config_dict["issuers"]["other"]["catalog"] = "yes"
    with pytest.raises(ConfigError, match="'catalog' must be a boolean"):
        load_config(write_config(config_dict))


def test_shared_root_key_id(config_dict, write_config):
    config_dict["issuers"]["other"]["root_key_id"] = 1
    with pytest.raises(ConfigError, match="share root_key_id"):
        load_config(write_config(config_dict))


def test_issuer_with_unknown_server(config_dict, write_config):
    config_dict["issuers"]["other"]["servers"] = ["nowhere"]
    with pytest.raises(ConfigError, match="unknown servers"):
        load_config(write_config(config_dict))


def test_unknown_key(config_dict, write_config):
    config_dict["servers"]["orders"]["passthru"] = True
    with pytest.raises(ConfigError, match="unknown keys"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("root_key_id", [True, -1, 2**32, "1"])
def test_invalid_root_key_id(config_dict, write_config, root_key_id):
    config_dict["issuers"]["other"]["root_key_id"] = root_key_id
    # True == 1 would also collide with issuer's id: match the type error
    with pytest.raises(ConfigError, match="'root_key_id' must be an integer"):
        load_config(write_config(config_dict))


def test_path_unsafe_server_name(config_dict, write_config):
    config_dict["servers"]["a/b"] = config_dict["servers"].pop("billing")
    config_dict["issuers"]["issuer"]["servers"] = ["orders"]
    config_dict["issuers"]["other"]["servers"] = ["a/b"]
    with pytest.raises(ConfigError, match="name must only use"):
        load_config(write_config(config_dict))


def test_invalid_public_key(config_dict, write_config):
    config_dict["issuers"]["other"]["public_key"] = "ed25519/zz"
    with pytest.raises(ConfigError, match="public_key"):
        load_config(write_config(config_dict))


def test_unset_bearer_token_variable(config_dict, write_config, monkeypatch):
    monkeypatch.delenv("LW_GATEWAY_TEST_UPSTREAM_TOKEN")
    with pytest.raises(ConfigError, match="is not set"):
        load_config(write_config(config_dict))


def test_authorizer_max_time(config_dict, write_config):
    assert load_config(write_config(config_dict)).authorizer_max_time == AUTHORIZER_MAX_TIME
    config_dict["authorizer_max_time_ms"] = 50
    assert load_config(write_config(config_dict)).authorizer_max_time == timedelta(
        milliseconds=50)


@pytest.mark.parametrize("value", [0, -1, True, "20", 1.5, None])
def test_invalid_authorizer_max_time(config_dict, write_config, value):
    config_dict["authorizer_max_time_ms"] = value
    with pytest.raises(ConfigError, match="'authorizer_max_time_ms' must be a positive"):
        load_config(write_config(config_dict))


def test_listing_settings(config_dict, write_config):
    config = load_config(write_config(config_dict))
    assert config.listing_constraint_description is True
    assert config.listing_constraint_keywords is True
    assert config.listing_constraint_description_max_length == 600

    config_dict.update({"listing_constraint_description": False,
                        "listing_constraint_keywords": False,
                        "listing_constraint_description_max_length": 200})
    config = load_config(write_config(config_dict))
    assert config.listing_constraint_description is False
    assert config.listing_constraint_keywords is False
    assert config.listing_constraint_description_max_length == 200


@pytest.mark.parametrize(("key", "value", "message"), [
    ("listing_constraint_description", "yes", "must be a boolean"),
    ("listing_constraint_keywords", 1, "must be a boolean"),
    ("listing_constraint_description_max_length", 0, "must be a positive integer"),
    ("listing_constraint_description_max_length", True, "must be a positive integer"),
    ("listing_constraint_description_max_length", "600", "must be a positive integer"),
])
def test_invalid_listing_settings(config_dict, write_config, key, value, message):
    config_dict[key] = value
    with pytest.raises(ConfigError, match=f"'{key}' {message}"):
        load_config(write_config(config_dict))


def test_no_budget_ledger_by_default(config_dict, write_config):
    assert load_config(write_config(config_dict)).budget_ledger is None


def test_memory_budget_ledger(config_dict, write_config):
    config_dict["budget_ledger"] = {"type": "memory"}

    ledger_config = load_config(write_config(config_dict)).budget_ledger

    assert ledger_config == BudgetLedgerConfig("memory", None, 5.0, 3600)
    assert isinstance(ledger_config.open(), InMemoryLedger)


def test_sqlite_budget_ledger(config_dict, write_config, tmp_path):
    path = str(tmp_path / "budgets.sqlite3")
    config_dict["budget_ledger"] = {"type": "sqlite", "path": path, "timeout_seconds": 0.5,
                                    "cleanup_seconds": 60}

    ledger_config = load_config(write_config(config_dict)).budget_ledger
    ledger = ledger_config.open()

    assert ledger_config == BudgetLedgerConfig("sqlite", path, 0.5, 60)
    assert isinstance(ledger, SqliteLedger)
    assert (ledger.path, ledger.timeout) == (path, 0.5)


@pytest.mark.parametrize(("entry_dict", "message"), [
    ("memory", "must be an object"),
    ({}, "missing keys ['type']"),
    ({"type": "redis"}, "'type' must be one of"),
    ({"type": "memory", "size": 3}, "unknown keys ['size']"),
    ({"type": "memory", "path": "x.sqlite3"}, "only apply to type 'sqlite'"),
    ({"type": "memory", "timeout_seconds": 1}, "only apply to type 'sqlite'"),
    ({"type": "sqlite"}, "needs 'path'"),
    ({"type": "sqlite", "path": ""}, "needs 'path'"),
    ({"type": "sqlite", "path": "x", "timeout_seconds": 0}, "'timeout_seconds' must be"),
    ({"type": "sqlite", "path": "x", "timeout_seconds": True}, "'timeout_seconds' must be"),
    ({"type": "sqlite", "path": "x", "timeout_seconds": "5"}, "'timeout_seconds' must be"),
    ({"type": "memory", "cleanup_seconds": 0}, "'cleanup_seconds' must be"),
    ({"type": "memory", "cleanup_seconds": 1.5}, "'cleanup_seconds' must be"),
    ({"type": "memory", "cleanup_seconds": True}, "'cleanup_seconds' must be"),
])
def test_invalid_budget_ledger(config_dict, write_config, entry_dict, message):
    config_dict["budget_ledger"] = entry_dict

    with pytest.raises(ConfigError, match="budget_ledger") as error_info:
        load_config(write_config(config_dict))

    assert message in str(error_info.value)
