"""
Intention:
    Tests for loading the gateway configuration: a valid file, and the
    `ConfigError`s for shared root key ids, issuers naming unknown servers,
    unknown keys, invalid root key ids, path-unsafe server names, invalid
    public keys and unset bearer token variables.

Implementation details:
    - starts from the `config_dict` fixture of `tests/conftest.py` (which
      needs the upstream server only for its URL) and breaks one field per
      test.

Usage tips:
    uv run pytest tests/test_config.py -v
"""

import pytest

from agentdiet_gateway.config import ConfigError, load_config


def test_valid_config(config_dict, write_config):
    config = load_config(write_config(config_dict))
    assert config.issuer_by_key_id_dict[1].server_set == {"orders", "billing"}
    assert config.server_by_name_dict["billing"].passthrough is True
    assert config.server_by_name_dict["orders"].passthrough is False
    assert "upstream-secret" not in repr(config)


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
    # True == 1 would also collide with studio's id: match the type error
    with pytest.raises(ConfigError, match="'root_key_id' must be an integer"):
        load_config(write_config(config_dict))


def test_path_unsafe_server_name(config_dict, write_config):
    config_dict["servers"]["a/b"] = config_dict["servers"].pop("billing")
    config_dict["issuers"]["studio"]["servers"] = ["orders"]
    config_dict["issuers"]["other"]["servers"] = ["a/b"]
    with pytest.raises(ConfigError, match="name must only use"):
        load_config(write_config(config_dict))


def test_invalid_public_key(config_dict, write_config):
    config_dict["issuers"]["other"]["public_key"] = "ed25519/zz"
    with pytest.raises(ConfigError, match="public_key"):
        load_config(write_config(config_dict))


def test_unset_bearer_token_variable(config_dict, write_config, monkeypatch):
    monkeypatch.delenv("AD_GATEWAY_TEST_UPSTREAM_TOKEN")
    with pytest.raises(ConfigError, match="is not set"):
        load_config(write_config(config_dict))
