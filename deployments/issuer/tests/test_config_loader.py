"""
Intention:
    Tests for loading the issuer configuration: a valid file (keys, paths
    resolved against the config directory, resource URI <-> server name
    mapping, IdP secret kept out of `repr`), and the `ConfigError`s for
    unknown keys, non-canonical URLs, signing key mistakes (none or two
    active, duplicate ids, both or neither key source, unset variable,
    non-Ed25519 or unreadable key), missing tool sources, invalid lifetimes,
    unset or short session secret, unset IdP secret, bad redirect URIs,
    duplicate clients and an invalid rights policy.

Implementation details:
    - starts from the `config_dict` fixture of `tests/conftest.py` and breaks
      one field per test.

Usage tips:
    uv run pytest tests/test_config_loader.py -v
"""

import pytest
from leastward.biscuit import KeyPair
from leastward_issuer.config_loader import ConfigError, load_config


def test_valid_config(config_dict, write_config, signing_key_pair, tmp_path):
    config = load_config(write_config(config_dict))
    signing_key = config.get_active_signing_key()
    assert signing_key.root_key_id == 1
    assert repr(signing_key.public_key) == repr(signing_key_pair.public_key)
    assert config.tools_file == tmp_path / "tools.json"
    assert config.gateway.url is None
    assert config.rights_policy is None
    assert config.idp.groups_claim == "groups"
    assert config.client_by_id_dict["inspector"].redirect_uri_list == [
        "http://127.0.0.1:6274/oauth/callback"]
    assert "idp-secret" not in repr(config)
    assert "s" * 32 not in repr(config)
    assert "ed25519-private" not in repr(config)


def test_resource_uri_mapping(config_dict, write_config):
    config = load_config(write_config(config_dict))
    assert config.get_resource_uri("orders") == "https://gateway.example/orders/mcp"
    assert config.get_server_name("https://gateway.example/orders/mcp") == "orders"
    for resource_uri in ["https://gateway.example/orders/mcp/",
                         "https://gateway.example/a/b/mcp",
                         "https://gateway.example//mcp",
                         "https://other.example/orders/mcp",
                         "https://gateway.example/orders"]:
        assert config.get_server_name(resource_uri) is None


def test_key_from_environment(config_dict, write_config, monkeypatch):
    key_pair = KeyPair()
    monkeypatch.setenv("LW_ISSUER_TEST_KEY_2", repr(key_pair.private_key))
    config_dict["signing_keys"][0]["active"] = False
    config_dict["signing_keys"].append({"root_key_id": 2, "private_key_env":
                                        "LW_ISSUER_TEST_KEY_2", "active": True})
    config = load_config(write_config(config_dict))
    assert config.get_active_signing_key().root_key_id == 2
    assert len(config.signing_key_list) == 2


def test_unknown_key(config_dict, write_config):
    config_dict["gateway"]["base_url"] = "https://gateway.example"
    with pytest.raises(ConfigError, match="unknown keys"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("key", ["public_url", "gateway.public_base_url"])
@pytest.mark.parametrize("value", ["https://x.example/", "HTTPS://x.example",
                                   "https://X.example", "https://x.example?a=1", 1])
def test_non_canonical_url(config_dict, write_config, key, value):
    if key == "public_url":
        config_dict["public_url"] = value
    else:
        config_dict["gateway"]["public_base_url"] = value
    with pytest.raises(ConfigError, match="must be a canonical"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize(("change", "match"), [
    (lambda key_list: key_list[0].update(active=False), "exactly one signing key"),
    (lambda key_list: key_list.append(dict(key_list[0], root_key_id=2)),
     "exactly one signing key"),
    (lambda key_list: key_list.append(dict(key_list[0], active=False)), "used twice"),
    (lambda key_list: key_list[0].update(private_key_env="X"), "exactly one of"),
    (lambda key_list: key_list[0].pop("private_key_file"), "exactly one of"),
    (lambda key_list: key_list[0].update(root_key_id=-1), "'root_key_id' must be"),
    (lambda key_list: key_list[0].update(private_key_file="missing.key"),
     "cannot read private key"),
    (lambda key_list: key_list.clear(), "non-empty list"),
])
def test_signing_key_errors(config_dict, write_config, change, match):
    change(config_dict["signing_keys"])
    with pytest.raises(ConfigError, match=match):
        load_config(write_config(config_dict))


def test_unset_key_variable(config_dict, write_config):
    config_dict["signing_keys"][0] = {"root_key_id": 1, "private_key_env":
                                      "LW_ISSUER_TEST_UNSET", "active": True}
    with pytest.raises(ConfigError, match="LW_ISSUER_TEST_UNSET is not set"):
        load_config(write_config(config_dict))


def test_non_ed25519_key(config_dict, write_config, tmp_path):
    (tmp_path / "issuer-1.key").write_text("secp256r1-private/00")
    with pytest.raises(ConfigError, match="must hold an Ed25519 private key"):
        load_config(write_config(config_dict))


def test_invalid_key_is_not_echoed(config_dict, write_config, tmp_path):
    (tmp_path / "issuer-1.key").write_text("ed25519-private/zzsecretzz")
    with pytest.raises(ConfigError, match="invalid private key") as error_info:
        load_config(write_config(config_dict))
    assert "zzsecretzz" not in str(error_info.value)


def test_no_tool_source(config_dict, write_config):
    del config_dict["tools_file"]
    with pytest.raises(ConfigError, match="needs 'gateway.url' or 'tools_file'"):
        load_config(write_config(config_dict))


def test_gateway_url_is_a_tool_source(config_dict, write_config):
    del config_dict["tools_file"]
    config_dict["gateway"]["url"] = "http://127.0.0.1:8100/"
    assert load_config(write_config(config_dict)).gateway.url == "http://127.0.0.1:8100"


def test_resource_servers(config_dict, write_config):
    config_dict["resource_servers"] = {
        "notes": {"resource": "https://notes.example/mcp", "url": "http://10.0.0.5:8300/mcp"},
        "wiki": {"resource": "https://wiki.example/api/mcp"},
    }
    config = load_config(write_config(config_dict))

    assert config.resource_server_by_name_dict["notes"].url == "http://10.0.0.5:8300/mcp"
    assert config.resource_server_by_name_dict["wiki"].url is None
    assert config.get_resource_uri("notes") == "https://notes.example/mcp"
    assert config.get_server_name("https://notes.example/mcp") == "notes"
    assert config.get_server_name("https://wiki.example/api/mcp") == "wiki"
    # gateway servers still map, unless a resource server has the name
    assert config.get_server_name("https://gateway.example/orders/mcp") == "orders"
    assert config.get_server_name("https://gateway.example/notes/mcp") is None


def test_resource_servers_without_gateway(config_dict, write_config):
    del config_dict["gateway"]
    del config_dict["tools_file"]
    config_dict["resource_servers"] = {
        "notes": {"resource": "https://notes.example/mcp", "url": "http://10.0.0.5:8300/mcp"}}
    config = load_config(write_config(config_dict))

    assert config.gateway is None
    assert config.get_server_name("https://notes.example/mcp") == "notes"
    assert config.get_server_name("https://gateway.example/orders/mcp") is None
    assert config.get_resource_uri("orders") is None


def test_needs_gateway_or_resource_servers(config_dict, write_config):
    del config_dict["gateway"]
    with pytest.raises(ConfigError, match="needs 'gateway' or 'resource_servers'"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize(("resource_server_dict", "message"), [
    ({"notes": {"resource": "https://notes.example/mcp/"}}, "canonical"),
    ({"notes": {"resource": "https://gateway.example/notes/mcp"}}, "gateway server's URI"),
    ({"notes": {"resource": "https://notes.example/mcp"},
      "notes2": {"resource": "https://notes.example/mcp"}}, "used twice"),
    ({"notes": {"resource": "https://notes.example/mcp", "url": "ftp://notes"}}, "http"),
    ({"notes": {"resource": "https://notes.example/mcp", "token": "x"}}, "unknown keys"),
    ({"": {"resource": "https://notes.example/mcp"}}, "non-empty"),
    ([], "must map"),
])
def test_invalid_resource_servers(config_dict, write_config, resource_server_dict, message):
    config_dict["resource_servers"] = resource_server_dict
    with pytest.raises(ConfigError, match=message):
        load_config(write_config(config_dict))


def test_resource_server_needs_a_tool_source(config_dict, write_config):
    del config_dict["tools_file"]
    config_dict["gateway"]["url"] = "http://127.0.0.1:8100"
    config_dict["resource_servers"] = {"notes": {"resource": "https://notes.example/mcp"}}
    with pytest.raises(ConfigError, match="needs 'url' or a 'tools_file'"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("value", [0, -5, True, "3600"])
def test_invalid_max_lifetime(config_dict, write_config, value):
    config_dict["max_lifetime_seconds"] = value
    with pytest.raises(ConfigError, match="'max_lifetime_seconds' must be"):
        load_config(write_config(config_dict))


def test_unset_session_secret(config_dict, write_config, monkeypatch):
    monkeypatch.delenv("LW_ISSUER_TEST_SESSION_SECRET")
    with pytest.raises(ConfigError, match="LW_ISSUER_TEST_SESSION_SECRET is not set"):
        load_config(write_config(config_dict))


def test_short_session_secret(config_dict, write_config, monkeypatch):
    monkeypatch.setenv("LW_ISSUER_TEST_SESSION_SECRET", "too-short")
    with pytest.raises(ConfigError, match="at least 32 characters"):
        load_config(write_config(config_dict))


def test_unset_idp_secret(config_dict, write_config, monkeypatch):
    monkeypatch.delenv("LW_ISSUER_TEST_IDP_SECRET")
    with pytest.raises(ConfigError, match="LW_ISSUER_TEST_IDP_SECRET is not set"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("redirect_uri", [
    "https://client.example/callback",
    "http://localhost:3000/callback",
    "http://[::1]:3000/callback",
])
def test_valid_redirect_uri(config_dict, write_config, redirect_uri):
    config_dict["clients"][0]["redirect_uris"] = [redirect_uri]
    load_config(write_config(config_dict))


@pytest.mark.parametrize("redirect_uri", [
    "http://client.example/callback",
    "https://client.example/callback#x",
    "myapp:/callback",
    "/callback",
    "https://client.example:port/callback",
    42,
])
def test_invalid_redirect_uri(config_dict, write_config, redirect_uri):
    config_dict["clients"][0]["redirect_uris"] = [redirect_uri]
    with pytest.raises(ConfigError, match="redirect URI"):
        load_config(write_config(config_dict))


def test_duplicate_client(config_dict, write_config):
    config_dict["clients"].append(dict(config_dict["clients"][0]))
    with pytest.raises(ConfigError, match="used twice"):
        load_config(write_config(config_dict))


def test_rights_policy_is_loaded(config_dict, write_config, tmp_path):
    (tmp_path / "rights.json").write_text('{"default": [{"server": "orders", '
                                          '"tool": "query_orders"}]}')
    config_dict["policy_file"] = "rights.json"
    config = load_config(write_config(config_dict))
    assert config.rights_policy.default_tool_set == {("orders", "query_orders")}


def test_invalid_rights_policy(config_dict, write_config, tmp_path):
    (tmp_path / "rights.json").write_text('{"everyone": []}')
    config_dict["policy_file"] = "rights.json"
    with pytest.raises(ConfigError, match="policy_file: .*unknown keys"):
        load_config(write_config(config_dict))
