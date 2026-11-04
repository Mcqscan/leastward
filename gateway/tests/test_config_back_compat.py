"""
Intention:
    Tests for loading the back compatibility settings of a server (servers
    on revisions before 2026-07-28): the accepted protocol revisions
    (`protocol_versions`: default 2026-07-28, so no `handshake` settings;
    handshake revisions kept newest first; refused when mixed, 2024-11-05,
    unknown or empty) and the agent session settings (`session`, limits:
    positive integers, per-user limit at most the server limit, validated
    for 2026-07-28 servers too).

Implementation details:
    - starts from the `config_dict` fixture of `tests/conftest.py` and
      changes server `orders` only.

Usage tips:
    uv run pytest tests/test_config_back_compat.py -v
"""

import pytest
from agentdiet_gateway.config_loader import ConfigError, load_config


def _load_orders(config_dict, write_config):
    return load_config(write_config(config_dict)).server_by_name_dict["orders"]


def test_server_defaults_to_2026_07_28(config_dict, write_config):
    server = _load_orders(config_dict, write_config)
    assert server.handshake is None
    assert server.uses_handshake is False


def test_session_settings_of_2026_07_28_server_are_ignored(config_dict, write_config):
    config_dict["servers"]["orders"].update({"protocol_versions": ["2026-07-28"],
                                             "session": "shared", "max_sessions": 50})
    assert _load_orders(config_dict, write_config).handshake is None


def test_handshake_defaults(config_dict, write_config):
    config_dict["servers"]["orders"]["protocol_versions"] = ["2025-11-25"]
    handshake = _load_orders(config_dict, write_config).handshake
    assert (handshake.protocol_versions, handshake.session, handshake.max_sessions,
            handshake.max_sessions_per_user, handshake.session_idle_seconds) == (
        ("2025-11-25",), "per_token", 100, 10, 600)


def test_handshake_settings(config_dict, write_config):
    config_dict["servers"]["orders"].update({
        "protocol_versions": ["2025-06-18", "2025-11-25", "2025-06-18"], "session": "shared",
        "max_sessions": 5, "max_sessions_per_user": 5, "session_idle_seconds": 30})
    server = _load_orders(config_dict, write_config)
    assert server.uses_handshake is True
    assert (server.handshake.protocol_versions, server.handshake.session,
            server.handshake.max_sessions, server.handshake.max_sessions_per_user,
            server.handshake.session_idle_seconds) == (
        ("2025-11-25", "2025-06-18"), "shared", 5, 5, 30)


@pytest.mark.parametrize(("protocol_versions", "message"), [
    (["2026-07-28", "2025-11-25"], "cannot mix 2026-07-28 with handshake revisions"),
    (["2024-11-05"], "2024-11-05 is not supported"),
    (["2025-11-25", "2024-11-05"], "2024-11-05 is not supported"),
    (["2025-12-01"], "unknown protocol revisions"),
    ([], "must be a non-empty list"),
    ("2025-11-25", "must be a non-empty list"),
    ([20251125], "must be a non-empty list"),
])
def test_invalid_protocol_versions(config_dict, write_config, protocol_versions, message):
    config_dict["servers"]["orders"]["protocol_versions"] = protocol_versions
    with pytest.raises(ConfigError, match=message):
        load_config(write_config(config_dict))


def test_invalid_session_mode(config_dict, write_config):
    config_dict["servers"]["orders"]["session"] = "per_user"
    with pytest.raises(ConfigError, match="'session' must be one of"):
        load_config(write_config(config_dict))


@pytest.mark.parametrize("key", ["max_sessions", "max_sessions_per_user",
                                 "session_idle_seconds"])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, "5"])
def test_invalid_session_limit(config_dict, write_config, key, value):
    config_dict["servers"]["orders"][key] = value
    with pytest.raises(ConfigError, match=f"'{key}' must be a positive integer"):
        load_config(write_config(config_dict))


def test_per_user_limit_above_server_limit(config_dict, write_config):
    config_dict["servers"]["orders"].update({"max_sessions": 5, "max_sessions_per_user": 6})
    with pytest.raises(ConfigError, match="at most 'max_sessions'"):
        load_config(write_config(config_dict))
