"""
Intention:
    Load the Biscuit root keys the ad_studio backend works with: the root
    private key, only for deployments that issue grants, the root public
    key, needed to verify tokens before attenuating them, and the root key
    id put on every token the backend signs, so verifiers such as ad_gateway
    can pick the matching public key. Keys come either from a local JSON
    config file or from per-key environment variables.

Implementation details:
    - `AD_STUDIO_CONFIG`: path to a JSON config file with
      `root_private_key` (`ed25519-private/<hex>`) and/or `root_public_key`
      (`ed25519/<hex>`), and optionally `root_key_id` (integer). When set,
      keys come only from this file and the variables below are ignored.
      With both keys, the public key must match the private one.
      `ad-studio-backend --config <path>` sets it.
    - `AD_STUDIO_ROOT_KEY_FILE`: path to a file holding the root private key
      as `ed25519-private/<hex>`. When set, issuing is enabled and the public
      key is derived from it.
    - `AD_STUDIO_ROOT_PUBLIC_KEY`: `ed25519/<hex>`, for attenuate-only
      deployments (no private key on the server). Ignored when a private key
      file is configured.
    - `AD_STUDIO_ROOT_KEY_ID`: the root key id, an integer in [0, 2^32).
      Optional: without it, signed tokens carry no key id (ad_gateway then
      refuses them).
    - the private key is never accepted from or returned to API clients.
    - everything is read on each call, so tests can change the environment
      and key rotation needs no restart. A configured but unreadable or
      invalid key raises `KeyConfigError`; messages never include key
      material.

Usage tips:
    # create a local config with a fresh key pair (keep it out of git)
    uv run python -c "import json; from biscuit_auth import KeyPair; k = KeyPair(); \\
        print(json.dumps({'root_private_key': repr(k.private_key), \\
                          'root_public_key': repr(k.public_key)}, indent=2))" \\
        > config.local.json && chmod 600 config.local.json
    uv run ad-studio-backend --config config.local.json

    # or a key file only
    AD_STUDIO_ROOT_KEY_FILE=root.key AD_STUDIO_ROOT_KEY_ID=1 uv run ad-studio-backend
"""

import json
import os
from pathlib import Path

from biscuit_auth import KeyPair, PrivateKey, PublicKey

# Biscuit root key ids are 32-bit unsigned integers
_MAX_ROOT_KEY_ID = 2**32 - 1


class KeyConfigError(Exception):
    """a root key is configured but cannot be loaded."""


def _load_config():
    """return the config file's content as a dict, or None if not set."""
    path = os.environ.get("AD_STUDIO_CONFIG")
    if not path:
        return None
    try:
        config = json.loads(Path(path).read_text(encoding="utf-8"))
    # OSError: unreadable file; ValueError: invalid JSON or non-UTF-8 content
    except (OSError, ValueError) as error:
        raise KeyConfigError(f"cannot load config from {path}: "
                             f"{type(error).__name__}") from None
    if not isinstance(config, dict):
        raise KeyConfigError(f"config {path} must be a JSON object")
    return config


def _parse_config_key(config, name, key_class):
    value = config.get(name)
    if value is None:
        return None
    try:
        return key_class(value.strip())
    # AttributeError: not a string
    except (AttributeError, ValueError):
        raise KeyConfigError(f"invalid {name} in config") from None


def load_root_private_key():
    """return the configured root PrivateKey, or None if issuing is off."""
    config = _load_config()
    if config is not None:
        return _parse_config_key(config, "root_private_key", PrivateKey)
    path = os.environ.get("AD_STUDIO_ROOT_KEY_FILE")
    if not path:
        return None
    try:
        return PrivateKey(Path(path).read_text(encoding="utf-8").strip())
    # OSError: unreadable file; ValueError: invalid key or non-UTF-8 content
    except (OSError, ValueError) as error:
        # the message never includes the file content
        raise KeyConfigError(f"cannot load root private key from {path}: "
                             f"{type(error).__name__}") from None


def load_root_public_key():
    """return the root PublicKey, or None if no key is configured."""
    private_key = load_root_private_key()
    derived_key = (KeyPair.from_private_key(private_key).public_key
                   if private_key is not None else None)
    config = _load_config()
    if config is not None:
        public_key = _parse_config_key(config, "root_public_key", PublicKey)
        if derived_key is None:
            return public_key
        if public_key is not None and repr(public_key) != repr(derived_key):
            raise KeyConfigError("root_public_key in config does not match root_private_key")
        return derived_key
    if derived_key is not None:
        return derived_key
    value = os.environ.get("AD_STUDIO_ROOT_PUBLIC_KEY")
    if not value:
        return None
    try:
        return PublicKey(value.strip())
    except ValueError as error:
        raise KeyConfigError(f"invalid AD_STUDIO_ROOT_PUBLIC_KEY: {error}") from None


def load_root_key_id():
    """return the root key id to put on signed tokens, or None if not set."""
    config = _load_config()
    if config is not None:
        root_key_id = config.get("root_key_id")
        name = "root_key_id in config"
    else:
        value = os.environ.get("AD_STUDIO_ROOT_KEY_ID")
        if not value:
            return None
        try:
            root_key_id = int(value.strip())
        except ValueError:
            raise KeyConfigError("AD_STUDIO_ROOT_KEY_ID must be an integer") from None
        name = "AD_STUDIO_ROOT_KEY_ID"
    if root_key_id is None:
        return None
    # bool is an int subclass: reject it explicitly
    if (isinstance(root_key_id, bool) or not isinstance(root_key_id, int)
            or not 0 <= root_key_id <= _MAX_ROOT_KEY_ID):
        raise KeyConfigError(f"{name} must be an integer in [0, {_MAX_ROOT_KEY_ID}]")
    return root_key_id
