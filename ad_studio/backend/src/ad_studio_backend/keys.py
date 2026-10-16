"""
Intention:
    Load the Biscuit root keys the ad_studio backend works with: the root
    private key, only for deployments that issue grants, and the root public
    key, needed to verify tokens before attenuating them.

Implementation details:
    - `AD_STUDIO_ROOT_KEY_FILE`: path to a file holding the root private key
      as `ed25519-private/<hex>`. When set, issuing is enabled and the public
      key is derived from it. The key is never accepted from or returned to
      API clients.
    - `AD_STUDIO_ROOT_PUBLIC_KEY`: `ed25519/<hex>`, for attenuate-only
      deployments (no private key on the server). Ignored when a private key
      file is configured.
    - both are read on each call, so tests can change the environment and
      key rotation needs no restart. A configured but unreadable or invalid
      key raises `KeyConfigError`.

Usage tips:
    # create a key file (keep it out of git, readable by the server only)
    uv run python -c "from biscuit_auth import KeyPair; print(repr(KeyPair().private_key))" \\
        > root.key && chmod 600 root.key
    AD_STUDIO_ROOT_KEY_FILE=root.key uv run ad-studio-backend
"""

import os
from pathlib import Path

from biscuit_auth import KeyPair, PrivateKey, PublicKey


class KeyConfigError(Exception):
    """a root key is configured but cannot be loaded."""


def load_root_private_key():
    """return the configured root PrivateKey, or None if issuing is off."""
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
    if private_key is not None:
        return KeyPair.from_private_key(private_key).public_key
    value = os.environ.get("AD_STUDIO_ROOT_PUBLIC_KEY")
    if not value:
        return None
    try:
        return PublicKey(value.strip())
    except ValueError as error:
        raise KeyConfigError(f"invalid AD_STUDIO_ROOT_PUBLIC_KEY: {error}") from None
