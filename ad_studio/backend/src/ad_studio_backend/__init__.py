"""
Intention:
    Backend package of ad_studio: serves the HTTP API defined in
    `ad_studio_backend.app`, optionally with a local JSON config file that
    holds the root key pair.

Implementation details:
    - `main` is the `ad-studio-backend` console script; it runs uvicorn on
      the app object, host and port from `AD_STUDIO_HOST` / `AD_STUDIO_PORT`
      (defaults 127.0.0.1:8000).
    - `--config PATH` sets `AD_STUDIO_CONFIG` for the server process, which
      `keys.py` reads (no reload worker, so the same process sees it).

Usage tips:
    uv run ad-studio-backend
    uv run ad-studio-backend --config config.local.json
    AD_STUDIO_PORT=9000 uv run ad-studio-backend
"""

import argparse
import os
from pathlib import Path

import uvicorn


def main():
    """Run the API server."""
    parser = argparse.ArgumentParser(prog="ad-studio-backend")
    parser.add_argument("--config", type=Path,
                        help="local JSON config with root_private_key / root_public_key "
                             "/ root_key_id")
    args = parser.parse_args()
    if args.config is not None:
        if not args.config.is_file():
            parser.error(f"config file not found: {args.config}")
        os.environ["AD_STUDIO_CONFIG"] = str(args.config.resolve())
    uvicorn.run(
        "ad_studio_backend.app:app",
        host=os.environ.get("AD_STUDIO_HOST", "127.0.0.1"),
        port=int(os.environ.get("AD_STUDIO_PORT", "8000")),
    )
