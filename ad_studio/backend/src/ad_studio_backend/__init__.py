"""
Intention:
    Backend package of ad_studio: serves the HTTP API defined in
    `ad_studio_backend.app`.

Implementation details:
    - `main` is the `ad-studio-backend` console script; it runs uvicorn on
      the app object, host and port from `AD_STUDIO_HOST` / `AD_STUDIO_PORT`
      (defaults 127.0.0.1:8000).

Usage tips:
    uv run ad-studio-backend
    AD_STUDIO_PORT=9000 uv run ad-studio-backend
"""

import os

import uvicorn


def main():
    """Run the API server."""
    uvicorn.run(
        "ad_studio_backend.app:app",
        host=os.environ.get("AD_STUDIO_HOST", "127.0.0.1"),
        port=int(os.environ.get("AD_STUDIO_PORT", "8000")),
    )
