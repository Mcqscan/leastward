"""
Intention:
    HTTP API of ad_studio: the integration point for configuring Biscuit
    grants and caveats on MCP (Model Context Protocol) tool calls, built on
    the `agentdiet` framework. Third parties call it directly (OpenAPI spec
    at `/openapi.json`) or through the ad_studio frontend. Currently only a
    health endpoint; caveat endpoints come later.

Implementation details:
    - FastAPI app object `app`; served by uvicorn (see `main` in
      `ad_studio_backend/__init__.py`).
    - `agentdiet` is a local editable dependency (`../../ad_framework_python`).

Usage tips:
    uv run ad-studio-backend                         # serve on 127.0.0.1:8000
    uv run uvicorn ad_studio_backend.app:app --reload
    curl http://127.0.0.1:8000/health
    open http://127.0.0.1:8000/docs                  # interactive API docs
"""

from fastapi import FastAPI

app = FastAPI(title="ad_studio API", version="0.1.0")


@app.get("/health")
def get_health():
    """Report that the API is up."""
    return {"status": "ok"}
