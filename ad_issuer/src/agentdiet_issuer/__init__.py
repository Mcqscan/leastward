"""agentdiet_issuer package root.

Intention:
    Root package of the `agentdiet-issuer` Python project, managed with uv:
    the issuer of AgentDiet Biscuit tokens, deployed by the operator of an
    ad_gateway beside it. Users sign in at the operator's identity provider
    (IdP) and narrow their token on a consent page; MCP (Model Context
    Protocol) clients obtain it through the MCP authorization flow (OAuth
    2.1, authorization code + PKCE). The root token never leaves the issuer.

Implementation details:
    - src layout (`src/agentdiet_issuer`), built with the `uv_build` backend.
    - modules: `config_loader` (configuration file), `keys` (signing keys,
      JWKS), `catalog` (tool schemas through the gateway, with internal
      catalog tokens), `policy` (operator rights by IdP group), `issuance`
      (root + caveat blocks), `oauth` (authorization server, pending
      requests and codes), `login` (OpenID Connect login at the IdP),
      `consent_api` (JSON API of the consent page), `app` (HTTP endpoints,
      session, framing protection).
    - `main` is the `ad-issuer` console script: it loads the configuration
      from `AD_ISSUER_CONFIG` and runs uvicorn, host and port from
      `AD_ISSUER_HOST` / `AD_ISSUER_PORT` (defaults 127.0.0.1:8200).
    - runtime dependencies: `agentdiet`, installed editable from
      `../ad_framework_python`; `biscuit-python`; the `mcp` SDK (client for
      catalog reads); `starlette` and `uvicorn`; `authlib` with `httpx`
      (OpenID Connect client); `itsdangerous` (signed session cookie).

Usage tips:
    uv sync
    AD_ISSUER_CONFIG=issuer_config.json uv run ad-issuer
"""

import os

import uvicorn

from agentdiet_issuer.app import create_app
from agentdiet_issuer.config_loader import load_config


def main():
    """Load the configuration and run the issuer."""
    path = os.environ.get("AD_ISSUER_CONFIG")
    if not path:
        raise SystemExit("AD_ISSUER_CONFIG is not set: path to the issuer configuration file")
    uvicorn.run(
        create_app(load_config(path)),
        host=os.environ.get("AD_ISSUER_HOST", "127.0.0.1"),
        port=int(os.environ.get("AD_ISSUER_PORT", "8200")),
    )
