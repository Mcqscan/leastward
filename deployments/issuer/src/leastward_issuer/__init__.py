"""leastward_issuer package root.

Root package of the `leastward-issuer` uv project: the issuer of Leastward
Biscuit tokens, deployed by a gateway operator beside the gateway. Users sign
in at the operator's identity provider (IdP) and narrow their token on a
consent page; MCP (Model Context Protocol) clients obtain it through the MCP
authorization flow (OAuth 2.1, authorization code + PKCE). The root token never
leaves the issuer (section 9.1 of the profile).

Implementation details:
    - src layout (`src/leastward_issuer`), built with the `uv_build` backend.
    - modules: `config_loader` (configuration file), `keys` (signing keys,
      JWKS), `catalog` (tool schemas through the gateway, with internal
      catalog tokens), `policy` (operator rights by IdP group), `issuance`
      (root + caveat blocks), `oauth` (authorization server, pending
      requests and codes), `login` (OpenID Connect login at the IdP),
      `consent_api` (JSON API of the consent page), `app` (HTTP endpoints,
      session, framing protection).
    - `main` is the `lw-issuer` console script. Environment:
      `LW_ISSUER_CONFIG` (configuration file), `LW_ISSUER_STUDIO_DIR` (the
      built consent page, `studio/frontend/dist`; without it, the page built
      into the package, `get_studio_dir`), `LW_ISSUER_HOST` /
      `LW_ISSUER_PORT` (defaults 127.0.0.1:8200).
    - runtime dependencies: `leastward`, installed editable from
      `../../python/leastward` (Biscuit tokens included); the `mcp` SDK (client for
      catalog reads); `starlette` and `uvicorn`; `authlib` with `httpx`
      (OpenID Connect client); `itsdangerous` (signed session cookie);
      `httpcore2` (client metadata document fetches, behind an SSRF guard).

Usage tips:
    uv sync
    LW_ISSUER_CONFIG=issuer_config.json \\
        LW_ISSUER_STUDIO_DIR=studio/frontend/dist uv run lw-issuer
"""

import logging
import os
from pathlib import Path

import uvicorn

from leastward_issuer.app import create_app
from leastward_issuer.config_loader import load_config

# the consent page a release copies into the package
# (scripts/bundle_consent_page.py); absent from the sources
PACKAGED_STUDIO_DIR = Path(__file__).parent / "studio"


def get_studio_dir():
    """Return the directory of the consent page to serve, or None.

    `LW_ISSUER_STUDIO_DIR` when set; otherwise the page built into the
    package (`PACKAGED_STUDIO_DIR`), present in the published package but not
    in the sources; otherwise None, and the page answers 503.
    """
    studio_dir = os.environ.get("LW_ISSUER_STUDIO_DIR")
    if studio_dir:
        return studio_dir

    if (PACKAGED_STUDIO_DIR / "index.html").is_file():
        return str(PACKAGED_STUDIO_DIR)

    return None


def main():
    """Load the configuration and run the issuer.

    Loads the configuration from `LW_ISSUER_CONFIG`, serves the built
    consent page (`get_studio_dir`) and runs uvicorn on `LW_ISSUER_HOST` / `LW_ISSUER_PORT`. Sends the
    issuer's own logs (audit events of issued tokens, failed logins) to
    stderr at INFO level.
    """
    path = os.environ.get("LW_ISSUER_CONFIG")
    if not path:
        raise SystemExit("LW_ISSUER_CONFIG is not set: path to the issuer configuration file")
    # uvicorn configures only its own loggers: show the audit events
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    studio_dir = get_studio_dir()
    if studio_dir is None:
        logging.getLogger(__name__).warning("LW_ISSUER_STUDIO_DIR is not set: no consent page")
    uvicorn.run(
        create_app(load_config(path), studio_dir=studio_dir),
        host=os.environ.get("LW_ISSUER_HOST", "127.0.0.1"),
        port=int(os.environ.get("LW_ISSUER_PORT", "8200")),
    )
