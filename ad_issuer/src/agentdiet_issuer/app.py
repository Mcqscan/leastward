"""
Intention:
    HTTP entry point of the AgentDiet issuer, deployed by the gateway operator
    beside ad_gateway. It issues Biscuit tokens to MCP (Model Context
    Protocol) clients through the MCP authorization flow (OAuth 2.1), and
    publishes its public keys.

Implementation details:
    - `GET /jwks.json`: the public halves of every configured signing key,
      as OKP JWKs (RFC 8037) with `kid` = root key id (see `keys.py`), for
      the gateway operator and for harnesses that attenuate tokens offline
      (biscuit-python 0.4.0 must verify a token before appending a block).
    - the OAuth endpoints, the IdP login and the consent API are added in
      the next steps of the issuer shift plan.

Usage tips:
    config = load_config("issuer_config.json")
    uvicorn.run(create_app(config), host="127.0.0.1", port=8200)
    curl http://127.0.0.1:8200/jwks.json
"""

from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentdiet_issuer.keys import get_jwks_dict


def create_app(config):
    """Return the issuer ASGI app for a validated IssuerConfig."""

    async def handle_jwks(_request):
        return JSONResponse(get_jwks_dict(config.signing_key_list))

    return Starlette(routes=[
        Route("/jwks.json", handle_jwks, methods=["GET"]),
    ])
