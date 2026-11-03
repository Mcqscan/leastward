"""
Intention:
    Let browser-based MCP (Model Context Protocol) clients (e.g. MCP
    Inspector) call the issuer's public OAuth endpoints from any origin:
    server metadata, JWKS and the token endpoint.

Implementation details:
    - `allow_any_origin(handler, method)` wraps a Starlette endpoint: its
      responses get `Access-Control-Allow-Origin: *`, and an `OPTIONS`
      preflight answers 204 allowing `method` and the requested headers
      (`Access-Control-Request-Headers`, e.g. `MCP-Protocol-Version`), cached
      for `PREFLIGHT_MAX_AGE_SECONDS`. The route must accept `OPTIONS`.
    - no `Access-Control-Allow-Credentials`: browsers send no cookies with
      these requests and cannot read the responses of credentialed ones, so
      the login session never authorizes a cross-origin request. These
      endpoints use no cookies anyway: the token endpoint relies on the
      authorization code and PKCE.
    - not for the consent API or the login pages: those stay same-origin.

Usage tips:
    Route("/token", allow_any_origin(handle_token, "POST"), methods=["POST", "OPTIONS"])
"""

from starlette.responses import Response

PREFLIGHT_MAX_AGE_SECONDS = 600


def allow_any_origin(handler, method):
    """Wrap an endpoint so any origin may call it (CORS), without credentials."""

    async def wrapped(request):
        if request.method == "OPTIONS":
            return Response(status_code=204, headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": method,
                "Access-Control-Allow-Headers":
                    request.headers.get("access-control-request-headers", ""),
                "Access-Control-Max-Age": str(PREFLIGHT_MAX_AGE_SECONDS),
            })
        response = await handler(request)
        response.headers["Access-Control-Allow-Origin"] = "*"
        return response

    return wrapped
