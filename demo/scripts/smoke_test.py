# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx>=0.28.1", "leastward"]
#
# [tool.uv.sources]
# leastward = { path = "../../python/leastward", editable = true }
# ///
"""
Intention:
    Check that a running Leastward demo works end to end, the way an MCP
    (Model Context Protocol) client and a user would use it: discovery at
    the server's endpoint, sign-in at Keycloak, consent, token, then calls
    the token allows and calls it refuses, against one notes server of the
    demo: `notes` (2026-07-28) or `notes_2025` (2025-11-25, behind the
    gateway's translation), both through the gateway, or `notes_embedded`
    (embedded mode, no gateway).

Implementation details:
    - the checks and their expected results are listed in `run`; the
      endpoint is `<gateway>/<server>/mcp`, or `<embedded>/mcp` for
      `notes_embedded`.
    - the client side always speaks 2026-07-28, whichever server is chosen:
      the same checks pass against both.
    - prints one line per check; exits 1 on the first failure, with the
      reason.
    - `--wait SECONDS` first waits until the demo is ready, for a demo just
      started (`wait_until_ready`, Keycloak at `--keycloak-url`); exits 1
      if one part is still not ready after SECONDS.

Usage tips:
    # from the repository root, with the demo running
    uv run demo/scripts/smoke_test.py
    uv run demo/scripts/smoke_test.py --user bob   # bob may also be granted
                                                      # notes_list and notes_get
    uv run demo/scripts/smoke_test.py --server notes_2025   # the older server
    uv run demo/scripts/smoke_test.py --server notes_embedded   # no gateway
    uv run demo/scripts/smoke_test.py --wait 180   # right after compose up
"""

import argparse
import base64
import hashlib
import html
import json
import re
import secrets
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from leastward.biscuit import BiscuitBuilder, PrivateKey

PROTOCOL_VERSION = "2026-07-28"
CLIENT_ID = "demo-cli"
REDIRECT_URI = "http://127.0.0.1:8765/callback"
SERVER_NAME_LIST = ["notes", "notes_2025", "notes_embedded"]
EMBEDDED_SERVER_NAME = "notes_embedded"
_MAX_REDIRECT_COUNT = 10
_WAIT_INTERVAL_S = 2
# the demo issuer's made-up signing key (demo/compose.yaml), root key id 1
DEMO_SIGNING_KEY = "ed25519-private/" + "deadbeef" * 8
OUTDATED_REASON = "token compiled by an outdated issuer; get a new token"


class CheckError(Exception):
    """A step of the demo did not give the expected result."""


def check(condition, message):
    """Print a passed check, or raise CheckError."""
    if not condition:
        raise CheckError(message)
    print(f"ok   {message}")


def follow_redirects(client, url, stop_prefix=None):
    """GET url and follow redirects; return the last response and its URL.

    Stops early, without requesting it, at a location starting with
    stop_prefix.
    """
    for _ in range(_MAX_REDIRECT_COUNT):
        if stop_prefix is not None and url.startswith(stop_prefix):
            return None, url
        response = client.get(url)
        if response.status_code not in (301, 302, 303, 307, 308):
            return response, url
        url = response.headers["location"]
    raise CheckError(f"too many redirects, last at {url}")


def get_approved_policy_list(server_name):
    """Return the policies the smoke test approves on server_name."""
    return [
        {"server": server_name, "tool": "notes_list",
         "constraints": [{"type": "at_most", "path": ["limit"], "max": "5"}]},
        {"server": server_name, "tool": "notes_get",
         "constraints": [{"type": "max_calls", "max": 2}]},
    ]


def get_token(client, issuer_url, server_name, resource_uri, user, password):
    """Run the authorization code flow with consent; return the token.

    Keycloak marks its cookies `Secure`. Browsers send them to
    `http://localhost` (a secure context); `http.cookiejar` does not, so
    the flag is cleared before the login form is posted.
    """
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    authorize_url = f"{issuer_url}/authorize?" + urlencode({
        "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
        "state": "smoke-test", "code_challenge": code_challenge,
        "code_challenge_method": "S256", "resource": resource_uri})

    response, _url = follow_redirects(client, authorize_url)
    match = re.search(r'action="([^"]+)"', response.text) if response is not None else None
    check(match is not None, "authorize leads to the Keycloak login form")
    # browsers send Secure cookies to http://localhost; http.cookiejar does not
    for cookie in client.cookies.jar:
        cookie.secure = False
    response = client.post(html.unescape(match.group(1)),
                           data={"username": user, "password": password})
    check("location" in response.headers, f"Keycloak signs {user} in")
    _response, url = follow_redirects(client, response.headers["location"],
                                      stop_prefix=f"{issuer_url}/consent")
    check(url.startswith(f"{issuer_url}/consent?request="), "login ends at the consent page")
    request_id = parse_qs(urlsplit(url).query)["request"][0]

    api_url = f"{issuer_url}/consent/api/requests/{request_id}"
    detail_dict = client.get(api_url).json()
    tool_name_list = [tool_dict["name"] for tool_dict in detail_dict.get("tools", [])]
    check(bool(tool_name_list), f"consent lists the user's tools: {', '.join(tool_name_list)}")
    response = client.post(f"{api_url}/approve",
                           json={"policies": get_approved_policy_list(server_name),
                                 "lifetime_seconds": 600},
                           headers={"Origin": issuer_url,
                                    "X-CSRF-Token": detail_dict["csrf_token"]})
    check(response.status_code == 200, f"approval accepted ({response.text[:120]})")
    code = parse_qs(urlsplit(response.json()["redirect_uri"]).query)["code"][0]

    response = client.post(f"{issuer_url}/token", data={
        "grant_type": "authorization_code", "client_id": CLIENT_ID, "code": code,
        "code_verifier": code_verifier, "redirect_uri": REDIRECT_URI,
        "resource": resource_uri})
    check(response.status_code == 200 and "access_token" in response.json(),
          "token endpoint issues a token")
    return response.json()["access_token"]


def make_outdated_token(server_name, resource_uri):
    """Return a token as the issuer compiled it before compiler version 3."""
    builder = BiscuitBuilder(
        'right({server}, "notes_list"); lw:compiler(2); check if mcp:resource({uri});',
        {"server": server_name, "uri": resource_uri})
    builder.set_root_key_id(1)
    return builder.build(PrivateKey(DEMO_SIGNING_KEY)).to_base64()


def get_metadata_url(resource_uri):
    """Return the protected resource metadata URL of an endpoint (RFC 9728)."""
    parts = urlsplit(resource_uri)
    return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{parts.path}"


def call(client, resource_uri, token, method, params_dict):
    """Send one MCP request to the server; return (status, JSON-RPC message)."""
    body_dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {
        **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {}}}}
    header_dict = {"Authorization": f"Bearer {token}",
                   "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
    if "name" in params_dict:
        header_dict["Mcp-Name"] = params_dict["name"]
    response = client.post(resource_uri, json=body_dict, headers=header_dict)
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        text = [line[len("data:"):] for line in text.splitlines()
                if line.startswith("data:")][-1]
    return response.status_code, json.loads(text)


def get_resource_uri(gateway_url, embedded_url, server_name):
    """Return the MCP endpoint of server_name."""
    if server_name == EMBEDDED_SERVER_NAME:
        return f"{embedded_url}/mcp"
    return f"{gateway_url}/{server_name}/mcp"


def wait_until_ready(resource_uri, issuer_url, keycloak_url, timeout_s):
    """Poll the server, the issuer and Keycloak until each answers, or raise CheckError.

    Ready: the server's endpoint answers 401, the issuer serves its
    authorization server metadata and Keycloak its OpenID configuration;
    each is polled every `_WAIT_INTERVAL_S` seconds.
    """
    probe_list = [
        ("the server", lambda client: client.post(resource_uri, json={}).status_code == 401),
        ("the issuer", lambda client: client.get(
            f"{issuer_url}/.well-known/oauth-authorization-server").status_code == 200),
        ("Keycloak", lambda client: client.get(
            f"{keycloak_url}/.well-known/openid-configuration").status_code == 200),
    ]
    deadline = time.monotonic() + timeout_s
    with httpx.Client(timeout=5) as client:
        for name, is_ready in probe_list:
            while True:
                try:
                    if is_ready(client):
                        break
                except httpx.HTTPError:
                    pass
                if time.monotonic() > deadline:
                    raise CheckError(f"{name} is not ready after {timeout_s} s")
                time.sleep(_WAIT_INTERVAL_S)

            print(f"ok   {name} is ready")


def run(gateway_url, embedded_url, issuer_url, server_name, user, password):
    """Run every check against server_name of the running demo.

    Steps and expected results:

    1. MCP request without token: 401 with `resource_metadata`;
    2. protected resource metadata names the issuer; its URL inserts
       `/.well-known/oauth-protected-resource` before the endpoint's path
       (RFC 9728);
    3. /authorize as `demo-cli` (PKCE S256, `resource` = the server's
       endpoint), redirects followed to the Keycloak login form, signed in
       as the given user (default `alice`);
    4. consent API: the request lists the user's tools; approves
       `notes_list` with `limit` at most 5, and `notes_get` with at most 2
       calls (`max_calls`, a budget), for 10 min;
    5. /token: a token for the code;
    6. server: `tools/list` shows exactly the approved tools, and the
       token's constraint on `notes_list` (default listing settings):
       `limit` at most 5 in its description, `maximum: 5` and `limit` in
       `required` in its `inputSchema`; `notes_list(limit=3)` is allowed,
       `notes_list(limit=9)` is a tool error, `notes_delete` gets JSON-RPC
       -32602 (unknown tool); `notes_get(note_id=1)` (every demo server has
       a note 1) is allowed twice, then a tool error saying its budget is
       exhausted: the server's budget ledger counts the calls of the token;
    7. a token compiled before the current compiler version
       (`lw:compiler(2)`, signed with the demo issuer's made-up key of
       `demo/compose.yaml`) is refused with 401; through the gateway, its
       `error_description` says to get a new token (the embedded server
       answers through the MCP SDK, whose 401 carries no reason of ours).
    """
    resource_uri = get_resource_uri(gateway_url, embedded_url, server_name)
    client = httpx.Client(follow_redirects=False, timeout=20)

    response = client.post(resource_uri, json={})
    challenge = response.headers.get("www-authenticate", "")
    check(response.status_code == 401 and "resource_metadata=" in challenge,
          f"{resource_uri} answers 401 with resource_metadata")
    metadata_dict = client.get(get_metadata_url(resource_uri)).json()
    check(metadata_dict.get("authorization_servers") == [issuer_url],
          f"resource metadata names the issuer {issuer_url}")

    token = get_token(client, issuer_url, server_name, resource_uri, user, password)

    _status, message = call(client, resource_uri, token, "tools/list", {})
    listed_list = sorted(tool_dict["name"] for tool_dict in message["result"]["tools"])
    check(listed_list == ["notes_get", "notes_list"],
          f"tools/list shows the approved tools only: {', '.join(listed_list)}")
    list_tool = next(tool_dict for tool_dict in message["result"]["tools"]
                     if tool_dict["name"] == "notes_list")
    check("- `limit`: at most 5 (required)" in list_tool.get("description", ""),
          "tools/list shows the limit of notes_list in its description")
    schema_dict = list_tool["inputSchema"]
    check(schema_dict["properties"]["limit"].get("maximum") == 5
          and "limit" in schema_dict.get("required", []),
          "tools/list shows the limit of notes_list in its inputSchema")
    _status, message = call(client, resource_uri, token, "tools/call",
                            {"name": "notes_list", "arguments": {"limit": 3}})
    check(not message["result"].get("isError"), "notes_list(limit=3) is allowed")
    _status, message = call(client, resource_uri, token, "tools/call",
                            {"name": "notes_list", "arguments": {"limit": 9}})
    check(message["result"].get("isError") is True, "notes_list(limit=9) is refused")
    _status, message = call(client, resource_uri, token, "tools/call",
                            {"name": "notes_delete", "arguments": {"note_id": 1}})
    check(message.get("error", {}).get("code") == -32602,
          "notes_delete (not approved) is an unknown tool")
    for index in range(2):
        _status, message = call(client, resource_uri, token, "tools/call",
                                {"name": "notes_get", "arguments": {"note_id": 1}})
        check(not message["result"].get("isError"),
              f"notes_get call {index + 1} of 2 is within its budget")

    _status, message = call(client, resource_uri, token, "tools/call",
                            {"name": "notes_get", "arguments": {"note_id": 1}})
    text = message["result"]["content"][0]["text"] if message.get("result") else ""
    check(message.get("result", {}).get("isError") is True and "budget exhausted" in text,
          f"notes_get call 3 is refused: {text}")

    outdated_token = make_outdated_token(server_name, resource_uri)
    response = client.post(resource_uri, json={}, headers={
        "Authorization": f"Bearer {outdated_token}"})
    challenge = response.headers.get("www-authenticate", "")
    check(response.status_code == 401, "a token of compiler version 2 is refused with 401")
    if server_name != EMBEDDED_SERVER_NAME:
        check(f'error_description="{OUTDATED_REASON}"' in challenge,
              f"its 401 says: {OUTDATED_REASON}")


def main():
    parser = argparse.ArgumentParser(description="End-to-end check of the Leastward demo.")
    parser.add_argument("--gateway-url", default="http://localhost:8100")
    parser.add_argument("--embedded-url", default="http://localhost:8300",
                        help="base URL of notes_embedded (default: http://localhost:8300)")
    parser.add_argument("--issuer-url", default="http://localhost:8200")
    parser.add_argument("--server", choices=SERVER_NAME_LIST, default="notes",
                        help="server to check (default: notes)")
    parser.add_argument("--user", default="alice", help="Keycloak user (default: alice)")
    parser.add_argument("--password", help="password (default: the user name)")
    parser.add_argument("--keycloak-url", default="http://localhost:8080/realms/leastward",
                        help="realm URL of Keycloak, for --wait")
    parser.add_argument("--wait", type=int, metavar="SECONDS",
                        help="first wait up to SECONDS for the demo to be ready")
    args = parser.parse_args()
    try:
        if args.wait is not None:
            wait_until_ready(get_resource_uri(args.gateway_url, args.embedded_url, args.server),
                             args.issuer_url, args.keycloak_url, args.wait)
        run(args.gateway_url, args.embedded_url, args.issuer_url, args.server, args.user,
            args.password or args.user)
    except CheckError as error:
        print(f"FAIL {error}")
        sys.exit(1)
    except httpx.HTTPError as error:
        print(f"FAIL cannot reach the demo: {error}")
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main()
