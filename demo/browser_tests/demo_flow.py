"""
Intention:
    Shared steps of the browser tests of the Leastward demo: start an
    authorization at the issuer as the pre-registered `demo-cli` client,
    sign in at Keycloak and drive the consent page (Studio) in a real
    browser, catch the redirect back to the client, exchange the code for a
    token, and call a demo MCP (Model Context Protocol) server directly
    with that token.

Implementation details:
    - the demo's public URLs are fixed by `demo/compose.yaml`: issuer
      `localhost:8200`, gateway `localhost:8100` (`/notes/mcp`,
      `/notes_2025/mcp`), `notes_embedded` `localhost:8300/mcp`.
    - nothing listens on the client's redirect URI
      (`http://127.0.0.1:8765/callback`): `catch_redirects` routes it in the
      Playwright page.

Usage tips:
    verifier, captured_list = start_authorization(page, "notes")
    sign_in(page, "alice")
    consent = ConsentPage(page)
    consent.allow("notes_list")
    consent.add_constraint("notes_list", "limit (integer)", "at_most", max_text="5")
    consent.approve()
    token = exchange_code(get_redirect_params(captured_list)["code"], verifier, "notes")
    status, message = call(get_resource_uri("notes"), token, "tools/list", {})
"""

import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
from playwright.sync_api import expect

PROTOCOL_VERSION = "2026-07-28"
ISSUER_URL = "http://localhost:8200"
GATEWAY_URL = "http://localhost:8100"
EMBEDDED_URL = "http://localhost:8300"
CLIENT_ID = "demo-cli"
REDIRECT_URI = "http://127.0.0.1:8765/callback"
SERVER_NAME_LIST = ["notes", "notes_2025", "notes_embedded"]
EMBEDDED_SERVER_NAME = "notes_embedded"
HTTP_TIMEOUT_SECONDS = 30

VALUE_PLACEHOLDER_BY_TYPE = {
    "equals": "value",
    "forbid": "value",
    "one_of": "values, comma-separated",
    "all_items_in": "values, comma-separated",
    "email_in_domain": "domains, comma-separated, e.g. example.com",
    "email_list_in_domain": "domains, comma-separated, e.g. example.com",
    "url_host_in": "hosts, comma-separated, e.g. api.example.com",
    "path_beneath": "directory, e.g. /data/projects",
    "name_prefix": "prefix, e.g. agent/",
}
MAX_PLACEHOLDER_BY_TYPE = {
    "at_most": "max",
    "between": "max",
    "max_length": "max bytes",
    "max_items": "max items",
    "total_at_most": "max total",
}


def get_resource_uri(server_name):
    """Return the MCP endpoint of a demo server, the token's `resource`."""
    if server_name == EMBEDDED_SERVER_NAME:
        return f"{EMBEDDED_URL}/mcp"
    return f"{GATEWAY_URL}/{server_name}/mcp"


def make_pkce_pair():
    """Return a PKCE (Proof Key for Code Exchange) verifier and its S256 challenge."""
    code_verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return code_verifier, code_challenge


def catch_redirects(page):
    """Route the client's redirect URI in page; return the list of URLs it receives.

    Each request to it is recorded and answered with a blank page.
    """
    captured_list = []

    def handle(route):
        captured_list.append(route.request.url)
        route.fulfill(status=200, content_type="text/html",
                      body="<!doctype html><title>client</title><p>back at the client</p>")

    page.route(f"{REDIRECT_URI}*", handle)
    return captured_list


def start_authorization(page, server_name, state="browser-test"):
    """Open /authorize for server_name in page; return (PKCE verifier, redirect list)."""
    code_verifier, code_challenge = make_pkce_pair()
    captured_list = catch_redirects(page)
    page.goto(f"{ISSUER_URL}/authorize?" + urlencode({
        "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
        "state": state, "code_challenge": code_challenge, "code_challenge_method": "S256",
        "resource": get_resource_uri(server_name)}))
    return code_verifier, captured_list


def sign_in(page, user, password=None):
    """Fill Keycloak's login form; wait for the consent page.

    The form of Keycloak 26.x: inputs `#username` and `#password`, button
    `#kc-login`.
    """
    page.locator("#username").fill(user)
    page.locator("#password").fill(password or user)
    page.locator("#kc-login").click()
    page.wait_for_url(f"{ISSUER_URL}/consent?request=*")
    expect(page.get_by_role("heading", level=1)).to_contain_text("Authorize")


def get_redirect_params(captured_list):
    """Return the query parameters of the single redirect back to the client."""
    assert len(captured_list) == 1, f"expected one redirect to the client, got {captured_list}"
    return {key: value_list[0] for key, value_list
            in parse_qs(urlsplit(captured_list[0]).query).items()}


def exchange_code(code, code_verifier, server_name):
    """POST the code to /token; return its JSON answer."""
    response = httpx2.post(f"{ISSUER_URL}/token", data={
        "grant_type": "authorization_code", "client_id": CLIENT_ID, "code": code,
        "code_verifier": code_verifier, "redirect_uri": REDIRECT_URI,
        "resource": get_resource_uri(server_name)}, timeout=HTTP_TIMEOUT_SECONDS)
    assert response.status_code == 200, f"/token: {response.status_code} {response.text}"
    return response.json()


def call(resource_uri, token, method, params_dict):
    """Send one MCP request with the token; return (HTTP status, JSON-RPC message).

    Speaks revision 2026-07-28 (sessionless, `_meta` envelope and `Mcp-*`
    headers), as `demo/scripts/smoke_test.py` does; a stream answer keeps
    its last `data:` line.
    """
    body_dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {
        **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {}}}}
    header_dict = {"Authorization": f"Bearer {token}",
                   "Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
    if "name" in params_dict:
        header_dict["Mcp-Name"] = params_dict["name"]

    response = httpx2.post(resource_uri, json=body_dict, headers=header_dict,
                           timeout=HTTP_TIMEOUT_SECONDS)
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        text = [line[len("data:"):] for line in text.splitlines()
                if line.startswith("data:")][-1]
    return response.status_code, json.loads(text)


def call_tool(resource_uri, token, name, arguments_dict):
    """Call a tool; return its result dict (raises on a JSON-RPC error)."""
    _status, message = call(resource_uri, token, "tools/call",
                            {"name": name, "arguments": arguments_dict})
    assert "result" in message, f"{name}: JSON-RPC error {message.get('error')}"
    return message["result"]


def get_result_text(result_dict):
    """Return the text items of a tool result, joined."""
    return "\n".join(item.get("text", "") for item in result_dict.get("content", []))


class ConsentPage:
    """The consent page (Studio) of one authorization request, in a Playwright page.

    Finds the page's parts by role, label and placeholder, as a user would;
    the placeholders and labels are the ones of
    `deployments/issuer/studio/frontend/src/components/AddConstraintForm.tsx`
    and `CallLimitForm.tsx` (the call limit, `max_calls`).
    """

    def __init__(self, page):
        self.page = page

    def get_tool_name_list(self):
        return self.page.locator("label.tool-title code").all_inner_texts()

    def get_tool_checkbox(self, tool_name):
        return self.page.get_by_role("checkbox", name=tool_name, exact=True)

    def get_tool_card(self, tool_name):
        return self.page.locator("section.card").filter(has=self.get_tool_checkbox(tool_name))

    def get_approve_button(self):
        return self.page.get_by_role("button", name="Approve", exact=True)

    def get_decision(self):
        return self.page.locator("section.decision")

    def get_dry_run(self):
        return self.page.locator("section.card").filter(
            has=self.page.get_by_role("heading", name="Dry run", exact=True))

    def allow(self, tool_name):
        self.get_tool_checkbox(tool_name).check()

    def select_argument(self, tool_name, argument_label):
        """Select an argument in the tool's form, by its option text, e.g. "email (string)"."""
        card = self.get_tool_card(tool_name)
        card.get_by_label("argument", exact=True).select_option(label=argument_label)
        return card

    def fill_constraint(self, tool_name, argument_label, constraint_type, value_text=None,
                        max_text=None):
        """Fill the tool's constraint form without adding it; return the tool's card."""
        card = self.select_argument(tool_name, argument_label)
        card.get_by_label("constraint type", exact=True).select_option(value=constraint_type)
        if value_text is not None:
            card.get_by_placeholder(VALUE_PLACEHOLDER_BY_TYPE[constraint_type],
                                    exact=True).fill(value_text)

        if max_text is not None:
            card.get_by_placeholder(MAX_PLACEHOLDER_BY_TYPE[constraint_type],
                                    exact=True).fill(max_text)

        return card

    def add_constraint(self, tool_name, argument_label, constraint_type, value_text=None,
                       max_text=None):
        """Fill and add one constraint to an allowed tool; return the tool's card."""
        card = self.fill_constraint(tool_name, argument_label, constraint_type, value_text,
                                    max_text)
        card.get_by_role("button", name="Add constraint", exact=True).click()
        expect(card.locator("form.add-constraint .error")).to_have_count(0)
        return card

    def limit_calls(self, tool_name, max_text):
        """Set the call limit of an allowed tool; return the tool's card."""
        card = self.get_tool_card(tool_name)
        card.get_by_label("max calls", exact=True).fill(max_text)
        card.get_by_role("button", name="Limit calls", exact=True).click()
        expect(card.get_by_label("max calls", exact=True)).to_have_count(0)
        return card

    def set_lifetime(self, label):
        self.page.get_by_label("Valid for", exact=True).select_option(label=label)

    def approve(self):
        expect(self.get_approve_button()).to_be_enabled()
        self.get_approve_button().click()

    def deny(self):
        self.page.get_by_role("button", name="Deny", exact=True).click()

    def dry_run(self, tool_name, arguments_dict):
        """Run the dry run for one call; return its result block."""
        panel = self.get_dry_run()
        panel.get_by_label("tool to call", exact=True).select_option(label=tool_name)
        panel.get_by_label("call arguments as JSON", exact=True).fill(json.dumps(arguments_dict))
        panel.get_by_role("button", name="Run", exact=True).click()
        result = panel.locator(".result")
        expect(result).to_be_visible()
        return result
