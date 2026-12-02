"""
Intention:
    End-to-end tests of the issuer's authorization server with a fake MCP
    client and a fake identity provider (IdP): metadata, the full
    authorization code + PKCE flow (authorize, IdP login, consent decision,
    token), login session reuse, rights from IdP groups, and refusals at
    each step: invalid client or redirect URI (no redirect), clients
    identified by a client metadata document (CIMD: full flow, refused
    documents and redirect URIs, token endpoint), invalid
    authorization parameters (error redirect with `state` and `iss`), IdP
    login failures, consent refusal, expired requests and codes, the cap on
    requests waiting for a login (503), and token endpoint errors. Also checks the session cookie flags, the framing
    protection headers, and CORS on the public endpoints (metadata, JWKS,
    token).

Implementation details:
    - fixtures and helpers come from `tests/conftest.py`: `issuer` (app in a
      TestClient at `ISSUER_URL`), `fake_idp`, `start_authorization`,
      `log_in`, `make_pkce_pair`, `get_query_dict`.
    - the consent decision is taken here through the app's
      `AuthorizationStore` (`approve` / `deny`), as the consent API does;
      the HTTP consent API is tested in `tests/test_consent_api.py`.
    - expiry is simulated by replacing the store's `clock`.
    - CIMD tests build their own app (`cimd_issuer`) whose resolver serves
      a document through a mock network backend (`make_resolver`).

Usage tips:
    uv run pytest tests/test_oauth_flow.py -v
"""

import json

import httpx
import pytest
from conftest import (
    CIMD_CLIENT_ID,
    ISSUER_URL,
    REDIRECT_URI,
    RESOURCE_URI,
    get_query_dict,
    log_in,
    make_document_dict,
    make_http_response,
    make_pkce_pair,
    make_resolver,
    start_authorization,
    verify,
)
from leastward import compression
from leastward.caveats import caveats as cv
from leastward_issuer import oauth
from leastward_issuer.app import create_app
from leastward_issuer.config_loader import ClientConfig, load_config
from leastward_issuer.oauth import (
    CODE_LIFETIME_SECONDS,
    REQUEST_LIFETIME_SECONDS,
    RequestNotFoundError,
)
from starlette.testclient import TestClient

QUERY_POLICY = cv.ToolPolicy(server="orders", tool="query_orders", constraints=[cv.Equals(path=["customer"], value="alice")])


def get_store(issuer):
    return issuer.app.state.authorization_store


def approve(issuer, request_id, policy_list=(QUERY_POLICY,), lifetime_seconds=600,
            user="alice"):
    """Take the consent decision; return the client redirect parameters."""
    location = get_store(issuer).approve(request_id, user, list(policy_list), lifetime_seconds)
    assert location.startswith(f"{REDIRECT_URI}?")
    return get_query_dict(location)


def exchange_code(issuer, authorization_code, pkce_verifier, **override_dict):
    """POST /token like an MCP client; None values drop a parameter."""
    param_dict = {"grant_type": "authorization_code", "code": authorization_code,
                  "client_id": "inspector", "redirect_uri": REDIRECT_URI,
                  "code_verifier": pkce_verifier, "resource": RESOURCE_URI}
    param_dict.update(override_dict)
    return issuer.post("/token", data={name: value for name, value in param_dict.items()
                                       if value is not None})


def run_flow_until_code(issuer, **authorize_override_dict):
    """Authorize, log in and approve; return (code, code_verifier)."""
    code_verifier, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge,
                                                    **authorize_override_dict))
    return approve(issuer, request_id)["code"], code_verifier


def assert_token_error(response, error, status_code=400):
    assert response.status_code == status_code
    assert response.json()["error"] == error
    assert response.headers["cache-control"] == "no-store"
    # readable by browser-based clients
    assert response.headers["access-control-allow-origin"] == "*"


# metadata

def test_metadata(issuer):
    metadata = issuer.get("/.well-known/oauth-authorization-server").json()
    assert metadata["issuer"] == ISSUER_URL
    assert metadata["authorization_endpoint"] == f"{ISSUER_URL}/authorize"
    assert metadata["token_endpoint"] == f"{ISSUER_URL}/token"
    assert metadata["jwks_uri"] == f"{ISSUER_URL}/jwks.json"
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
    assert metadata["authorization_response_iss_parameter_supported"] is True
    assert metadata["client_id_metadata_document_supported"] is True
    assert "scopes_supported" not in metadata


@pytest.mark.parametrize("path", ["/.well-known/oauth-authorization-server", "/jwks.json"])
def test_public_documents_allow_any_origin(issuer, path):
    response = issuer.get(path, headers={"Origin": "http://localhost:6274"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "*"
    assert "access-control-allow-credentials" not in response.headers


@pytest.mark.parametrize(("path", "method"), [
    ("/.well-known/oauth-authorization-server", "GET"),
    ("/jwks.json", "GET"),
    ("/token", "POST"),
])
def test_public_endpoint_preflight(issuer, path, method):
    response = issuer.options(path, headers={
        "Origin": "http://localhost:6274", "Access-Control-Request-Method": method,
        "Access-Control-Request-Headers": "mcp-protocol-version"})
    assert response.status_code == 204
    assert response.headers["access-control-allow-origin"] == "*"
    assert response.headers["access-control-allow-methods"] == method
    assert response.headers["access-control-allow-headers"] == "mcp-protocol-version"


# full flow

def test_full_flow_issues_token(issuer, signing_key_pair):
    code_verifier, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge))
    pending = get_store(issuer).get_request(request_id)
    assert pending.user == "alice"
    assert [right.tool for right in pending.right_list] == ["query_orders",
                                                                 "refund_order"]

    query_dict = approve(issuer, request_id)
    assert query_dict["state"] == "client-state"
    assert query_dict["iss"] == ISSUER_URL

    response = exchange_code(issuer, query_dict["code"], code_verifier)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["access-control-allow-origin"] == "*"
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 600
    assert body["access_token"].startswith(compression.PREFIX)
    token, root_key_id = verify(body["access_token"], signing_key_pair)
    assert root_key_id == 1
    assert token.block_count() == 2
    assert 'user("alice")' in token.block_source(0)
    assert f'check if mcp:resource("{RESOURCE_URI}")' in token.block_source(0)


def test_login_session_is_reused(issuer, fake_idp):
    _, code_challenge = make_pkce_pair()
    log_in(issuer, start_authorization(issuer, code_challenge))
    fake_idp.deny = True
    # a second authorization skips the IdP
    response = issuer.get(start_authorization(issuer, code_challenge).headers["location"],
                          follow_redirects=False)
    assert response.headers["location"].startswith(f"{ISSUER_URL}/consent?request=")


def test_rights_follow_idp_groups(config_dict, write_config, fake_idp, tmp_path):
    (tmp_path / "rights.json").write_text(json.dumps({
        "default": [{"server": "orders", "tool": "query_orders"}],
        "groups": {"support": [{"server": "orders", "tool": "refund_order"}]},
    }))
    config_dict["policy_file"] = "rights.json"
    config_dict["idp"]["issuer"] = fake_idp.issuer
    app = create_app(load_config(write_config(config_dict)))
    for group_list, expected_list in (([], ["query_orders"]),
                                      (["support"], ["query_orders", "refund_order"])):
        fake_idp.group_list = group_list
        with TestClient(app, base_url=ISSUER_URL) as client:
            _, code_challenge = make_pkce_pair()
            request_id = log_in(client, start_authorization(client, code_challenge))
            pending = app.state.authorization_store.get_request(request_id)
            assert [right.tool for right in pending.right_list] == expected_list


def test_session_cookie_and_framing_headers(issuer):
    _, code_challenge = make_pkce_pair()
    response = issuer.get(start_authorization(issuer, code_challenge).headers["location"],
                          follow_redirects=False)
    cookie = response.headers["set-cookie"].lower()
    assert "lw_issuer_session=" in cookie
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=lax" in cookie
    assert response.headers["content-security-policy"] == "frame-ancestors 'none'"
    assert response.headers["x-frame-options"] == "DENY"


# authorization request errors

@pytest.mark.parametrize("override_dict", [
    {"client_id": "unknown"},
    {"client_id": None},
    {"redirect_uri": "http://127.0.0.1:6274/other"},
    {"redirect_uri": "https://evil.example/oauth/callback"},
    {"redirect_uri": None},
])
def test_untrusted_client_or_redirect_gets_400(issuer, override_dict):
    _, code_challenge = make_pkce_pair()
    response = start_authorization(issuer, code_challenge, **override_dict)
    assert response.status_code == 400
    assert "location" not in response.headers


def test_loopback_redirect_port_may_vary(issuer):
    _, code_challenge = make_pkce_pair()
    response = start_authorization(issuer, code_challenge,
                                   redirect_uri="http://127.0.0.1:50123/oauth/callback")
    assert response.headers["location"].startswith(f"{ISSUER_URL}/login?request=")


@pytest.mark.parametrize(("override_dict", "error"), [
    ({"response_type": "token"}, "unsupported_response_type"),
    ({"code_challenge_method": "plain"}, "invalid_request"),
    ({"code_challenge_method": None}, "invalid_request"),
    ({"code_challenge": None}, "invalid_request"),
    ({"code_challenge": "short"}, "invalid_request"),
    ({"resource": None}, "invalid_request"),
    ({"resource": "https://gateway.example/billing/mcp"}, "invalid_target"),
    ({"resource": "https://other.example/orders/mcp"}, "invalid_target"),
])
def test_invalid_authorization_parameters_redirect_with_error(issuer, override_dict, error):
    _, code_challenge = make_pkce_pair()
    response = start_authorization(issuer, code_challenge, **override_dict)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith(f"{REDIRECT_URI}?")
    query_dict = get_query_dict(location)
    assert query_dict["error"] == error
    assert query_dict["state"] == "client-state"
    assert query_dict["iss"] == ISSUER_URL


def test_repeated_parameter_is_invalid_request(issuer):
    _, code_challenge = make_pkce_pair()
    response = issuer.get("/authorize", params=[
        ("response_type", "code"), ("client_id", "inspector"), ("redirect_uri", REDIRECT_URI),
        ("code_challenge", code_challenge), ("code_challenge_method", "S256"),
        ("resource", RESOURCE_URI), ("resource", "https://gateway.example/billing/mcp"),
    ], follow_redirects=False)
    assert get_query_dict(response.headers["location"])["error"] == "invalid_request"


# clients with a metadata document (CIMD)

@pytest.fixture
def make_cimd_issuer(config_dict, write_config, fake_idp):
    """Return a builder of the issuer whose resolver serves a raw response."""
    config_dict["idp"]["issuer"] = fake_idp.issuer
    config = load_config(write_config(config_dict))
    client_list = []

    def make(response_buffer):
        resolver, backend = make_resolver(response_buffer)
        client = TestClient(create_app(config, client_resolver=resolver), base_url=ISSUER_URL)
        client_list.append(client.__enter__())
        return client, backend

    yield make
    for client in client_list:
        client.__exit__(None, None, None)


@pytest.fixture
def cimd_issuer(make_cimd_issuer):
    """The issuer, with a valid document for CIMD_CLIENT_ID."""
    return make_cimd_issuer(make_http_response(make_document_dict()))[0]


def test_metadata_document_client_full_flow(cimd_issuer, signing_key_pair):
    code, code_verifier = run_flow_until_code(cimd_issuer, client_id=CIMD_CLIENT_ID)
    response = exchange_code(cimd_issuer, code, code_verifier, client_id=CIMD_CLIENT_ID)
    assert response.status_code == 200
    _token, root_key_id = verify(response.json()["access_token"], signing_key_pair)
    assert root_key_id == 1


def test_metadata_document_client_is_named_by_its_document(cimd_issuer):
    _code_verifier, code_challenge = make_pkce_pair()
    request_id = log_in(cimd_issuer, start_authorization(cimd_issuer, code_challenge,
                                                         client_id=CIMD_CLIENT_ID))
    client = get_store(cimd_issuer).get_request(request_id).client
    assert client.name == "Example MCP Client"
    assert client.has_metadata_document is True


def test_metadata_document_client_unlisted_redirect_gets_400(cimd_issuer):
    _code_verifier, code_challenge = make_pkce_pair()
    response = start_authorization(cimd_issuer, code_challenge, client_id=CIMD_CLIENT_ID,
                                   redirect_uri="https://evil.example/callback")
    assert response.status_code == 400
    assert "location" not in response.headers


@pytest.mark.parametrize(("response_buffer", "fragment"), [
    (make_http_response({}, status=404), "HTTP 404"),
    (make_http_response(make_document_dict(client_id="https://other.example/c.json")),
     "is not its URL"),
])
def test_refused_metadata_document_gets_400(make_cimd_issuer, response_buffer, fragment):
    issuer, _backend = make_cimd_issuer(response_buffer)
    _code_verifier, code_challenge = make_pkce_pair()
    response = start_authorization(issuer, code_challenge, client_id=CIMD_CLIENT_ID)
    assert response.status_code == 400
    assert "location" not in response.headers
    assert "invalid client metadata document" in response.text
    assert fragment in response.text


def test_registered_client_id_is_not_fetched(make_cimd_issuer):
    issuer, backend = make_cimd_issuer(make_http_response(make_document_dict()))
    code, code_verifier = run_flow_until_code(issuer)
    assert exchange_code(issuer, code, code_verifier).status_code == 200
    assert backend.address_list == []


def test_code_of_registered_client_is_invalid_grant_for_document_client(cimd_issuer):
    code, code_verifier = run_flow_until_code(cimd_issuer)
    response = exchange_code(cimd_issuer, code, code_verifier, client_id=CIMD_CLIENT_ID)
    assert_token_error(response, "invalid_grant")


# login

def test_unknown_request_at_login_is_400(issuer):
    assert issuer.get("/login?request=nope", follow_redirects=False).status_code == 400


def test_callback_without_login_in_progress_is_400(issuer):
    response = issuer.get("/login/callback?code=x&state=y", follow_redirects=False)
    assert response.status_code == 400


@pytest.mark.parametrize("failure", ["deny", "nonce"])
def test_failed_login_denies_the_client(issuer, fake_idp, failure):
    if failure == "deny":
        fake_idp.deny = True
    else:
        fake_idp.nonce_override = "forged-nonce"
    _, code_challenge = make_pkce_pair()
    response = issuer.get(start_authorization(issuer, code_challenge).headers["location"],
                          follow_redirects=False)
    idp_response = httpx.get(response.headers["location"], follow_redirects=False)
    response = issuer.get(idp_response.headers["location"], follow_redirects=False)
    query_dict = get_query_dict(response.headers["location"])
    assert response.headers["location"].startswith(f"{REDIRECT_URI}?")
    assert query_dict["error"] == "access_denied"
    assert query_dict["state"] == "client-state"


# consent decision

def test_denied_consent_redirects_with_access_denied(issuer):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge))
    query_dict = get_query_dict(get_store(issuer).deny(request_id, "alice"))
    assert query_dict == {"error": "access_denied", "state": "client-state",
                          "iss": ISSUER_URL}
    assert get_store(issuer).get_request(request_id) is None


@pytest.mark.parametrize(("policy_list", "lifetime_seconds"), [
    ([QUERY_POLICY], 0),
    ([QUERY_POLICY], 3601),
    ([QUERY_POLICY], True),
    ([], 600),
    ([cv.ToolPolicy(server="orders", tool="delete_orders")], 600),
    ([cv.ToolPolicy(server="orders", tool="query_orders", constraints=[cv.AtMost(path=["customer"], max=5)])], 600),
])
def test_invalid_approval_is_rejected(issuer, policy_list, lifetime_seconds):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge))
    with pytest.raises(ValueError):
        approve(issuer, request_id, policy_list, lifetime_seconds)
    # the request stays open for a corrected decision
    assert get_store(issuer).get_request(request_id) is not None


def test_approval_by_other_user_is_refused(issuer):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge))
    with pytest.raises(RequestNotFoundError):
        approve(issuer, request_id, user="mallory")


def test_expired_request_is_dropped(issuer):
    _, code_challenge = make_pkce_pair()
    request_id = log_in(issuer, start_authorization(issuer, code_challenge))
    store = get_store(issuer)
    now = store.clock()
    store.clock = lambda: now + REQUEST_LIFETIME_SECONDS + 1
    assert store.get_request(request_id) is None


def test_requests_waiting_for_login_are_capped(issuer, monkeypatch):
    monkeypatch.setattr(oauth, "MAX_UNBOUND_REQUESTS", 2)
    _, code_challenge = make_pkce_pair()
    first_response = start_authorization(issuer, code_challenge)
    assert start_authorization(issuer, code_challenge).status_code == 302
    response = start_authorization(issuer, code_challenge)
    assert response.status_code == 503
    assert "too many pending authorization requests" in response.text

    # a request bound to a signed-in user no longer counts
    log_in(issuer, first_response)
    assert start_authorization(issuer, code_challenge).status_code == 302
    assert start_authorization(issuer, code_challenge).status_code == 503

    # expired requests free their place
    store = get_store(issuer)
    now = store.clock()
    store.clock = lambda: now + REQUEST_LIFETIME_SECONDS + 1
    assert start_authorization(issuer, code_challenge).status_code == 302


# token endpoint

def test_code_is_single_use(issuer):
    code, code_verifier = run_flow_until_code(issuer)
    assert exchange_code(issuer, code, code_verifier).status_code == 200
    assert_token_error(exchange_code(issuer, code, code_verifier), "invalid_grant")


def test_failed_attempt_consumes_code(issuer):
    code, code_verifier = run_flow_until_code(issuer)
    other_verifier, _ = make_pkce_pair()
    assert_token_error(exchange_code(issuer, code, other_verifier), "invalid_grant")
    assert_token_error(exchange_code(issuer, code, code_verifier), "invalid_grant")


@pytest.mark.parametrize(("override_dict", "error", "status_code"), [
    ({"grant_type": "client_credentials"}, "unsupported_grant_type", 400),
    ({"code_verifier": None}, "invalid_request", 400),
    ({"client_id": "unknown"}, "invalid_client", 401),
    ({"redirect_uri": "http://127.0.0.1:6274/other"}, "invalid_grant", 400),
    ({"resource": "https://gateway.example/billing/mcp"}, "invalid_target", 400),
])
def test_token_errors(issuer, override_dict, error, status_code):
    code, code_verifier = run_flow_until_code(issuer)
    response = exchange_code(issuer, code, code_verifier, **override_dict)
    assert_token_error(response, error, status_code)


def test_optional_token_parameters_may_be_omitted(issuer):
    code, code_verifier = run_flow_until_code(issuer)
    response = exchange_code(issuer, code, code_verifier, redirect_uri=None, resource=None)
    assert response.status_code == 200


def test_code_of_other_client_is_invalid_grant(issuer):
    code, code_verifier = run_flow_until_code(issuer)
    config = get_store(issuer).config
    config.client_by_id_dict["other"] = ClientConfig("other", "Other", [REDIRECT_URI])
    assert_token_error(exchange_code(issuer, code, code_verifier, client_id="other"),
                       "invalid_grant")


def test_expired_code_is_invalid_grant(issuer):
    code, code_verifier = run_flow_until_code(issuer)
    store = get_store(issuer)
    now = store.clock()
    store.clock = lambda: now + CODE_LIFETIME_SECONDS + 1
    assert_token_error(exchange_code(issuer, code, code_verifier), "invalid_grant")


def test_non_form_body_is_invalid_request(issuer):
    response = issuer.post("/token", json={"grant_type": "authorization_code"})
    assert_token_error(response, "invalid_request")


def test_repeated_token_parameter_is_invalid_request(issuer):
    response = issuer.post("/token", content="grant_type=authorization_code&code=a&code=b",
                           headers={"content-type": "application/x-www-form-urlencoded"})
    assert_token_error(response, "invalid_request")
