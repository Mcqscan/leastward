"""
Intention:
    Check the consent page (Studio) in a real browser against the running
    demo, as a user would use it: the tools the operator grants each user,
    typed constraint suggestions and the notice for unconstrained sensitive
    arguments, the refusal to approve with a constraint filled in but not
    added, budgets (a total over calls, a call limit), the dry run, and
    approve / deny. An approved token is then used on each demo server, to
    see that it carries exactly what was chosen on the page, its call limit
    counted by the server's budget ledger.

Implementation details:
    - every test starts its own authorization as `demo-cli` and signs in at
      Keycloak (`demo_flow.start_authorization`, `sign_in`).
    - users of the demo realm: `alice` (group `writers`, every notes tool),
      `bob` (`notes_list` and `notes_get` only), password = user name.
    - `notes_share(note_id, email)` gets `email_in_domain` on `foo.com`; its
      argument is suggested from its name. The refusal text is the
      framework's (`EmailInDomain.explain_violation`).
    - the approval test runs on the three servers (`notes`, `notes_2025`
      through the gateway, `notes_embedded` without it); the note shared is
      the first one the server lists (`notes_embedded` keeps notes per
      user).

Usage tips:
    uv run pytest test_studio.py -v
    uv run pytest test_studio.py --headed --slowmo 300   # watch it
"""

import pytest
from demo_flow import (
    SERVER_NAME_LIST,
    ConsentPage,
    call,
    call_tool,
    exchange_code,
    get_redirect_params,
    get_resource_uri,
    get_result_text,
    sign_in,
    start_authorization,
)
from playwright.sync_api import expect

ALICE_TOOL_NAME_LIST = ["notes_list", "notes_get", "notes_create", "notes_update",
                        "notes_delete", "notes_share"]
BOB_TOOL_NAME_LIST = ["notes_list", "notes_get"]
MIXED_RECIPIENTS = "x@other.org, bob@foo.com"
EMAIL_REFUSAL = "is not one bare email address in foo.com"


def open_consent(page, user="alice", server_name="notes"):
    code_verifier, captured_list = start_authorization(page, server_name)
    sign_in(page, user)
    return ConsentPage(page), code_verifier, captured_list


@pytest.mark.parametrize("user, expected_list", [("alice", ALICE_TOOL_NAME_LIST),
                                                 ("bob", BOB_TOOL_NAME_LIST)])
def test_lists_the_tools_granted_to_the_user(page, user, expected_list):
    consent, _verifier, _captured_list = open_consent(page, user)

    assert sorted(consent.get_tool_name_list()) == sorted(expected_list)
    expect(consent.get_approve_button()).to_be_disabled()
    expect(consent.get_decision()).to_contain_text("Tick at least one tool to approve.")


def test_suggests_email_type_and_notices_unconstrained_recipient(page):
    consent, _verifier, _captured_list = open_consent(page)

    consent.allow("notes_share")
    notice = consent.get_decision().locator(".warning")
    expect(notice).to_contain_text("email of notes_share looks like a recipient")
    expect(notice).to_contain_text("email address in domains")
    expect(consent.get_approve_button()).to_be_enabled()

    card = consent.select_argument("notes_share", "email (string)")
    type_select = card.get_by_label("constraint type", exact=True)
    expect(type_select).to_have_value("email_in_domain")
    expect(type_select.locator("option").first).to_have_text(
        "email address in domains (suggested from its name)")
    expect(card).to_contain_text("One bare address (name@domain) per value")

    consent.add_constraint("notes_share", "email (string)", "email_in_domain",
                           value_text="foo.com")
    expect(card.locator(".constraint-list")).to_contain_text("email: address in foo.com")
    expect(notice).to_have_count(0)


def test_refuses_approval_with_a_constraint_not_added(page):
    consent, _verifier, _captured_list = open_consent(page)

    consent.allow("notes_list")
    card = consent.fill_constraint("notes_list", "limit (integer)", "at_most", max_text="5")
    expect(consent.get_approve_button()).to_be_disabled()
    expect(consent.get_decision()).to_contain_text(
        "A constraint is filled in but not added for notes_list")

    card.get_by_role("button", name="Add constraint", exact=True).click()
    expect(card.locator(".constraint-list")).to_contain_text("limit ≤ 5")
    expect(consent.get_approve_button()).to_be_enabled()


def test_sets_budgets_and_dry_runs_them_as_a_first_call(page):
    consent, _verifier, _captured_list = open_consent(page)
    consent.allow("notes_list")
    card = consent.add_constraint("notes_list", "limit (integer)", "total_at_most",
                                  max_text="10")
    expect(card).to_contain_text("The sum of this argument over all calls")
    expect(card.locator(".constraint-list")).to_contain_text("limit: total over calls ≤ 10")

    card.get_by_label("max calls", exact=True).fill("3")
    expect(consent.get_approve_button()).to_be_disabled()
    expect(consent.get_decision()).to_contain_text(
        "A constraint is filled in but not added for notes_list")
    consent.limit_calls("notes_list", "3")
    expect(card.locator(".constraint-list")).to_contain_text("at most 3 calls")
    expect(consent.get_approve_button()).to_be_enabled()

    result = consent.dry_run("notes_list", {"limit": 12})
    expect(result.locator(".verdict")).to_have_text("Denied")
    expect(result).to_contain_text("budget exhausted")
    expect(consent.get_dry_run()).to_contain_text("counted as for the token’s first call")

    result = consent.dry_run("notes_list", {"limit": 4})
    expect(result.locator(".verdict")).to_have_text("Allowed")


def test_dry_run_shows_the_agent_refusal(page):
    consent, _verifier, _captured_list = open_consent(page)
    consent.allow("notes_share")
    consent.add_constraint("notes_share", "email (string)", "email_in_domain",
                           value_text="foo.com")

    result = consent.dry_run("notes_share", {"note_id": 1, "email": MIXED_RECIPIENTS})
    expect(result.locator(".verdict")).to_have_text("Denied")
    expect(result).to_contain_text(EMAIL_REFUSAL)

    result = consent.dry_run("notes_share", {"note_id": 1, "email": "bob@foo.com"})
    expect(result.locator(".verdict")).to_have_text("Allowed")

    result = consent.dry_run("notes_delete", {"note_id": 1})
    expect(result.locator(".verdict")).to_have_text("Denied")


@pytest.mark.parametrize("server_name", SERVER_NAME_LIST)
def test_approved_token_carries_the_choices(page, server_name):
    consent, code_verifier, captured_list = open_consent(page, server_name=server_name)
    consent.allow("notes_list")
    consent.add_constraint("notes_list", "limit (integer)", "at_most", max_text="5")
    consent.allow("notes_get")
    consent.limit_calls("notes_get", "2")
    consent.allow("notes_share")
    consent.add_constraint("notes_share", "email (string)", "email_in_domain",
                           value_text="foo.com")
    consent.set_lifetime("15 minutes")
    consent.approve()
    page.wait_for_url("http://127.0.0.1:8765/callback*")

    param_dict = get_redirect_params(captured_list)
    assert param_dict.get("state") == "browser-test"
    token_dict = exchange_code(param_dict["code"], code_verifier, server_name)
    assert 0 < token_dict["expires_in"] <= 15 * 60
    token = token_dict["access_token"]
    resource_uri = get_resource_uri(server_name)

    _status, message = call(resource_uri, token, "tools/list", {})
    listed_list = sorted(tool_dict["name"] for tool_dict in message["result"]["tools"])
    assert listed_list == ["notes_get", "notes_list", "notes_share"]

    result_dict = call_tool(resource_uri, token, "notes_list", {"limit": 3})
    assert not result_dict.get("isError"), get_result_text(result_dict)
    note_id = result_dict["structuredContent"]["result"][0]["id"]
    result_dict = call_tool(resource_uri, token, "notes_list", {"limit": 9})
    assert result_dict.get("isError") is True

    result_dict = call_tool(resource_uri, token, "notes_share",
                            {"note_id": note_id, "email": "bob@foo.com"})
    assert not result_dict.get("isError"), get_result_text(result_dict)
    result_dict = call_tool(resource_uri, token, "notes_share",
                            {"note_id": note_id, "email": MIXED_RECIPIENTS})
    assert result_dict.get("isError") is True
    assert EMAIL_REFUSAL in get_result_text(result_dict)

    for _index in range(2):
        result_dict = call_tool(resource_uri, token, "notes_get", {"note_id": note_id})
        assert not result_dict.get("isError"), get_result_text(result_dict)

    result_dict = call_tool(resource_uri, token, "notes_get", {"note_id": note_id})
    assert result_dict.get("isError") is True
    assert "budget exhausted" in get_result_text(result_dict)

    _status, message = call(resource_uri, token, "tools/call",
                            {"name": "notes_delete", "arguments": {"note_id": note_id}})
    assert message.get("error", {}).get("code") == -32602


def test_deny_sends_access_denied_to_the_client(page):
    consent, _verifier, captured_list = open_consent(page)

    consent.deny()
    page.wait_for_url("http://127.0.0.1:8765/callback*")
    param_dict = get_redirect_params(captured_list)
    assert param_dict.get("error") == "access_denied"
    assert "code" not in param_dict
