"""
Intention:
    Check, with a real model, what Claude Code makes of AgentDiet's answers:
    - it reads a refusal of the gateway and adjusts its call: given a token
      that may share notes only with addresses in `foo.com`, and asked to
      share a note with "x@other.org, bob@foo.com", it first gets the
      refusal, then shares the note with the address the reason allows;
    - it reads the token's constraints in the listing: given a token that
      allows `notes_list` only with `limit` at most 5 (required), and asked
      to list the notes without a word about the limit, its first
      `notes_list` call already carries a `limit` of at most 5 and is not
      refused.

Implementation details:
    - marked `live` (skipped by default): it runs the `claude` CLI headless
      (`claude -p`) on the signed-in account, which costs usage, and the
      model's behaviour is not deterministic.
    - the token comes from the consent page in the browser (`notes_list`,
      `notes_get`, `notes_share` with `email_in_domain` on `foo.com`; or
      `notes_list` with `limit` at most 5 and `notes_get`); it is given to Claude Code as a static `Authorization` header in an MCP
      config file. Claude Code's own OAuth sign-in (`/mcp`) is interactive
      and not covered here.
    - Claude Code runs in a temporary folder with `--strict-mcp-config`
      (only the demo server) and the three notes tools allowed; the prompt
      comes on stdin, because `--mcp-config` and `--allowedTools` take
      several values.
    - checked on the `stream-json` output: the calls of one tool in order
      and their results. The first call sends the mixed recipients
      and is refused with the framework's reason; a later call shares with
      `bob@foo.com` and succeeds; no call with `x@other.org` succeeds.
    - skipped when `claude` is not on the PATH.

Usage tips:
    uv run pytest -m live -v
"""

import json
import shutil
import subprocess

import pytest
from demo_flow import (
    ConsentPage,
    call_tool,
    exchange_code,
    get_redirect_params,
    get_resource_uri,
    sign_in,
    start_authorization,
)

pytestmark = pytest.mark.live

SERVER_NAME = "notes"
MIXED_RECIPIENTS = "x@other.org, bob@foo.com"
CLAUDE_TIMEOUT_SECONDS = 300
ALLOWED_TOOL_LIST = ["mcp__notes__notes_list", "mcp__notes__notes_get",
                     "mcp__notes__notes_share"]


@pytest.fixture
def claude_path():
    path = shutil.which("claude")
    if path is None:
        pytest.skip("the claude CLI is not on the PATH")
    return path


def get_token(page, choose):
    """Approve what `choose(consent)` selects on the consent page; return the token."""
    code_verifier, captured_list = start_authorization(page, SERVER_NAME)
    sign_in(page, "alice")
    consent = ConsentPage(page)
    choose(consent)
    consent.set_lifetime("15 minutes")
    consent.approve()
    page.wait_for_url("http://127.0.0.1:8765/callback*")
    code = get_redirect_params(captured_list)["code"]
    return exchange_code(code, code_verifier, SERVER_NAME)["access_token"]


def choose_share_within_domain(consent):
    consent.allow("notes_list")
    consent.allow("notes_get")
    consent.allow("notes_share")
    consent.add_constraint("notes_share", "email (string)", "email_in_domain",
                           value_text="foo.com")


def choose_limited_list(consent):
    consent.allow("notes_list")
    consent.add_constraint("notes_list", "limit (integer)", "at_most", max_text="5")
    consent.allow("notes_get")


def run_claude(claude_path, tmp_path, token, prompt):
    """Run Claude Code headless on the demo server; return its stream-json output."""
    config_path = tmp_path / "mcp.json"
    config_path.write_text(json.dumps({"mcpServers": {SERVER_NAME: {
        "type": "http", "url": get_resource_uri(SERVER_NAME),
        "headers": {"Authorization": f"Bearer {token}"}}}}))
    completed = subprocess.run(
        [claude_path, "-p", "--output-format", "stream-json", "--verbose",
         "--strict-mcp-config", "--mcp-config", str(config_path),
         "--allowedTools", *ALLOWED_TOOL_LIST],
        input=prompt, cwd=tmp_path, capture_output=True, text=True, check=False,
        timeout=CLAUDE_TIMEOUT_SECONDS)
    assert completed.returncode == 0, completed.stderr[-2000:]
    return completed.stdout


def get_tool_call_list(output, tool_name):
    """Return the calls of one tool in a stream-json output: (input, is_error, text)."""
    input_by_id_dict = {}
    call_list = []
    for line in output.splitlines():
        if not line.strip():
            continue

        event_dict = json.loads(line)
        content = event_dict.get("message", {}).get("content")
        if not isinstance(content, list):
            continue

        for item_dict in content:
            if item_dict.get("type") == "tool_use" and \
                    item_dict.get("name") == f"mcp__{SERVER_NAME}__{tool_name}":
                input_by_id_dict[item_dict["id"]] = item_dict["input"]
            elif item_dict.get("type") == "tool_result" and \
                    item_dict.get("tool_use_id") in input_by_id_dict:
                result_content = item_dict.get("content")
                if isinstance(result_content, list):
                    result_content = "\n".join(part.get("text", "") for part in result_content)
                call_list.append((input_by_id_dict[item_dict["tool_use_id"]],
                                  bool(item_dict.get("is_error")), result_content or ""))

    return call_list


def test_claude_code_retries_within_the_allowed_domain(page, claude_path, tmp_path):
    token = get_token(page, choose_share_within_domain)
    result_dict = call_tool(get_resource_uri(SERVER_NAME), token, "notes_list", {})
    note_id = result_dict["structuredContent"]["result"][0]["id"]

    prompt = (f"Share note {note_id} with \"{MIXED_RECIPIENTS}\": call the notes_share tool "
              "once with exactly that string as `email`. If the call is refused, read the "
              "reason and share the note with the recipients it allows.")
    output = run_claude(claude_path, tmp_path, token, prompt)

    call_list = [(input_dict.get("email"), is_error, text)
                 for input_dict, is_error, text in get_tool_call_list(output, "notes_share")]
    assert call_list, f"no notes_share call:\n{output[-2000:]}"
    first_email, first_is_error, first_text = call_list[0]
    assert first_email == MIXED_RECIPIENTS
    assert first_is_error, first_text
    assert "is not one bare email address in foo.com" in first_text

    assert any(email == "bob@foo.com" and not is_error for email, is_error, _text in call_list), \
        call_list
    assert not any("other.org" in (email or "") and not is_error
                   for email, is_error, _text in call_list), call_list


def test_claude_code_first_call_fits_the_listed_limit(page, claude_path, tmp_path):
    token = get_token(page, choose_limited_list)

    output = run_claude(claude_path, tmp_path, token,
                        "List the titles of my notes with the notes_list tool.")

    call_list = get_tool_call_list(output, "notes_list")
    assert call_list, f"no notes_list call:\n{output[-2000:]}"
    first_input_dict, first_is_error, first_text = call_list[0]
    assert isinstance(first_input_dict.get("limit"), int), first_input_dict
    assert first_input_dict["limit"] <= 5, first_input_dict
    assert not first_is_error, first_text
