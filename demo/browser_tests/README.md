# browser_tests

Browser tests of the running demo: the checks that used to be manual (Studio
in a browser, a standard MCP client, Claude Code) automated with
[Playwright](https://playwright.dev/python/).

Not part of any default test run: this folder is its own uv project, outside
the workspace, so `uv sync` and the subprojects' `uv run pytest` never install
Playwright or a browser.

| File | What it checks | Model |
| ---- | -------------- | ----- |
| `test_studio.py` | the consent page: tools granted per user (alice, bob), the `email_in_domain` suggestion and the notice for an unconstrained recipient, Approve refused while a constraint is filled in but not added, the dry run's refusal message, approve on each server (the token lists and allows exactly what was chosen, refusals carry the reason), deny | none |
| `test_sdk_client.py` | the official MCP Python SDK client runs the whole authorization by itself on each server (discovery, PKCE, `resource`), the browser doing sign-in and consent | none |
| `test_claude_code_live.py` | `claude -p` with a token limited to `foo.com` recipients: the refused call, then a call within the domain | real (`live`) |

`demo_flow.py` holds the shared steps (authorization as `demo-cli`, Keycloak
sign-in, consent page actions, token exchange, direct MCP calls).

## Run

Once, from this folder (Chromium goes to `~/.cache/ms-playwright`, about
150 MB):

```bash
uv sync
uv run playwright install chromium
```

With the demo running (`docker compose -f demo/compose.yaml up --build -d`
from the repository root):

```bash
uv run pytest                          # Studio and SDK client, about 15 s
uv run pytest -m live                  # Claude Code: uses the signed-in account
uv run pytest --headed --slowmo 300    # watch the browser
```

The run stops at once if the demo does not answer. The live test is skipped
when `claude` is not on the PATH; it gives Claude Code the token as a static
header, so Claude Code's own OAuth sign-in (`/mcp`) stays a manual check.
