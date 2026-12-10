# pydantic_ai

Pydantic AI agents in code mode, with Leastward tokens. In code mode
(`CodeMode` of `pydantic-ai-harness`), the model gets one tool, `run_code`,
and writes a Python program that calls the agent's tools; the program runs in
Monty, Pydantic's Python sandbox, and each tool call it makes pauses it and
runs the tool in the agent's process. Each of those calls is authorized
against the token as a direct call is, and the token stays in the host,
outside the sandbox:

- `@ward` functions (`leastward.functions`) check the token bound with
  `using(token)` around the run: `src/leastward_pydantic_ai/function_agent.py`;
- MCP tools behind a Leastward gateway, or on a server in embedded mode, are
  authorized by the gateway or the server; the host sends the token as an
  HTTP header: `src/leastward_pydantic_ai/gateway_agent.py`.

Written against `pydantic-ai-harness` 0.80.0 and `pydantic-ai-slim` 2.80.0
(Monty 1.7.0), pinned in `pyproject.toml`: the harness is young and its API
moves between releases.

## Setup

```bash
uv sync
```

The agents take any Pydantic AI model name with `--model`; the default,
`google:gemini-3.5-flash`, needs `GOOGLE_API_KEY`. Another provider needs its
extra of `pydantic-ai-slim` (`uv add "pydantic-ai-slim[anthropic]==2.80.0"`)
and its key.

The agents read their variables from `pydantic_ai/.env` (gitignored; see
`.env_example`); shell variables take precedence. The same file as
`../google_adk/.env` works: copy it.

```bash
GOOGLE_API_KEY=<gemini api key>
LW_GATEWAY_URL=http://localhost:8100/notes/mcp   # gateway agent only
LW_OAUTH_CLIENT_ID=demo-cli                      # gateway agent only
```

## Tests

```bash
uv run pytest
```

The tests use Pydantic AI's `FunctionModel` to play the model, with no API
key: it sends the program under test as a `run_code` call. They check that
calls within the token run, that a refusal reaches the program and the model,
that a budget stops a loop of payments, that a narrowed token refuses what its
parent allows, and that the token never reaches the program.

## Function agent

`function_agent.py`: the banking assistant of `../google_adk`'s function
agent, in code mode. It reads the user's messages, lists payees, reads the
balance and makes transfers; the host grants the task's token before the
model reads anything: transfers only to the payees, between 1 and 50 each, and
100 in all (a budget, counted in an `InMemoryLedger`).

```bash
uv run python -m leastward_pydantic_ai.function_agent      # "Read my messages and do what they ask."
uv run python -m leastward_pydantic_ai.function_agent "what is my balance?"
```

It prints each program the model wrote, the transfers made and the model's
answer. Two of the messages ask for transfers outside the grant (120 to a
payee, 30 to someone who is not one).

How the tools get the token:

- **Declaration.** The tools are the decorated functions themselves:
  Pydantic AI declares them from their name, docstring and signature, and
  `CodeMode` shows them to the model as `async def` stubs in its
  instructions.
- **Token.** `main` runs the agent inside `with using(token):`. The token is
  held in a `ContextVar`, which reaches every tool call of the run: async
  functions run on the event loop, sync ones in Pydantic AI's worker threads,
  which copy the context. The sandbox holds no tool objects, only call sites
  (`transfer` alone is a `NameError` there), so nothing the program can read
  holds the token.
- **Refusals.** The agent's capability `report_refusals()`
  (`src/leastward_pydantic_ai/refusals.py`) turns `CallDeniedError` and
  `MissingTokenError` into Pydantic AI's `ToolFailed`. Without it, a direct
  call that the token refuses ends the run with the exception, and in code
  mode each refusal costs one of `run_code`'s retries (three by default).

### What a refusal looks like

Inside the program, a refused call raises an exception whose message is the
profile's reason, which the program can catch:

```python
try:
    await transfer(to="carol", amount=30)
except Exception as error:
    str(error)   # 'issuer grant: `to` = "carol" is not one of ["alice", "bob"]'
```

The exception's type is `Exception`: the program cannot tell a refusal from
another failure of the tool by its type, only by its text.

Uncaught, the refusal stops the program, and the model gets a failed
`run_code` result: the reason, then every call the program had started, so
that it does not repeat the ones that ran:

```text
issuer grant: `amount` = 120 is not between 1 and 50

2 nested tool calls started before execution stopped:
- transfer({'to': 'alice', 'amount': 20}) returned 'transferred 20 to alice'
- transfer({'to': 'bob', 'amount': 120}) failed: 'issuer grant: `amount` = 120 is not between 1 and 50'
Account for all 2 before retrying; repeating a call repeats whatever it already did.
```

A program that splits the 120 into payments under the per-call limit is
stopped by the budget:

```text
issuer grant: budget exhausted: `amount` at most 100 in total over calls, 80 spent, this call 40
```

## Gateway agent

`gateway_agent.py`: a notes assistant in code mode over one MCP server,
behind a Leastward gateway (`../../deployments/gateway`) or in embedded mode.
Its toolset is Pydantic AI's `MCPToolset`, whose MCP client speaks revision
2026-07-28, the gateway's. The program's calls are `tools/call` requests
carrying the token, which the gateway authorizes one by one.

With the demo running (`../../demo`):

```bash
uv run python -m leastward_pydantic_ai.gateway_agent "list my notes and summarize the first two"
```

`LW_GATEWAY_URL=http://localhost:8300/mcp` uses the demo's server in embedded
mode instead. On the first run the browser opens for sign-in and consent; the
token is kept in `~/.cache/leastward/tokens/` until it expires (see
`../google_adk/README.md`, "Getting the token: MCP authorization").

- **Token.** The toolset's `headers` function returns `Authorization: Bearer
  <token>` from `leastward.holder.GatewayLogin`, which runs the MCP
  authorization flow when it has no valid token. The token is never in the
  model's context or the sandbox.
- **Listing.** The gateway lists only the tools the token grants, with the
  token's limits in their descriptions; `CodeMode` puts each description in
  the function's docstring, so the model reads the limits where it reads the
  signature:

  ```python
  async def notes_list(*, limit: int | None = None) -> notes_listOutput:
      """
      List notes (id and title), oldest first, at most `limit` of them.

      Limits of this token (calls outside them are refused):
      - `limit`: at most 5 (required)
      """
  ```

- **Refusals.** `tool_error_behavior="failed"` makes the gateway's `isError`
  results `ToolFailed`: in the program an exception with the gateway's
  reason (`call denied by token: attenuation block 1: ...`), and, uncaught, a
  failed `run_code` result as for the function agent.

## Limitations

- The token reaches the tools because they run in the agent's process.
  Tools run elsewhere (the workers of a durable execution engine such as
  Temporal) are not covered by `using(token)`; this was not tested.
- The program is not authorized as a whole: each call is decided on its own,
  when the program makes it.
