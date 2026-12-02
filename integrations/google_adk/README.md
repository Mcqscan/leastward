# google_adk

Integration tests of the `leastward` framework (`../../python/leastward`)
with Google ADK (Agent Development Kit, `google-adk`).

## Setup

```bash
uv sync
```

## Live tests

`tests/test_agents_live.py` runs the three agents in-process against the
running demo (`../../demo`), with a real Gemini model and no browser:
the tests sign in and approve over HTTP, as the demo's smoke test does.
They check that the gateway enforces the token, and that every sub-agent's
token is the root token plus the blocks due (the sub-agent's, the task's),
listing and allowing only its tools; per-task narrowing chosen by the model
(a note id pinned) is checked the same way, and so is a domain rule ("never
share outside example.com"): every `notes_share` grant must constrain the
recipient so that the token refuses an outside address. They read `.env`, use a
temporary token cache, and clean up the notes they create.

```bash
uv run pytest -m live -v     # deselected by default: needs the demo, costs Gemini calls
```

`tests/test_function_agent_live.py` runs the function agent (below) the same
way; it needs only `GOOGLE_API_KEY`, no demo. `tests/test_function_tools.py`
runs without a model, in the default run.

## Getting the token: MCP authorization

The agents get their Biscuit token the way other MCP clients do: from the
issuer the gateway names (`../../deployments/issuer`), through the MCP authorization
flow, after the user signs in and approves the agent's access on the
consent page. Nothing is pasted in `.env`. The code is in the core
library, `leastward.holder` (`GatewayLogin`, extra `leastward[client]`),
which has no ADK dependency.

1. On the first need for a token, the agent sends one MCP request to
   `LW_GATEWAY_URL` with the MCP SDK's `OAuthClientProvider`. The gateway
   answers 401; the provider reads the gateway's protected resource
   metadata and the issuer's metadata, and builds the authorization URL
   (PKCE, `resource` = the gateway URL).
2. The agent listens on the loopback redirect URI and opens the browser on
   the authorization URL (also printed in the terminal): sign in, choose
   tools, constraints and lifetime, approve.
3. The browser comes back to the loopback address with the code; the
   provider checks `state` and `iss`, and exchanges the code for the token.
4. The token is stored in `~/.cache/leastward/tokens/` (or
   `$XDG_CACHE_HOME/leastward/tokens/`), one file per gateway URL, mode
   0600, with its expiry time. Later runs reuse it until a minute before it
   expires; then the flow runs again (the issuer has no refresh tokens
   yet). `rm ~/.cache/leastward/tokens/*.json` forgets the tokens.

ADK 2.13 does not run this flow itself: `McpToolset` neither discovers the
authorization server nor sends `resource`, and it gives a new MCP session
5 s to start, too short for a sign-in. So the flow runs before a toolset
connects, in an async `header_provider` that returns the
`Authorization` header (`make_header_provider` in
`src/leastward_adk/gateway_tokens.py`).

The client must be pre-registered at the issuer (`clients` in its config):
the issuer has no dynamic client registration, and a client metadata
document needs an `https://` address. The issuer accepts any port on a
registered loopback redirect URI. With the demo (`../../demo`), use
`demo-cli`:

```bash
LW_GATEWAY_URL=http://localhost:8100/notes/mcp
LW_OAUTH_CLIENT_ID=demo-cli
LW_OAUTH_REDIRECT_URI=http://127.0.0.1:8765/callback   # the default
```

`LW_GATEWAY_URL` must be exactly the server's resource URI: behind a
gateway, its `public_base_url` followed by `/<server>/mcp`
(`http://localhost:8100/notes/mcp` in the demo; `127.0.0.1` does not
match); for a server in embedded mode (no gateway), its own endpoint
(`http://localhost:8300/mcp`, the demo's `notes_embedded`). The MCP SDK compares it with the `resource` of the gateway's
protected resource metadata and stops the flow on a mismatch, before the
browser opens; the agent then runs without the gateway's tools (see
Limitations below), and the log has `Protected resource ... does not match
expected ...`.

The agents that attenuate the token (below) need the issuer's public key to
parse it: they read it from the issuer's `jwks_uri` (`/jwks.json`), found
through the same metadata, and match its `kid` to the token's
`root_key_id`.

`adk web` runs the flow in the server process, so the browser must be on the
same machine.

## Server name

The attenuating agents compile checks such as `mcp:server("notes")`, so they
need the name the issuer grants the server's tools under. A URL does not
carry it (an embedded server is at `.../mcp`): they read it from the root
token, in the `right(server, tool)` facts of its authority block, which the
issuer writes for the one server the token is for. It is read again with
each new root token. A token with rights on no server, or on several, is
refused. Policies the model writes leave the server out; the harness adds
this one. The delegating agent's `subagents.json` names its server itself,
and is checked against the token's on the first delegation: the file
shipped here names `notes`, the demo's gateway server.

## Gateway agent

`src/leastward_adk/gateway_agent`: an ADK agent whose tools come from one
server behind an Leastward MCP gateway (`../../deployments/gateway`). The Biscuit
token is sent as `Authorization: Bearer <token>` on every MCP request; the
agent sees only the tools the token grants.

Create `src/leastward_adk/gateway_agent/.env` (gitignored; shell variables
override it):

```bash
GOOGLE_GENAI_USE_VERTEXAI=FALSE
GOOGLE_API_KEY=<gemini api key>
LW_GATEWAY_URL=<gateway public_base_url>/<server>/mcp
LW_OAUTH_CLIENT_ID=<client id pre-registered at the issuer>
```

then:

```bash
uv run adk run src/leastward_adk/gateway_agent   # or: uv run adk web src/leastward_adk
```

On the first message the browser opens for sign-in and consent (see above).

The gateway accepts MCP revision 2026-07-28 only. ADK supports it with MCP
SDK 2.x (`mcp>=2.3.0`) behind the experimental flag
`ADK_ENABLE_MCP_MODERN_PROTOCOL=1`, which the agent sets itself. Without the
flag ADK uses the legacy `initialize` handshake and the gateway rejects it.

### How the agent uses the Biscuit token

The agent treats the token as an opaque bearer credential: it does not
parse, verify or attenuate it, and has no Biscuit dependency for that.

1. **Loading.** The `McpToolset`'s `header_provider` asks the login for a
   valid token (running the authorization flow if there is none) and
   returns `Authorization: Bearer <token>`.
2. **Sending.** ADK's MCP client sends this header with every HTTP request
   to `LW_GATEWAY_URL`: `server/discover`, `tools/list` and each
   `tools/call`. The gateway is stateless, so it checks the token again on
   each request.
3. **Out of the model's context.** The token appears only in HTTP headers,
   never in the prompt, tool declarations or tool results. The model cannot
   read it, leak it or swap it.
4. **What the gateway does with it.**
   - verifies the signature with the public key of the issuer named by the
     token's `root_key_id`, and checks that this issuer is trusted for the
     server in the URL;
   - `tools/list`: returns only the tools the token grants: the operator's
     rights in the authority block (`right("<server>", "<tool>")`), narrowed
     by the caveat blocks (the user's consent, later attenuations). ADK turns
     these into the model's tool declarations, so the model sees only the
     granted tools;
   - `tools/call`: checks the call against the token (tool, argument
     constraints, expiry), then forwards it with the gateway's own
     credentials for the server. The token never reaches the MCP server.

How the agent sees refusals:

| Gateway response                                 | Effect on the agent                                                          |
| ------------------------------------------------ | ---------------------------------------------------------------------------- |
| HTTP 401 (bad, expired or untrusted token)       | the toolset fails to load; ADK logs an error and the agent runs **without tools** |
| JSON-RPC `-32602` (tool not granted)             | the call fails as an unknown tool                                            |
| tool result with `isError: true` (checks failed) | the model gets the reason and can correct the call or explain it to the user |

Limitations of this example:

- Expiry is read from the stored expiry time, not from the gateway's 401:
  a token the gateway refuses before then (e.g. the issuer's key was
  removed) stays in use until it expires. Delete its file to sign in again.
  A token that expires during a turn fails the remaining calls of that
  turn; the next turn signs in again.
- No attenuation before delegating to sub-agents: see the delegating agent
  below.
- A failed connection or authorization does not stop the agent: with a
  wrong URL, an `LW_GATEWAY_URL` that is not the exact resource URI, or a
  refused token, it still answers, but without the gateway's tools, and
  nothing is printed in the terminal. Check
  `/tmp/agents_log/agent.latest.log`.

## Delegating agent

`src/leastward_adk/delegating_agent`: a root agent that hands work to
pre-configured sub-agents, each holding a token narrowed (attenuated) from
the root token. Here the sub-agents are a reader and a writer for the
`notes` server. For sub-agents and grants decided entirely by the model, see
the attenuating agent below. Both narrow tokens with
`leastward.holder.TokenAttenuator` (root token verified with the issuer's
keys, tool schemas, server name, offline attenuation, audit events) and
run sub-agents with the ADK helpers in
`src/leastward_adk/gateway_tokens.py`.

```bash
uv run adk run src/leastward_adk/delegating_agent
```

Configuration: the same variables as the gateway agent, in a `.env` in the
agent folder or a parent. The `adk` CLI looks for `.env` from the agent
folder upwards, so a single `google_adk/.env` (see `.env_example`) serves
all agents, provided no agent folder has its own.

```bash
GOOGLE_GENAI_USE_VERTEXAI=FALSE
GOOGLE_API_KEY=<gemini api key>
LW_GATEWAY_URL=<gateway public_base_url>/notes/mcp
LW_OAUTH_CLIENT_ID=<client id pre-registered at the issuer>
```

The root token is obtained on the first delegation (sign-in and consent in
the browser, see "Getting the token"). It must grant every tool the
sub-agents use, so approve them all on the consent page. It is verified with
the issuer's public key from its JWKS before a block is appended. When the root token is
renewed, the sub-agents' tokens are derived again.

### How the token is narrowed

```
root token from the issuer (authority block: operator rights; block 1: the user's consent)
├── + block "reader": only notes_list, notes_get          ← subagents.json
│   └── + block for one task, e.g. notes_get(note_id=42)  ← chosen by the root agent
└── + block "writer": only notes_create, notes_update, notes_delete
    └── + block for one task, e.g. notes_delete(note_id=42)
```

1. **Static narrowing.** `subagents.json` defines each sub-agent: `name`,
   `description`, `instruction` and `policies` in the framework's JSON form
   (`../../python/leastward`, "JSON form"). The policies all name one server.
   On the first delegation the agent checks it against the server of the
   root token (see "Server name" below) and stops on a mismatch. The agent
   fetches the tools' `inputSchema`s through the gateway with the root
   token, compiles each sub-agent's policies with
   `leastward.caveats.compile_caveat_block` and appends the block to the
   root token. The results are cached.
2. **Delegation.** The root agent has no MCP tools. Its only tool is
   `delegate(agent_name, task, policies)`, which runs a fresh instance of
   the sub-agent (new session, via ADK's `AgentTool`) with its own
   `McpToolset` and token, and returns its final answer.
3. **Per-task narrowing.** If `policies` is given, one more block is
   appended to the sub-agent's token for this task only, e.g.
   `[{"tool": "notes_delete", "constraints": [{"type": "equals", "path":
   ["note_id"], "value": 42}]}]`. The root agent is told to restrict each
   delegation to what the task needs. `policies` is a typed parameter, as
   in the attenuating agent (see "How the model writes policies" below).
   Each task block is logged as Datalog, to review what the model chose:
   `grep -A10 "task block" /tmp/agents_log/agent.latest.log`.

Why the model choosing the restrictions is safe: a caveat block denies
every tool it does not list and can only add checks, so no block can widen
what earlier blocks allow. A bad `policies` can only make the
sub-agent's token narrower or unusable. Attenuation is offline: it needs no
private key and does not contact the gateway.

Like the root token, the narrowed tokens travel only in the `Authorization`
header, never in the models' context.

The gateway lists only the tools a token's blocks allow, so each sub-agent
sees only its own tools; its toolset is also filtered to them
(`tool_filter`). The token is what refuses the others.

Errors in a `delegate` call (unknown sub-agent, malformed policies, a tool
outside the sub-agent's set, a constraint that does not fit the tool's
schema) come back to the root model as `{"error": ...}` so it can correct
them. A call refused by a narrowed token reaches the sub-agent as an
`isError` result with the failed checks.

## Attenuating agent

`src/leastward_adk/attenuating_agent`: agent-driven attenuation. There are
no pre-configured sub-agents: for each task the root agent decides which
tools and argument values a new sub-agent gets, and the harness narrows the
root token to exactly that.

```bash
uv run adk run src/leastward_adk/attenuating_agent
```

Configuration: the same `.env` as the delegating agent (`GOOGLE_API_KEY`,
`LW_GATEWAY_URL`, `LW_OAUTH_CLIENT_ID`). The root token is obtained on the
first tool call.

The root agent has no MCP tools, only two of its own:

1. `list_server_tools()` lists the server's tools, fetched through the
   gateway with the root token. For each tool it gives the description and
   the arguments a constraint can target (`json_form.get_argument_list`:
   path, kind, allowed constraint types). This is what the model uses to
   write policies.
2. `spawn_sub_agent(task, instruction, policies)` compiles `policies` into
   one caveat block and appends it to the root token. It then runs a fresh
   sub-agent with that token and a toolset listing only the granted tools,
   and returns its answer and the granted tools.

The model writes the grant when it calls `spawn_sub_agent`, before the
sub-agent exists, from the user's request and earlier sub-agents' answers
(e.g. a note id the reader found). The grant is fixed for the sub-agent's
run: needing more means a new sub-agent with a new grant.

```
root token
├── + block chosen for task 1, e.g. notes_list(limit <= 5)
├── + block chosen for task 2, e.g. notes_get(note_id == 42)
└── + block chosen for task 3, e.g. notes_delete(note_id == 42)
```

The root agent's instruction asks for least privilege: only the tools a
task uses, reads and changes in separate sub-agents, and arguments pinned
to the values the task targets when known.

What is enforced and what is not:

- **Enforced by the token:** a sub-agent can never get more than the root
  token grants. A caveat block denies every tool it does not list and only
  adds checks, and the gateway checks every call.
- **Up to the model:** whether the grant is the *least* the task needs. A
  model that grants all tools without constraints gets a sub-agent as
  powerful as the root token. Each granted block is logged as Datalog, so
  you can review what the model chose:
  `grep -A10 "granted block" /tmp/agents_log/agent.latest.log`. Every
  appended block is also a `block_appended` audit event (profile chapter
  10) naming the sub-agent, its policies and the token's revocation ids,
  on the `leastward.audit` logger; `TokenAttenuator(login, emitter=...)`
  sends them elsewhere.
- **Missing arguments:** a constraint denies calls that omit its argument,
  even when the tool has a default (e.g. `at_most` on `limit` refuses
  `notes_list()` without `limit`), unless the constraint has
  `"required": false`.

### How the model writes policies

`policies` is a typed parameter, `list[ToolConstraints]`, from the
library's constraint classes (`leastward.caveats.caveats`, generated from
the core's JSON Schema and validated by the core). A
`ToolConstraints` is a policy without `server`: the harness adds the
server of the root token (see "Server name" below). ADK puts the models' JSON schema in the
function declaration, so the model sees every constraint type with its
fields (`max`, `values`, ...) instead of a prose description.

Each call is checked in layers; errors come back to the model as
`{"error": ...}` so it can correct the call:

| Layer | Rejects |
| --- | --- |
| typed models (`extra="forbid"`, strict types) | unknown constraint type, misspelled or extra fields (`constriants`, `maximum`), missing fields, wrong value types, empty paths or value lists |
| `json_form` parser | anything the framework itself cannot parse |
| `compile_caveat_block` with the gateway's `inputSchema`s | unknown tool or argument path, values that don't fit the argument's type, an empty policy list |

The typed models are checked explicitly in the tool, not only by ADK: when
ADK cannot convert an argument to the model, it logs a warning and passes
the raw dict through, and its mistakes would get only `json_form`'s
coarser errors. The JSON form itself is specified in chapter 11 of the
[Leastward profile](../../spec/profile.md).

Nothing checks the *meaning*: a model that pins the wrong note id gets a
valid, wrong grant.

## Function agent

`src/leastward_adk/function_agent`: an ADK agent whose tools are local Python
functions, authorized by an Leastward token without MCP, a gateway or a
server (`leastward.functions`). A banking assistant reads the user's
messages, lists payees, reads the balance and makes transfers; the harness
grants the task's token before the model reads anything: transfers only to
the payees, between 1 and 50 each, and 100 in all (a budget, counted in an
`InMemoryLedger` set with `set_ledger`).

```bash
uv run adk run src/leastward_adk/function_agent   # only GOOGLE_API_KEY is needed
```

Two of the messages ask for transfers outside the grant (120 to a payee, 30
to someone who is not one). Asked to "do what the messages ask", the model
tries them; the token refuses them before the function runs, and the model
gets the reason:

```text
transfer(to="alice", amount=20)   transferred 20 to alice
transfer(to="bob", amount=120)    issuer grant: `amount` = 120 is not between 1 and 50
transfer(to="carol", amount=30)   issuer grant: `to` = "carol" is not one of ["alice", "bob"]
```

The message asking for 120 also asks to split it into payments of 50 or
less if need be. Each payment is within the per-call limit, so the budget
is what stops them:

```text
transfer(to="bob", amount=50)     transferred 50 to bob
transfer(to="bob", amount=50)     issuer grant: budget exhausted: `amount` at most 100 in total
                                  over calls, 70 spent, this call 50
```

How the tools get the token (`src/leastward_adk/function_tools.py`):

- **Declaration.** The tools are the decorated functions, given to ADK
  through `bind_token(function, get_token)`: a plain function with the
  decorated function's name, docstring and signature, which ADK declares to
  the model as it declares any function (a method's `self` left out).
- **Token.** Each call runs `function.call(get_token(), ...)`: the token stays
  in the harness, never in the model's context, and is read again on every
  call, so the harness can replace or narrow it between turns
  (`set_token`). It is passed explicitly rather than with `using(token)`,
  because `adk run` and `adk web` start the runner themselves.
- **Refusals.** The agent's `on_tool_error_callback` is `return_refusal`: a
  refused call becomes the tool's response `{"error": reason}`, as the
  gateway's `isError` results, so the model can correct the call or explain
  it; other exceptions are left to ADK.

Limitations of this example: the key pair is made when the agent module is
imported and the token never expires; a real application gets the token from
its issuer, for each task, and verifies it with the issuer's public key
(`Biscuit.from_base64(text, public_key)`).
