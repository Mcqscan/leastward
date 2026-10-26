# google_adk

Integration tests of the `agentdiet` framework (`../../ad_framework_python`)
with Google ADK (Agent Development Kit, `google-adk`).

## Setup

```bash
uv sync
```

## Gateway agent

`src/agentdiet_adk/gateway_agent`: an ADK agent whose tools come from one
server behind an AgentDiet MCP gateway (`../../ad_gateway`). The Biscuit
token is sent as `Authorization: Bearer <token>` on every MCP request; the
agent sees only the tools the token grants.

Create `src/agentdiet_adk/gateway_agent/.env` (gitignored; shell variables
override it):

```bash
GOOGLE_GENAI_USE_VERTEXAI=FALSE
GOOGLE_API_KEY=<gemini api key>
AD_GATEWAY_URL=http://<gateway host>:<port>/<server>/mcp
AD_BISCUIT_TOKEN=<biscuit base64>
```

then:

```bash
uv run adk run src/agentdiet_adk/gateway_agent   # or: uv run adk web src/agentdiet_adk
```

The gateway accepts MCP revision 2026-07-28 only. ADK supports it with MCP
SDK 2.x (`mcp>=2.3.0`) behind the experimental flag
`ADK_ENABLE_MCP_MODERN_PROTOCOL=1`, which the agent sets itself. Without the
flag ADK uses the legacy `initialize` handshake and the gateway rejects it.

### How the agent uses the Biscuit token

The agent treats the token as an opaque bearer credential: it does not
parse, verify or attenuate it, and has no Biscuit dependency for that.

1. **Loading.** `agent.py` reads `AD_BISCUIT_TOKEN` when the module is
   imported and puts it in the static headers of the `McpToolset`
   connection: `Authorization: Bearer <token>`.
2. **Sending.** ADK's MCP client sends these headers with every HTTP request
   to `AD_GATEWAY_URL`: `server/discover`, `tools/list` and each
   `tools/call`. The gateway is stateless, so it checks the token again on
   each request.
3. **Out of the model's context.** The token appears only in HTTP headers,
   never in the prompt, tool declarations or tool results. The model cannot
   read it, leak it or swap it.
4. **What the gateway does with it.**
   - verifies the signature with the public key of the issuer named by the
     token's `root_key_id`, and checks that this issuer is trusted for the
     server in the URL;
   - `tools/list`: returns only the tools the token's authority block grants
     (`right("<server>", "<tool>")`). ADK turns these into the model's tool
     declarations, so the model sees only the granted tools;
   - `tools/call`: checks the call against the token (tool, argument
     constraints, expiry), then forwards it with the gateway's own
     credentials for the server. The token never reaches the MCP server.

How the agent sees refusals:

| Gateway response                                 | Effect on the agent                                                          |
| ------------------------------------------------ | ---------------------------------------------------------------------------- |
| HTTP 401 (bad or untrusted token, wrong issuer)  | the toolset fails to load; ADK logs an error and the agent runs **without tools** |
| JSON-RPC `-32602` (tool not granted)             | the call fails as an unknown tool                                            |
| tool result with `isError: true` (checks failed) | the model gets the reason and can correct the call or explain it to the user |

Limitations of this example:

- One static token per process: no refresh, so restart the agent to change
  it. An expired token produces `isError` results, not a 401 (see
  `../../ad_gateway/TODO.md`).
- No attenuation before delegating to sub-agents: see the delegating agent
  below.
- A failed connection does not stop the agent: with a wrong URL or a
  refused token it still answers, but without the gateway's tools. Check
  `/tmp/agents_log/agent.latest.log`.

## Delegating agent

`src/agentdiet_adk/delegating_agent`: a root agent that hands work to
pre-configured sub-agents, each holding a token narrowed (attenuated) from
the root token. Here the sub-agents are a reader and a writer for the
`notes` server. For sub-agents and grants decided entirely by the model, see
the attenuating agent below. Both share the token helpers in
`src/agentdiet_adk/gateway_tokens.py`.

```bash
uv run adk run src/agentdiet_adk/delegating_agent
```

Configuration: the same variables as the gateway agent, plus the issuer's
public key, in a `.env` in the agent folder or a parent. The `adk` CLI looks
for `.env` from the agent folder upwards, so a single `google_adk/.env`
serves both agents, provided neither agent folder has its own.

```bash
GOOGLE_GENAI_USE_VERTEXAI=FALSE
GOOGLE_API_KEY=<gemini api key>
AD_GATEWAY_URL=http://<gateway host>:<port>/notes/mcp
AD_BISCUIT_TOKEN=<biscuit base64>
AD_ISSUER_PUBLIC_KEY=ed25519/<hex>    # as in the gateway's config
```

The root token must grant every tool the sub-agents use. The public key is
needed because biscuit-python can append a block to an unverified token but
cannot serialize the result; with the key the token is verified at startup,
so a wrong key or token fails immediately.

### How the token is narrowed

```
root token (authority block: rights from the issuer)
├── + block "reader": only notes_list, notes_get          ← subagents.json
│   └── + block for one task, e.g. notes_get(note_id=42)  ← chosen by the root agent
└── + block "writer": only notes_create, notes_update, notes_delete
    └── + block for one task, e.g. notes_delete(note_id=42)
```

1. **Static narrowing.** `subagents.json` defines each sub-agent: `name`,
   `description`, `instruction` and `policies` in the framework's JSON form
   (`../../ad_framework_python`, "JSON form"). The policies' `server` must
   be the server in `AD_GATEWAY_URL`. On the first delegation the agent
   fetches the tools' `inputSchema`s through the gateway with the root
   token, compiles each sub-agent's policies with
   `agentdiet.caveats.compile_caveat_block` and appends the block to the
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

Why the model choosing the restrictions is safe: a caveat block denies
every tool it does not list and can only add checks, so no block can widen
what earlier blocks allow. A bad `policies` can only make the
sub-agent's token narrower or unusable. Attenuation is offline: it needs no
private key and does not contact the gateway.

Like the root token, the narrowed tokens travel only in the `Authorization`
header, never in the models' context.

Each sub-agent's toolset also lists only its own tools (`tool_filter`). The
gateway still lists tools that caveat blocks removed (see
`../../ad_gateway/TODO.md`). The filter keeps them out of the model's view;
the token is what refuses them.

Errors in a `delegate` call (unknown sub-agent, malformed policies, a tool
outside the sub-agent's set, a constraint that does not fit the tool's
schema) come back to the root model as `{"error": ...}` so it can correct
them. A call refused by a narrowed token reaches the sub-agent as an
`isError` result with the failed checks.

## Attenuating agent

`src/agentdiet_adk/attenuating_agent`: agent-driven attenuation. There are
no pre-configured sub-agents: for each task the root agent decides which
tools and argument values a new sub-agent gets, and the harness narrows the
root token to exactly that.

```bash
uv run adk run src/agentdiet_adk/attenuating_agent
```

Configuration: the same `.env` as the delegating agent (`GOOGLE_API_KEY`,
`AD_GATEWAY_URL`, `AD_BISCUIT_TOKEN`, `AD_ISSUER_PUBLIC_KEY`).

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
  `grep -A10 "granted block" /tmp/agents_log/agent.latest.log`.
- **Missing arguments:** a constraint denies calls that omit its argument,
  even when the tool has a default (e.g. `at_most` on `limit` refuses
  `notes_list()` without `limit`), unless the constraint has
  `"required": false`.

### How the model writes policies

`policies` is a typed parameter, `list[ToolConstraintsModel]`, from the
framework's typed models (`agentdiet.caveats.policy_models`, the same
models ad_studio uses for its API; needs the `agentdiet[models]` extra). A
`ToolConstraintsModel` is a policy without `server`, since the server is
the one in `AD_GATEWAY_URL`. ADK puts the models' JSON schema in the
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
the raw dict through. `json_form` would then ignore a misspelled
`constraints` key and grant the tool without constraints.

Nothing checks the *meaning*: a model that pins the wrong note id gets a
valid, wrong grant.
