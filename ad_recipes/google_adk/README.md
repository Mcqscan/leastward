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
sub-agents, each holding a token narrowed (attenuated) from the root token.
Here the sub-agents are a reader and a writer for the `notes` server.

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
   `delegate(agent_name, task, policies_json)`, which runs a fresh instance
   of the sub-agent (new session, via ADK's `AgentTool`) with its own
   `McpToolset` and token, and returns its final answer.
3. **Per-task narrowing.** If `policies_json` is not empty, one more block
   is appended to the sub-agent's token for this task only, e.g.
   `[{"tool": "notes_delete", "constraints": [{"type": "equals", "path":
   ["note_id"], "value": 42}]}]`. The root agent is told to restrict each
   delegation to what the task needs.

Why the model choosing the restrictions is safe: a caveat block denies
every tool it does not list and can only add checks, so no block can widen
what earlier blocks allow. A bad `policies_json` can only make the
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
