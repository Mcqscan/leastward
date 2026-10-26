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
- No attenuation before delegating to sub-agents. To delegate, append a
  caveat block (`agentdiet.caveats.compile_caveat_block`,
  `token.append(block)`) and give the sub-agent its own `McpToolset` with
  the attenuated token.
- A failed connection does not stop the agent: with a wrong URL or a
  refused token it still answers, but without the gateway's tools. Check
  `/tmp/agents_log/agent.latest.log`.
