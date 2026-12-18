# gateway

MCP (Model Context Protocol) gateway that authorizes tool calls with
[Biscuit](https://www.biscuitsec.org/) tokens, built on the `leastward`
framework (`../../python/leastward`).

The gateway is deployed by the operator of one or several MCP servers, in
front of them, as their only entry point. For each request it:

- verifies the token against the public key of its issuer, and its expiry;
- lists only the tools the token allows (`tools/list`): granted by its first
  block and not removed by attenuation, with the token's constraints in their
  description and `inputSchema`; or all of them, unchanged, for a catalog
  token;
- checks each `tools/call` against the token: server, tool, arguments, date,
  endpoint (`mcp:resource`);
- forwards allowed calls to the server with the gateway's own credentials
  for that server. The token never reaches the servers.

The servers need no change and no Biscuit library. The gateway does not
issue tokens: issuers (such as the Leastward issuer) do, and the gateway
trusts those whose public keys it is configured with. Each server publishes OAuth protected
resource metadata (RFC 9728) naming the authorization server, so standard
MCP clients find where to get a token (see [OAuth discovery](#oauth-discovery)).

## Requirements

- Python 3.11+; [uv](https://docs.astral.sh/uv/) to run from the sources.
- MCP servers speaking protocol revision **2026-07-28** over Streamable HTTP,
  or, when the operator allows it per server, an older revision (2025-03-26
  to 2025-11-25, see [Older servers](#older-servers)). Agents must use
  2026-07-28 in either case; older revisions are refused.
- Tokens built with a `root_key_id` (`BiscuitBuilder.set_root_key_id`): the
  gateway uses it to pick the issuer's public key.

## Run

```bash
pip install leastward-gateway
LW_GATEWAY_CONFIG=gateway_config.json ORDERS_TOKEN=<token> lw-gateway
```

From the sources, in this directory:

```bash
uv sync
LW_GATEWAY_CONFIG=gateway_config.json ORDERS_TOKEN=<token> uv run lw-gateway
```

| Variable            | Default     | Meaning                         |
| ------------------- | ----------- | ------------------------------- |
| `LW_GATEWAY_CONFIG` | (required)  | path to the configuration file  |
| `LW_GATEWAY_HOST`   | `127.0.0.1` | listen address                  |
| `LW_GATEWAY_PORT`   | `8100`      | listen port                     |

The gateway connects to every server at startup, fetches its tools and fails
to start if a server is unreachable or does not speak a revision accepted
for it (2026-07-28 by default). A
server lost later (e.g. restarted) does not stop the gateway: it reconnects
every 5 s and refetches the tools, keeping the last tool list meanwhile;
calls during the outage get 502.

## Configuration
Use [example config](gateway_config_example.json):
```json
{
  "public_base_url": "https://gateway.example.com",
  "authorization_server": "https://issuer.example.com",
  "authorizer_max_time_ms": 200,
  "listing_constraint_description": true,
  "listing_constraint_keywords": true,
  "listing_constraint_description_max_length": 600,
  "audit_fail_closed": false,
  "token_cache": true,
  "token_cache_size": 4194304,
  "token_max_blocks": 32,
  "budget_ledger": {
    "type": "sqlite",
    "path": "/var/lib/gateway/budgets.sqlite3",
    "timeout_seconds": 5,
    "cleanup_seconds": 3600,
    "retention_seconds": 7776000
  },
  "issuers": {
    "issuer": {
      "root_key_id": 1,
      "public_key": "ed25519/<hex>",
      "servers": ["orders", "inventory"],
      "catalog": true
    }
  },
  "servers": {
    "orders": {
      "url": "http://10.0.0.5:9000/mcp",
      "bearer_token_env": "ORDERS_TOKEN",
      "passthrough": false,
      "audit_arguments": false
    },
    "inventory": {
      "url": "http://10.0.0.6:9000/mcp",
      "bearer_token_env": "INVENTORY_TOKEN",
      "protocol_versions": ["2025-06-18", "2025-11-25"],
      "session": "per_token",
      "max_sessions": 100,
      "max_sessions_per_user": 10,
      "session_idle_seconds": 600
    }
  }
}
```

- **Public base URL.** `public_base_url` is the URL agents reach the gateway
  at, behind any reverse proxy. Each server's endpoint URI,
  `<public_base_url>/<server>/mcp`, is added to every authorization as
  `mcp:resource("<uri>")`, so an issuer can bind a token to one server with
  `check if mcp:resource("<uri>")`. It must be canonical, as tokens compare
  it byte for byte: http(s), lowercase scheme and host, no user info, query,
  fragment or trailing slash.
- **Authorization server.** `authorization_server` is the issuer identifier
  of the OAuth authorization server (the issuer's `public_url`) that MCP
  clients get tokens from. Clients compare it byte for byte with that
  server's metadata, so it must be canonical too. Its signing keys still
  need an entry in `issuers`.
- **Authorizer time limit.** `authorizer_max_time_ms` (optional, positive
  integer, default 200) stops each token evaluation (listing, call,
  passthrough) after this time and answers HTTP 503 with JSON-RPC error
  `-32603` ("the server is too busy to authorize this call; try again
  later"): a safety net for a busy host, not a refusal. What bounds the
  work is deterministic: the step limit, and the cost of a call against
  the token's pattern checks (a call past it is refused, "send fewer items
  per call"). Tokens hold only blocks a Leastward compiler writes, so an
  authorization stays within about 20 ms on an idle host; Biscuit holds
  the GIL while it evaluates, so it pauses every request of the process.
- **Constraint-aware listing.** `tools/list` shows the token's constraints,
  so the model's first call fits them instead of learning them from a
  refusal. `listing_constraint_description` (optional, default `true`)
  appends them to each tool's description:

  ```text
  List notes.

  Limits of this token (calls outside them are refused):
  - `limit`: at most 5 (required)
  ```

  `listing_constraint_keywords` (optional, default `true`) adds JSON Schema
  keywords to each listed `inputSchema` (`required`, `maximum`, `minimum`,
  `const`, `enum`, `maxItems`, `items.enum`), never stricter than the token;
  dates and string classes (domains, hosts, paths) are in the description
  only. `listing_constraint_description_max_length` (optional, positive
  integer, default 600) caps the text added to a description. Both off list
  the servers' tools unchanged. Calls are still validated against the
  server's own schema and decided by the token. Hand-written Datalog is not
  shown: a token with such checks gets "this token has other checks that
  may refuse some calls" on every tool.
- **Token cache.** The gateway keeps the tokens it verified, so a token seen
  before has only its expiry checked instead of being read and verified
  again (milliseconds per request on grants of many tools).
  `token_cache` (optional, default `true`) turns it off with `false`;
  `token_cache_size` (optional, positive integer, default 4194304, 4 MiB)
  is the most bytes the cached tokens hold, counted decompressed, least
  recently used dropped first. A verified token takes about 17 times its
  decompressed size in memory, so the default holds about 70 MiB: some 4,900
  tokens of one tool, or 40 of 256 tools. Tokens are keyed by the SHA-256 digest of
  their text, per server; refused tokens are not kept. Each gateway process
  has its own cache.
- **Token blocks.** `token_max_blocks` (optional, positive integer, default
  32) is the most blocks a token may hold, the authority block included. An
  issued token holds two, and each attenuation (a sub-agent's narrowing)
  adds one. A token past it gets 401 as too costly, before its signature is
  verified: verifying costs one signature per block, and anyone holding a
  token can append blocks.
- **Audit.** `audit_fail_closed` (optional, default `false`) refuses a
  request (JSON-RPC `-32603`) whose audit event the sink could not take,
  instead of logging the failure and serving it.
- **Budgets.** `budget_ledger` (optional) keeps the totals of the tokens'
  budgets (`total_at_most`: an argument's sum over calls; `max_calls`), for
  every server of the gateway. The token holds each limit; an allowed call
  spends its budgets before it is forwarded, and an exhausted budget is a
  tool error with the totals ("budget exhausted: at most 3 calls of this
  tool, 3 made"). Nothing is refunded, even when the server fails, and a
  client that retries a timed-out call spends twice. Without
  `budget_ledger`, calls of budgeted tools are refused (the tools are still
  listed).
  - `type`: `"memory"` keeps the totals in the gateway process, lost on
    restart; `"sqlite"` keeps them in the file at `path` (relative to the
    working directory), shared by the gateway processes of one host and
    kept across restarts. Gateway replicas behind one URL must share one
    ledger, or each allows the whole limit: one host with SQLite, or a
    store of your own (see the library's README, "Budget ledgers").
  - `timeout_seconds` (SQLite only, optional, default 5): how long a spend
    waits for the database lock. Past it, the call is refused with "try
    the call again later" (audit cause `ledger_unavailable`).
  - `cleanup_seconds` (optional, default 3600): interval between two
    deletions of entries no valid token can spend against any more. An
    entry expires with the token's grant.
  - `retention_seconds` (optional): how long the entry of a grant without
    expiry is kept, from its creation. Without it, such entries are kept;
    with it, the budgets of such tokens start again after it.
- **Issuers.** `root_key_id` must be unique across issuers. An issuer is
  trusted only for the servers it lists: a token from `issuer` is refused
  (401) on any other server, whatever it grants. `catalog` (optional,
  default `false`) trusts the issuer's catalog facts (see
  [Catalog tokens](#catalog-tokens)); leave it off for issuers that do not
  read tool schemas through the gateway.
- **Servers.** The name is the server name tokens use
  (`right("orders", "<tool>")`) and the endpoint path: agents connect to
  `http://<gateway>/orders/mcp`.
- `bearer_token_env` (optional): environment variable holding the gateway's
  bearer token for that server. It must be set when the gateway starts.
- `passthrough` (optional, default `false`): also forward resources, prompts,
  completion and subscriptions, to tokens that list at least one tool of
  the server (bound to this server, granting one of its tools, not
  removed by attenuation; catalog tokens do not count). **The token cannot
  restrict these methods themselves**: such a token uses them in full, even
  one attenuated to a single tool. Leave it off unless the server's
  non-tool surface is harmless.
- `audit_arguments` (optional, default `false`): copy the arguments of this
  server's calls into their audit events, next to their hash. They may
  hold the users' data.
- `protocol_versions` (optional, default `["2026-07-28"]`), `session`,
  `max_sessions`, `max_sessions_per_user`, `session_idle_seconds`: for
  servers on older revisions, see [Older servers](#older-servers).

## Older servers

The gateway can front MCP servers on revisions before 2026-07-28 (2025-03-26,
2025-06-18, 2025-11-25; Streamable HTTP only), with no change to them, when
the operator lists those revisions for the server. Agents keep speaking
2026-07-28 to the gateway, and authorization does not change: same tokens,
checks and tool lists. The code is kept apart (`upstream_handshake.py`,
the sections marked "handshake revisions" in `config_loader.py`), to be
removed once older servers are gone. The demo runs one, `notes_2025` on
`mcp` 1.30 ([demo/README.md](../../demo/README.md), "The older server").

- **`protocol_versions`**: the revisions the gateway accepts from the server,
  named as in `MCP-Protocol-Version`. `["2026-07-28"]` (default): an older
  server fails the startup, it is never used silently. Handshake revisions
  only (e.g. `["2025-11-25"]`): the gateway connects with `initialize`, and
  the revision the server answers must be listed, otherwise the startup
  fails (so does a server that only speaks 2026-07-28). Refused when loading
  the configuration: 2026-07-28 mixed with handshake revisions, `2024-11-05`
  (HTTP+SSE transport), unknown values, an empty list. A server upgraded
  later keeps being used through `initialize` until the list changes.
- **Agent sessions.** Calls run in server sessions the gateway opens
  itself (`initialize`, under its credentials), never seen by agents.
  - `session`: `"per_token"` (default) gives each token its own session, keyed
    by its revocation ids: two users, or an agent and the sub-agent it
    delegated to with an attenuated token, never act on each other's
    server-side state, which the token's checks do not cover. `"shared"`:
    one session for every token, only for servers known to keep no
    per-session state.
  - A session closes (DELETE) once its token has expired, after
    `session_idle_seconds` (default 600) without use, on eviction, or when
    the gateway stops; calls in flight finish first.
  - `max_sessions_per_user` (default 10, per token `user` fact; tokens
    without one count as one user): beyond it, that user's least recently
    used session is closed. `max_sessions` (default 100): beyond it, a new
    session is refused (503) rather than evicting another user's. Positive
    integers, `max_sessions_per_user` at most `max_sessions`; not used with
    `"shared"`.
  - A session the server dropped (404, or 400 as TS servers built on the
    SDK examples up to 1.31 answer) is opened again and the call sent once
    more; the lost state is what a direct client loses when the server
    expires its session. A second loss gives 502. A session answering an
    unlisted revision is refused (502).
  - A stateless server (no `Mcp-Session-Id`) keeps nothing either way.
  - Sessions are kept in memory: a restart gives agents fresh server-side
    state. With per-token sessions on a stateful server, the requests of one
    token must reach the same gateway instance (one instance, or routing by
    token).
- **Translation.** The gateway checks the agent's 2026-07-28 request as for
  any server, then sends the older server: a gateway id (clients may reuse
  ids, older revisions forbid it within a session), `params._meta` without
  the `io.modelcontextprotocol/*` envelope and `progressToken`, the
  session's `MCP-Protocol-Version` and `Mcp-Session-Id`, and no `Mcp-Method`,
  `Mcp-Name` or `Mcp-Param-*` headers. Only the response with that id is
  relayed, with the agent's id and `resultType: "complete"`; progress and
  log messages are dropped. JSON in, JSON out; SSE in, SSE out with the
  response as the only event.
- **Cancellation.** An agent closing its request sends
  `notifications/cancelled` to the server (before 2026-07-28 a disconnect
  is not a cancellation); the session stays open.
- **Refused for older servers**, passthrough or not: `initialize`, `ping`,
  `logging/setLevel`, `resources/subscribe`, `resources/unsubscribe`,
  `subscriptions/listen` (-32601), and multi round-trip retries
  (`inputResponses`, `requestState`: -32602).
- **Control connection.** Discovery, the tool list and change notifications
  go through one connection per server, under the gateway's credentials.
  `server/discover` is answered from the server's `initialize` result
  (`supportedVersions` the gateway's, no `listChanged`, `subscribe` or
  `logging` capabilities). A ping every 60 s detects a lost session; the
  gateway then reconnects and refetches the tools.
- **Tool list.** Refetched on `notifications/tools/list_changed`, whatever
  the server declares in `tools.listChanged`. A **stateless** server opens
  no notification stream: its tool changes are seen only when the gateway
  reconnects. Tools requiring tasks (`execution.taskSupport: "required"`)
  are left out (the gateway runs no tasks); `execution` is dropped from the
  others.
- **Input requests** (sampling, elicitation, roots). With a 2026-07-28
  server they are multi round-trip results, which reach the client; its
  retry is authorized like any call and forwarded, so a tool that elicits
  works behind the gateway. An older server sends them as server-to-client
  requests: the gateway declares none of sampling, elicitation or roots,
  answers such requests itself (`ping` with an empty result, anything else
  with `-32601`) and never relays them, so a tool that needs one fails with
  the server's own error.

## Deployment

- **Network.** The servers must be reachable only from the gateway: direct
  access bypasses every check.
- **TLS.** The gateway serves plain HTTP. Put it behind a TLS-terminating
  reverse proxy; disable response buffering for `text/event-stream` (the
  gateway sends `X-Accel-Buffering: no` for nginx).
- **Browsers.** Requests to the MCP endpoints with an `Origin` header are
  refused (403), as DNS rebinding protection; agents are not browsers.
  Browser-based clients (e.g. MCP Inspector) must connect through a proxy
  (Inspector's proxy mode). Only the protected resource metadata is readable
  from any origin (CORS).
- **Path prefix.** With a path in `public_base_url`
  (`https://host/prefix`), the metadata URL is
  `https://host/.well-known/oauth-protected-resource/prefix/<server>/mcp`
  (RFC 9728): the reverse proxy must map it to
  `/.well-known/oauth-protected-resource/<server>/mcp` on the gateway.

## OAuth discovery

`GET /.well-known/oauth-protected-resource/<server>/mcp` answers:

```json
{"resource": "https://gateway.example.com/orders/mcp",
 "authorization_servers": ["https://issuer.example.com"],
 "bearer_methods_supported": ["header"]}
```

No `scopes_supported`: Leastward defines no scopes, rights and caveats are in
the token. The document is public and readable from any origin
(`Access-Control-Allow-Origin: *`, preflight supported), for browser-based
clients. Every 401 of an MCP endpoint carries the metadata URL:
`WWW-Authenticate: Bearer resource_metadata="<url>"`, plus
`error="invalid_token"` when a token was sent. An MCP client then runs the
authorization code flow at the issuer with `resource=<server endpoint URI>`
and gets a token bound to that server.

## Agent integration

- Send the token with every request: `Authorization: Bearer <token>`, the
  token as the issuer handed it out (compressed, `leastward-deflate-2.…`;
  the gateway also reads plain base64 tokens). Keep it in the harness, out
  of the model's context.
- Before delegating to a sub-agent, attenuate the token with
  `leastward.caveats.compile_caveat_block` (with
  `block_index=token.block_count()`) and `token.append(block)`, after
  reading it with `leastward.compression.decompress_token` and
  `Biscuit.from_bytes`, and hand it on with
  `leastward.compression.compress_token`. This is offline: the gateway is
  not contacted. Tools the caveat block removes
  disappear from the sub-agent's `tools/list`.
- Raw Datalog caveats: an argument check must end with
  `or mcp:listing(true)`, as compiled checks do. Without it, the gateway
  cannot tell the tool is allowed when listing, so the tool is hidden and
  calls get `-32602` (fails closed). Expiry is recognized only in the
  compiled shape `check if time($t), $t <= <date>`; other shapes are plain
  denials.
- On 401 with `error="invalid_token"` (e.g. `token expired`), get a new
  token: MCP clients run the OAuth flow again (see
  [OAuth discovery](#oauth-discovery)).
- Each `tools/list` answered, `tools/call` decided, token rejected and
  invalid request (duplicate member names, lone surrogates, bad params or
  headers) is an audit event (profile chapter 10, `leastward.audit`), written as one JSON
  line at INFO on the `leastward.audit` logger, with the token's revocation
  ids and `user`; call arguments are hashed. `create_app(config,
  audit_sink=...)` sends them elsewhere.

## Catalog tokens

A token whose authority block holds `catalog("orders")` sees every tool of
`orders` in `tools/list`, whatever it grants. It allows no call by itself:
calls still need `right("orders", "<tool>")`. It lets an issuer such as
the Leastward issuer read the tools through the gateway (same schemas the gateway
checks calls against) without holding a token that can call them. Like
rights, the fact counts only in the authority block, so a holder cannot add
it by attenuation. Its issuer must be trusted for the server and configured
with `"catalog": true`; catalog facts from other issuers are ignored.
Catalog tokens are part of the issuer mode of the
[Leastward profile](../../spec/profile.md) (section 9.1).

To find the servers in the first place, `GET /servers` with a token whose
authority block holds `catalog_index(true)` answers
`{"servers": ["orders", ...]}`: the servers the token's issuer is trusted
for. Other verified tokens, and tokens of issuers without `catalog`, get 403
(`insufficient_scope`); bad tokens 401.

The issuer signs both kinds itself, short-lived, to build the consent page,
and never hands them out: the tokens it issues to clients carry no catalog
facts, so tokens derived from them cannot list tools they cannot call (see
`../issuer/README.md`). By hand:

```python
builder = BiscuitBuilder('catalog("orders");')
builder.set_root_key_id(1)
token = builder.build(root_private_key).to_base64()
```

Responses:

| Situation                                                    | Response                               |
| ------------------------------------------------------------ | -------------------------------------- |
| no token                                                     | HTTP 401, `WWW-Authenticate: Bearer resource_metadata="<url>"` |
| malformed, unknown `root_key_id`, bad signature, issuer not trusted for the server, expired (any method) | HTTP 401, `WWW-Authenticate: Bearer resource_metadata="<url>", error="invalid_token"` |
| tool not granted by the token's first block, removed by attenuation, or unknown | JSON-RPC error `-32602` (unknown tool) |
| arguments do not match the tool's `inputSchema`              | tool result, `isError: true`           |
| arguments or date fail the token's checks, or are too costly for them | tool result, `isError: true` |
| authorization stopped at `authorizer_max_time_ms` (busy host) | HTTP 503, JSON-RPC error `-32603`     |
| non-tool method without `passthrough`, or with a token listing no tool of the server | HTTP 404, JSON-RPC error `-32601` |
| server unreachable or rejecting the gateway's credentials    | HTTP 502                               |

`isError` results carry the reason, so the model can correct its call: one
line per failed check, naming its block and what the argument must be, e.g.
``call denied by token: attenuation block 1: `email` = "x@evil.com" is not
one bare email address in example.com; send one bare address per item or
argument, e.g. name@example.com``. Checks the framework does not compile are
quoted as Datalog; any holder can read the token's checks anyway. A call
whose values make the token's checks too costly is told to send fewer
items. Embedded servers give the same reasons. A tool the token does not grant gets
`-32602`, as it is also missing from `tools/list`.

Tokens must carry the compiler version the issuer writes (`lw:compiler`),
at least `MIN_COMPILER_VERSION` of the framework (3: blocks check the
gateway's projection version and bind their tools to their schemas in one
check). A token of an
older compiler gets 401 with `error_description="token compiled by an
outdated issuer; get a new token"`, so clients get new ones. A token holding
a rule, an expression of more than 128 operations (`MAX_EXPRESSION_OPS`; the
compiler writes at most 23) or more than 4,096 symbols over its blocks
(`MAX_TOKEN_SYMBOLS`), or more blocks than `token_max_blocks`, gets 401
with `error_description="the token's checks are too costly to evaluate; the
token cannot be used"`.

Tokens are bound to the schema of each tool they name, as the gateway caches
it: once an argument of a tool is added, removed, retyped or changes
`format`, the tool disappears from `tools/list` for those tokens, and a call
to it is a tool error saying that its schema changed and to get a new token.

Note on 403 vs `isError`: MCP maps "insufficient permissions" to HTTP 403
(`insufficient_scope`). Failed checks are closer to argument validation
errors (tool execution errors in MCP terms), hence `isError`; to revisit if
harnesses expect 403.

## Limitations

No revocation yet ([#78](https://github.com/Mcqscan/leastward/issues/78)); other known issues carry the
[`gateway`](https://github.com/Mcqscan/leastward/issues?q=is%3Aissue+is%3Aopen+label%3Agateway) label.

## Development

```bash
uv run pytest
```

The tests start a real MCP server (SDK `MCPServer`) on a free local port and
run the gateway in front of it. For older servers
(`tests/test_upstream_handshake.py`), the same server answers like one:
an ASGI wrapper refuses 2026-07-28 requests (the SDK server routes on
`MCP-Protocol-Version` alone) and can drop its sessions.
