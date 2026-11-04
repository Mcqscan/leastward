# gateway

MCP (Model Context Protocol) gateway that authorizes tool calls with
[Biscuit](https://www.biscuitsec.org/) tokens, built on the `agentdiet`
framework (`../framework`).

The gateway is deployed by the operator of one or several MCP servers, in
front of them, as their only entry point. For each request it:

- verifies the token against the public key of its issuer, and its expiry;
- lists only the tools the token allows (`tools/list`): granted by its first
  block and not removed by attenuation; or all of them for a catalog token;
- checks each `tools/call` against the token: server, tool, arguments, date,
  endpoint (`mcp:resource`);
- forwards allowed calls to the server with the gateway's own credentials
  for that server. The token never reaches the servers.

The servers need no change and no Biscuit library. The gateway does not
issue tokens: issuers (such as the AgentDiet issuer) do, and the gateway
trusts those whose public keys it is configured with. Each server publishes OAuth protected
resource metadata (RFC 9728) naming the authorization server, so standard
MCP clients find where to get a token (see [OAuth discovery](#oauth-discovery)).

## Requirements

- Python 3.11+, [uv](https://docs.astral.sh/uv/).
- MCP servers speaking protocol revision **2026-07-28** over Streamable HTTP.
  Agents must use the same revision; older revisions are refused.
- Tokens built with a `root_key_id` (`BiscuitBuilder.set_root_key_id`): the
  gateway uses it to pick the issuer's public key.

## Run

```bash
uv sync
AD_GATEWAY_CONFIG=gateway_config.json ORDERS_TOKEN=<token> uv run ad-gateway
```

| Variable            | Default     | Meaning                         |
| ------------------- | ----------- | ------------------------------- |
| `AD_GATEWAY_CONFIG` | (required)  | path to the configuration file  |
| `AD_GATEWAY_HOST`   | `127.0.0.1` | listen address                  |
| `AD_GATEWAY_PORT`   | `8100`      | listen port                     |

The gateway connects to every server at startup, fetches its tools and fails
to start if a server is unreachable or speaks an older protocol revision. A
server lost later (e.g. restarted) does not stop the gateway: it reconnects
every 5 s and refetches the tools, keeping the last tool list meanwhile;
calls during the outage get 502.

## Configuration
Use [example config](gateway_config_example.json):
```json
{
  "public_base_url": "https://gateway.example.com",
  "authorization_server": "https://issuer.example.com",
  "issuers": {
    "issuer": {
      "root_key_id": 1,
      "public_key": "ed25519/<hex>",
      "servers": ["orders"],
      "catalog": true
    }
  },
  "servers": {
    "orders": {
      "url": "http://10.0.0.5:9000/mcp",
      "bearer_token_env": "ORDERS_TOKEN",
      "passthrough": false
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

No `scopes_supported`: AgentDiet defines no scopes, rights and caveats are in
the token. The document is public and readable from any origin
(`Access-Control-Allow-Origin: *`, preflight supported), for browser-based
clients. Every 401 of an MCP endpoint carries the metadata URL:
`WWW-Authenticate: Bearer resource_metadata="<url>"`, plus
`error="invalid_token"` when a token was sent. An MCP client then runs the
authorization code flow at the issuer with `resource=<server endpoint URI>`
and gets a token bound to that server.

## Agent integration

- Send the token with every request:
  `Authorization: Bearer <biscuit base64>`. Keep it in the harness, out of
  the model's context.
- Before delegating to a sub-agent, attenuate the token with
  `agentdiet.caveats.compile_caveat_block` and `token.append(block)`. This is
  offline: the gateway is not contacted. Tools the caveat block removes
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
- Each `tools/call` decision is logged (INFO, logger `agentdiet_gateway.app`)
  with the `user` fact of the token's first block, server, tool and outcome.

## Catalog tokens

A token whose authority block holds `catalog("orders")` sees every tool of
`orders` in `tools/list`, whatever it grants. It allows no call by itself:
calls still need `right("orders", "<tool>")`. It lets an issuer such as
the AgentDiet issuer read the tools through the gateway (same schemas the gateway
checks calls against) without holding a token that can call them. Like
rights, the fact counts only in the authority block, so a holder cannot add
it by attenuation. Its issuer must be trusted for the server and configured
with `"catalog": true`; catalog facts from other issuers are ignored.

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
| arguments or date fail the token's checks                    | tool result, `isError: true`           |
| non-tool method without `passthrough`, or with a token listing no tool of the server | HTTP 404, JSON-RPC error `-32601` |
| server unreachable or rejecting the gateway's credentials    | HTTP 502                               |

`isError` results carry the reason, including the failed checks, so the model
can correct its call; any holder can read the token's checks anyway. A tool
the token does not grant gets `-32602`, as it is also missing from
`tools/list`.

Note on 403 vs `isError`: MCP maps "insufficient permissions" to HTTP 403
(`insufficient_scope`). Failed checks are closer to argument validation
errors (tool execution errors in MCP terms), hence `isError`; to revisit if
harnesses expect 403.

## Limitations

See [TODO.md](../TODO.md#gateway). In short: no revocation; no budgets.

## Development

```bash
uv run pytest
```

The tests start a real MCP server (SDK `MCPServer`) on a free local port and
run the gateway in front of it.
