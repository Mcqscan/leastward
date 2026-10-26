# ad_gateway

MCP (Model Context Protocol) gateway that authorizes tool calls with
[Biscuit](https://www.biscuitsec.org/) tokens, built on the `agentdiet`
framework (`../ad_framework_python`).

The gateway is deployed by the operator of one or several MCP servers, in
front of them, as their only entry point. For each request it:

- verifies the token against the public key of its issuer;
- lists only the tools the token grants (`tools/list`), or all of them for a
  catalog token;
- checks each `tools/call` against the token: server, tool, arguments, date;
- forwards allowed calls to the server with the gateway's own credentials
  for that server. The token never reaches the servers.

The servers need no change and no Biscuit library. The gateway does not
issue tokens: issuers (e.g. AgentDiet Studio) do, and the gateway trusts
those whose public keys it is configured with.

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
to start if a server is unreachable or speaks an older protocol revision.

## Configuration
Use [example config](gateway_config_example.json):
```json
{
  "issuers": {
    "studio": {
      "root_key_id": 1,
      "public_key": "ed25519/<hex>",
      "servers": ["orders"]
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

- **Issuers.** `root_key_id` must be unique across issuers. An issuer is
  trusted only for the servers it lists: a token from `studio` is refused
  (401) on any other server, whatever it grants.
- **Servers.** The name is the server name tokens use
  (`right("orders", "<tool>")`) and the endpoint path: agents connect to
  `http://<gateway>/orders/mcp`.
- `bearer_token_env` (optional): environment variable holding the gateway's
  bearer token for that server. It must be set when the gateway starts.
- `passthrough` (optional, default `false`): also forward resources, prompts,
  completion and subscriptions. **The token cannot restrict these**: any
  verified token for this server can use them in full, even one attenuated
  to a single tool. Leave it off unless the server's non-tool surface is
  harmless.

## Deployment

- **Network.** The servers must be reachable only from the gateway: direct
  access bypasses every check.
- **TLS.** The gateway serves plain HTTP. Put it behind a TLS-terminating
  reverse proxy; disable response buffering for `text/event-stream` (the
  gateway sends `X-Accel-Buffering: no` for nginx).
- **Browsers.** Requests with an `Origin` header are refused (403), as DNS
  rebinding protection; agents are not browsers.

## Agent integration

- Send the token with every request:
  `Authorization: Bearer <biscuit base64>`. Keep it in the harness, out of
  the model's context.
- Before delegating to a sub-agent, attenuate the token with
  `agentdiet.caveats.compile_caveat_block` and `token.append(block)`. This is
  offline: the gateway is not contacted.

## Catalog tokens

A token whose authority block holds `catalog("orders")` sees every tool of
`orders` in `tools/list`, whatever it grants. It allows no call by itself:
calls still need `right("orders", "<tool>")`. It lets an issuer such as
AgentDiet Studio read the tools through the gateway (same schemas the gateway
checks calls against) without holding a token that can call them. Like
rights, the fact counts only in the authority block, so a holder cannot add
it by attenuation. Its issuer must be trusted for the server.

To find the servers in the first place, `GET /servers` with a token whose
authority block holds `catalog_index(true)` answers
`{"servers": ["orders", ...]}`: the servers the token's issuer is trusted
for. Other verified tokens get 403 (`insufficient_scope`), bad tokens 401.

AgentDiet Studio signs both kinds itself (`AD_STUDIO_GATEWAY_URL`, or
tools-file entries with `"catalog": true`; see its README). By hand:

```python
builder = BiscuitBuilder('catalog("orders");')
builder.set_root_key_id(1)
token = builder.build(root_private_key).to_base64()
```

Responses:

| Situation                                                    | Response                               |
| ------------------------------------------------------------ | -------------------------------------- |
| no token, malformed, unknown `root_key_id`, bad signature, issuer not trusted for the server | HTTP 401, `WWW-Authenticate: Bearer`   |
| tool not granted by the token's first block, or unknown      | JSON-RPC error `-32602` (unknown tool) |
| arguments do not match the tool's `inputSchema`              | tool result, `isError: true`           |
| arguments or date fail the token's checks                    | tool result, `isError: true`           |
| non-tool method without `passthrough`                        | HTTP 404, JSON-RPC error `-32601`      |
| server unreachable or rejecting the gateway's credentials    | HTTP 502                               |

`isError` results carry the reason, including the failed checks, so the model
can correct its call.

## Limitations

See [TODO.md](TODO.md). In short: `tools/list` still lists tools removed by
attenuation (they are refused when called); expired tokens get `isError`
instead of 401; no revocation; no budgets; no OAuth discovery metadata.

## Development

```bash
uv run pytest
```

The tests start a real MCP server (SDK `MCPServer`) on a free local port and
run the gateway in front of it.
