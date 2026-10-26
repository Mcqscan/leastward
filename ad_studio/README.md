# ad_studio

Configure Biscuit grants and caveats for MCP (Model Context Protocol) tool
calls. Built on the `agentdiet` framework (`../ad_framework_python`).

- `backend/`: HTTP API (FastAPI). The integration point for third parties;
  OpenAPI spec at `/openapi.json`, interactive docs at `/docs`.
- `frontend/`: web UI (React + TypeScript, Vite), one client of the API.

## Run

```bash
# backend, http://127.0.0.1:8000
cd backend
uv sync
uv run ad-studio-backend

# frontend, http://localhost:5173 (proxies /api/* to the backend)
cd frontend
pnpm install
pnpm dev
```

## Tools

Tools come from an [ad_gateway](../ad_gateway/README.md), a tools file, or
both:

| `AD_STUDIO_GATEWAY_URL` | `AD_STUDIO_TOOLS_FILE` | Tools from                         |
| ----------------------- | ---------------------- | ---------------------------------- |
| unset                   | unset                  | the sample file (see below)        |
| set                     | unset                  | the gateway only, no file          |
| unset                   | set                    | that file                          |
| set                     | set                    | both; a server in both is an error |

### From a gateway

```bash
cd backend
AD_STUDIO_GATEWAY_URL=http://127.0.0.1:8100 \
    uv run ad-studio-backend --config config.local.json
```

The studio asks the gateway which servers it may see (`GET /servers`), then
lists each server's tools through the gateway (`/<server>/mcp`). It signs a
5-minute token for each request with its root private key and `root_key_id`
(see [Keys](#keys)), so both are required. The gateway shows only the
servers whose issuer entry has the studio's key id and public key, and these
tokens allow no tool call. Server names are the gateway's.

### From a file

The file maps each server name to either a live MCP server (Streamable HTTP)
or that server's `tools/list` result inline:

```json
{"notes": {"url": "http://127.0.0.1:8000/mcp", "bearer_token_env": "AD_STUDIO_MCP_TOKEN"},
 "orders.b.com": {"tools": [{"name": "refund_order", "description": "...",
                             "inputSchema": {"type": "object", "properties": {...}}}]}}
```

The server name is what grants and caveats use (`right("notes", "<tool>")`),
so it must match what the enforcement side checks. `bearer_token_env` is
optional and names the environment variable that holds a static bearer token.
Tokens are not refreshed, so replace an expired one and restart.

To read only some servers through a gateway, use their endpoints with
`"catalog": true` instead of a token variable:

```json
{"orders": {"url": "http://<gateway>/orders/mcp", "catalog": true}}
```

The token is signed as above. The name (`orders`) must be the gateway's
server name, and the gateway must trust the studio's key for it.

The sample file is [backend/examples/mcp_tools.json](backend/examples/mcp_tools.json)
(inline tools, no server needed). Use your own with
`AD_STUDIO_TOOLS_FILE=/path/to/tools.json`. A page reload re-reads the file,
re-asks the gateway and re-lists the live servers' tools.

## Keys

The page has two modes. **Restrict a token** appends a caveat block to an
existing token and needs the root *public* key (to verify the token first).
**Issue a grant** signs a new token and needs the root *private* key. Without
keys, both modes still compile and dry-run; only the final step is disabled.

The simplest setup is a local config file holding the root key pair
(`config.local.json` is git-ignored; see
[backend/config.local.example.json](backend/config.local.example.json)):

```bash
cd backend
# create config.local.json with a fresh key pair
uv run python -c "import json; from biscuit_auth import KeyPair; k = KeyPair(); \
    print(json.dumps({'root_private_key': repr(k.private_key), \
                      'root_public_key': repr(k.public_key)}, indent=2))" \
    > config.local.json && chmod 600 config.local.json
uv run ad-studio-backend --config config.local.json              # issue + attenuate
```

Either key may be omitted: with only `root_public_key` the server can attenuate
but not issue. With both, they must match. When a config file is given, the
environment variables below are ignored.

`root_key_id` (optional, integer; `AD_STUDIO_ROOT_KEY_ID` without a config
file) is put on every token the studio signs. `ad_gateway` picks the issuer's
public key by it and refuses tokens without one, so set it to the
`root_key_id` the gateway's config gives this studio. Reading tools through a
gateway needs it.

```bash
cd backend
# create a root key (keep it out of git; *.key is ignored)
uv run python -c "from biscuit_auth import KeyPair; print(repr(KeyPair().private_key))" \
    > root.key && chmod 600 root.key
AD_STUDIO_ROOT_KEY_FILE=root.key uv run ad-studio-backend        # issue + attenuate
AD_STUDIO_ROOT_KEY_FILE=root.key AD_STUDIO_ROOT_KEY_ID=1 uv run ad-studio-backend  # + key id
AD_STUDIO_ROOT_PUBLIC_KEY=ed25519/<hex> uv run ad-studio-backend  # attenuate only
```

## Test

```bash
cd backend && uv run pytest        # API tests against the sample tools file
```

Manual check in the UI: allow `refund_order`, add `amount` at most `50`, then
dry-run `{"order_id": "o1", "amount": 80}` (denied) and `{"order_id": "o1",
"amount": 20}` (allowed). Calling a tool you did not allow is denied too.

End to end, with a key file: in **Issue a grant**, allow `refund_order` and
`delete_order`, click Issue and copy the token. Switch to **Restrict a token**,
allow only `refund_order` with `amount` at most `50`, paste the token and
append the block. The result has 2 blocks; `delete_order` is no longer usable.
