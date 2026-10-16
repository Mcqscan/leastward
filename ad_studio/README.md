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

## Tools without an MCP server

Until the backend talks to real MCP servers, tools come from a JSON file that
maps each server name to its `tools/list` result:

```json
{"orders.b.com": {"tools": [{"name": "refund_order", "description": "...",
                             "inputSchema": {"type": "object", "properties": {...}}}]}}
```

The default is [backend/examples/mcp_tools.json](backend/examples/mcp_tools.json).
Use your own with `AD_STUDIO_TOOLS_FILE=/path/to/tools.json uv run ad-studio-backend`.
The file is re-read on every request, so edits show up after a page reload.

## Keys

The page has two modes. **Restrict a token** appends a caveat block to an
existing token and needs the root *public* key (to verify the token first).
**Issue a grant** signs a new token and needs the root *private* key. Without
keys, both modes still compile and dry-run; only the final step is disabled.

```bash
cd backend
# create a root key (keep it out of git; *.key is ignored)
uv run python -c "from biscuit_auth import KeyPair; print(repr(KeyPair().private_key))" \
    > root.key && chmod 600 root.key
AD_STUDIO_ROOT_KEY_FILE=root.key uv run ad-studio-backend        # issue + attenuate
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
