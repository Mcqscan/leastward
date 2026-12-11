# demo

A local demo of Leastward, run with Docker Compose. An MCP client gets a [Biscuit](https://www.biscuitsec.org/) token from
**the issuer**, after the user signs in at **Keycloak** and narrows the token on
the consent page. It then calls an example MCP server called **notes** through
**the gateway**, which checks every call against the token. The second example
server, **notes_2025**, has the same tools but uses an older MCP protocol revision
(2025-11-25), which the gateway translates to. The third example server, **notes_embedded**,
runs without a gateway: it checks the tokens itself (embedded mode) and keeps
notes per user.

Use it to try Leastward in a few minutes, to see how the parts are wired, and
to check MCP clients (Claude Code, VS Code, MCP Inspector) against the real
flow.

> **Demo only.** Every secret here is a made-up, public value: the issuer's
> signing key (`deadbeef` repeated), `demo-only-...` secrets and tokens, user
> passwords equal to the user names. It runs over plain HTTP, with Keycloak
> in development mode and notes kept in memory. Never reuse any of it.

## What runs

```mermaid
flowchart LR
    user(["User<br/>(browser)"])
    client["MCP client<br/>(agent, MCP Inspector, curl)"]
    subgraph compose["docker compose: leastward-demo"]
        keycloak["Keycloak<br/>localhost:8080<br/>identity provider"]
        issuer["issuer<br/>localhost:8200<br/>OAuth server + consent page"]
        gateway["gateway<br/>localhost:8100<br/>/notes/mcp"]
        notes["notes MCP server<br/>2026-07-28<br/>(compose network only)"]
        notes_2025["notes_2025 MCP server<br/>2025-11-25<br/>(compose network only)"]
        notes_embedded["notes_embedded MCP server<br/>localhost:8300/mcp<br/>embedded mode, notes per user"]
    end
    user -- "sign in" --> keycloak
    user -- "consent" --> issuer
    issuer -- "OpenID Connect login" --> keycloak
    client -- "OAuth: authorize, token" --> issuer
    issuer -- "catalog token: read tool schemas" --> gateway
    client -- "MCP calls + Biscuit token" --> gateway
    gateway -- "allowed calls,<br/>gateway's own credential" --> notes
    gateway -- "allowed calls, translated,<br/>one session per token" --> notes_2025
    issuer -- "catalog token: read tool schemas" --> notes_embedded
    client -- "MCP calls + Biscuit token" --> notes_embedded
```

| Service  | From the host           | Role                                                      |
| -------- | ----------------------- | --------------------------------------------------------- |
| keycloak | http://localhost:8080   | identity provider, realm `leastward` (admin: `admin` / `demo-only-admin-password`) |
| issuer   | http://localhost:8200   | OAuth 2.1 authorization server, consent page, issues Biscuit tokens |
| gateway  | http://localhost:8100   | MCP endpoints `http://localhost:8100/notes/mcp` and `http://localhost:8100/notes_2025/mcp`, enforces tokens |
| notes    | (compose network only)  | sample MCP server on revision 2026-07-28 (SDK 2.3): `notes_list`, `notes_get`, `notes_create`, `notes_update`, `notes_delete`, `notes_share` (notes have an optional `url`; sharing records the address, no mail is sent) |
| notes_2025 | (compose network only) | the same tools on revision 2025-11-25 (`mcp` 1.30, stateful) |
| notes_embedded | http://localhost:8300/mcp | the same tools in embedded mode: checks tokens itself, notes per user |

Users (password = user name):

- `alice`, group `writers`: may be granted every notes tool, on both servers;
- `bob`, no group: may be granted `notes_list` and `notes_get` only.

A token is for one server (its `resource`): a token for `notes` does not
work at `notes_2025` or `notes_embedded`, and the other way round.

The operator's rights per group are in `issuer/rights.json`. The user can
only narrow them on the consent page.

## The token flow

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant G as gateway
    participant I as issuer
    participant B as Browser (user)
    participant K as Keycloak
    participant N as notes server
    C->>G: MCP request without token
    G-->>C: 401, resource_metadata URL
    C->>G: GET protected resource metadata
    G-->>C: authorization server: issuer
    C->>I: GET authorization server metadata
    C->>B: open /authorize (PKCE, resource = notes endpoint)
    B->>I: /authorize
    I->>K: sign-in at Keycloak (OpenID Connect, via the browser)
    K-->>I: user id and groups
    I-->>B: consent page: tools the operator grants this user
    B->>I: approve: tools, argument constraints, lifetime
    I-->>B: redirect to the client with a code
    B-->>C: code
    C->>I: POST /token (code, PKCE verifier)
    I-->>C: Biscuit token: operator rights + user's restrictions
    C->>G: tools/call with the token
    G->>G: verify signature, audience, expiry, constraints
    G->>N: forward with the gateway's own credential
    N-->>G: result
    G-->>C: result
```

The token never reaches the notes server, and the client never holds the
gateway's credential for it. The client can narrow the token further, offline,
before handing it to a sub-agent, with the leastward framework
(`python/leastward`).

## Requirements

- Docker with Compose v2.
- A clone of the Leastward repository. The images are built from its root,
  from sources (`python/leastward`, `deployments/gateway`,
  `deployments/issuer` with its consent page).

## Run

From the repository root:

```bash
docker compose -f demo/compose.yaml up --build -d
docker compose -f demo/compose.yaml logs -f gateway issuer   # audit events
docker compose -f demo/compose.yaml down                     # stop (notes are lost)
```

Keycloak takes about 20 s to start. The gateway restarts until both notes
servers answer.

Check that everything works (needs [uv](https://docs.astral.sh/uv/)):

```bash
uv run demo/scripts/smoke_test.py                       # against notes
uv run demo/scripts/smoke_test.py --server notes_2025   # against notes_2025
uv run demo/scripts/smoke_test.py --server notes_embedded   # against notes_embedded
uv run demo/scripts/smoke_test.py --wait 180            # right after up: wait until ready
```

It plays the client and the user: discovery at the gateway, sign-in as
`alice`, consent (`notes_list` with `limit` at most 5, `notes_get` at most
twice), token, then an allowed call, a refused call, an unapproved tool, and
`notes_get` refused on its third call (budget exhausted). It prints one
line per check and exits 1 on the first failure. The client side is the same
for both servers (revision 2026-07-28).

The consent page itself, a standard MCP client and Claude Code are checked by
the browser tests (Playwright, opt-in: not installed by `uv sync`), see
`browser_tests/README.md`:

```bash
cd demo/browser_tests && uv sync && uv run playwright install chromium   # once
uv run pytest            # consent page and MCP SDK client
uv run pytest -m live    # Claude Code, real model
```

## Get a token by hand

The pre-registered client is `demo-cli`, with redirect URI
`http://127.0.0.1:8765/callback`. Nothing listens there: you read the code
from the address bar.

1. Make a PKCE pair and the authorization URL:

   ```bash
   VERIFIER=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
   CHALLENGE=$(python3 -c "import base64, hashlib, sys; print(base64.urlsafe_b64encode(
       hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VERIFIER")
   echo "http://localhost:8200/authorize?response_type=code&client_id=demo-cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A8765%2Fcallback&state=demo&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=http%3A%2F%2Flocalhost%3A8100%2Fnotes%2Fmcp"
   ```

2. Open the URL and sign in as `alice`. On the consent page, tick
   `notes_list` and `notes_get`, add to `notes_list` the constraint `limit`
   at most `5`, and approve.

3. Copy `code` from the address bar (`http://127.0.0.1:8765/callback?code=...`)
   within 60 s, then:

   ```bash
   TOKEN=$(curl -s http://localhost:8200/token -d grant_type=authorization_code \
       -d client_id=demo-cli -d code=<code> -d code_verifier="$VERIFIER" \
       -d redirect_uri=http://127.0.0.1:8765/callback | python3 -c "import json, sys; print(json.load(sys.stdin)['access_token'])")
   ```

4. Call the gateway (MCP protocol revision 2026-07-28):

   ```bash
   curl -s http://localhost:8100/notes/mcp -H "Authorization: Bearer $TOKEN" \
       -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" \
       -H "MCP-Protocol-Version: 2026-07-28" -H "Mcp-Method: tools/call" -H "Mcp-Name: notes_list" \
       -d '{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "notes_list",
            "arguments": {"limit": 3}, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {}}}}'
   ```

   With `"limit": 9` the call is refused (a tool result with `isError`).
   `notes_delete` was not approved: it is not listed, and calling it gets
   JSON-RPC error `-32602` (unknown tool).

## The older server

`notes_2025` speaks revision 2025-11-25 only (`initialize`, sessions) and
refuses 2026-07-28 requests. The gateway fronts it because its entry in
`gateway/gateway_config.json` lists `"protocol_versions": ["2025-11-25"]`;
clients still speak 2026-07-28 to the gateway, and nothing else changes for
them (same tokens, consent, checks). What the gateway does (see
`deployments/gateway/README.md`, "Older servers"):

- at startup, a control connection (`initialize`, tool list, change
  notifications, ping): `server 'notes_2025': connected, protocol revision
  2025-11-25, stateful` in its log;
- at the first call of a token, an agent session of its own on the server
  (`agent session opened for user ...`), closed when the token expires or
  after 600 s idle; a narrowed token gets another one;
- each call translated: a gateway id, the 2026-07-28 `_meta` envelope and
  `Mcp-*` headers left out, the session's revision and id sent.

Restart the server while the gateway runs
(`docker compose -f demo/compose.yaml restart notes_2025`): notes go back to
the two samples, and the next call with the same token works on a new
session (`agent session ... lost (HTTP 404), opening a new one`).

## Embedded mode

`notes_embedded` (`notes_embedded/server.py`) has no gateway in front of it:
it is an SDK `MCPServer` protected by the framework's `ServerAuthorization`
(see `python/leastward/README.md`, "Embedded mode"). It publishes its own protected
resource metadata naming the issuer, verifies tokens (the issuer's public key
is in `compose.yaml`), lists and allows only what the token allows, and its
tools read the token's `user` (the Keycloak user id) to serve that user's
notes. The issuer lists it under `resource_servers` in
`issuer/issuer_config.json` and reads its tools from
`http://notes_embedded:8300/mcp` with a catalog token.

Each user starts with one note, `Welcome`; what alice creates, bob does not
see. Same clients, same consent and checks as through the gateway; the 401
for a rejected token does not give the reason (the SDK answers them all
alike), and clients on revisions before 2026-07-28 are refused.

## Budgets

The gateway (`"budget_ledger": {"type": "memory"}` in
`gateway/gateway_config.json`) and `notes_embedded` count the tokens'
budgets (`max_calls`, `total_at_most`) in memory: a restart of either resets
every total.

## Standard MCP clients

Point an MCP client at `http://localhost:8100/notes/mcp` (or
`http://localhost:8100/notes_2025/mcp`, or `http://localhost:8300/mcp`); it
finds the issuer
by itself (steps 1 to 5 of the flow above). The gateway answers 401 with
`resource_metadata`, the metadata names `http://localhost:8200`, and the
issuer's metadata advertises PKCE and client metadata documents (CIMD).

- Clients with an `https://` client id and a public metadata document need no
  registration. Others need an entry under `clients` in
  `issuer/issuer_config.json`. The issuer fetches metadata documents from
  public addresses only.
- MCP Inspector (`npx @modelcontextprotocol/inspector`, open the URL it
  prints): add the server manually (Streamable HTTP,
  `http://localhost:8100/notes/mcp`), then in its **Settings** set
  **Protocol Era** to **Modern (2026-07-28, sessionless)** and the OAuth
  **Client ID** to `inspector`. That client is pre-registered with
  Inspector's callbacks (`http://127.0.0.1:6274/oauth/callback` and
  `.../debug`): Inspector does not use client metadata documents, and the
  issuer has no dynamic client registration. Inspector sends MCP requests
  from its backend; its OAuth discovery and token requests come from the
  browser, which is why the issuer's metadata, JWKS and token endpoints, and
  the gateway's metadata, allow any origin. The gateway's MCP endpoint
  refuses browser requests (`Origin` header: 403, DNS rebinding protection).
- When the token expires, the gateway answers 401 (`invalid_token`) and the
  client runs the flow again: Keycloak may skip the login (single sign-on
  session), the consent page is shown each time.

## How it is wired

- **Keycloak URLs.** The browser reaches Keycloak at `localhost:8080`, the
  issuer at `keycloak:8080`. With `KC_HOSTNAME=http://localhost:8080` and
  `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`, the realm's issuer and login page use
  `localhost`, its token and JWKS endpoints the host of the request. So the
  issuer's `idp.issuer` (`http://keycloak:8080/realms/leastward`) is where it
  fetches discovery from; the ID tokens' `iss` is the `localhost` one.
- **Keycloak realm** (`keycloak/leastward-realm.json`, imported at start):
  confidential client `lw-issuer` (secret `demo-only-keycloak-client-secret`,
  PKCE S256, redirect `http://localhost:8200/login/callback`) and a group
  membership mapper putting `groups` (short names) in the ID token. The
  token's `user` fact is the Keycloak user id (`sub`), not the user name.
- **Keys.** The issuer signs with root key id 1 (`LW_ISSUER_SIGNING_KEY` in
  `compose.yaml`, `ed25519-private/deadbeef...`).
  `gateway/gateway_config.json` trusts the matching public key with
  `"catalog": true`, so the issuer can read the notes tools through the
  gateway; `notes_embedded` trusts it the same way
  (`NOTES_ISSUER_PUBLIC_KEY` in `compose.yaml`). To use another key, change
  all three.
- **Gateway credential.** The gateway calls both notes servers with its own
  bearer token (`NOTES_TOKEN`, `demo-only-notes-token`); they refuse any
  other caller.
- **Images.** Build context: the repository root, a uv workspace.
  `python.Dockerfile` serves the gateway and the notes servers: the workspace
  files, the framework and the project are copied, and the project is
  installed with `uv sync --frozen --no-dev` from its folder. `issuer.Dockerfile`
  does the same for the issuer and first builds the consent page
  (`deployments/issuer/studio/frontend`) in a Node stage, served from
  `LW_ISSUER_STUDIO_DIR=/studio`. `notes_server_2025` is outside the uv
  workspace (its `mcp` 1.x pin conflicts with the gateway's `mcp` 2.x):
  `notes_2025.Dockerfile` copies only that folder and installs it from its
  own `uv.lock`.
- **Notes server** (`notes_server/server.py`): optional arguments are
  `int | None` / `str | None` (`anyOf` with `null` in the schema), which the
  caveat compiler types like their non-null branch.

## Contents

| Path                            | What it is                                       |
| ------------------------------- | ------------------------------------------------ |
| `compose.yaml`                  | the six services and their demo secrets          |
| `python.Dockerfile`             | image of a Python project (gateway, notes servers) |
| `notes_2025.Dockerfile`         | image of the notes server on 2025-11-25          |
| `issuer.Dockerfile`             | image of the issuer with the consent page        |
| `*.Dockerfile.dockerignore`     | what the builds leave out (venvs, keys, ...)      |
| `gateway/gateway_config.json`   | gateway: public URL, authorization server, trusted issuer, notes servers |
| `issuer/issuer_config.json`     | issuer: public URL, signing key, gateway, `notes_embedded`, Keycloak, `demo-cli` client |
| `issuer/rights.json`            | operator rights per Keycloak group               |
| `keycloak/leastward-realm.json` | realm, users, groups and the issuer's client     |
| `notes_server/`                 | the sample MCP server (uv project)               |
| `notes_server_2025/`            | the same server on `mcp` 1.30 (uv project, own lockfile) |
| `notes_embedded/`               | the same tools in embedded mode, notes per user (uv project) |
| `scripts/smoke_test.py`         | end-to-end check of the running demo             |
| `browser_tests/`                | browser tests of the running demo (uv project, own lockfile, opt-in) |
