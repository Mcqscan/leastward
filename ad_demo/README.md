# ad_demo

A local demo of AgentDiet, run with Docker Compose. An MCP (Model Context
Protocol) client gets a [Biscuit](https://www.biscuitsec.org/) token from
**ad_issuer**, after the user signs in at **Keycloak** and narrows the token on
the consent page. It then calls a sample **notes** MCP server through
**ad_gateway**, which checks every call against the token.

Use it to try AgentDiet in a few minutes, to see how the parts are wired, and
to check MCP clients (MCP Inspector, Claude Code, VS Code) against the real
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
    subgraph compose["docker compose: agentdiet-demo"]
        keycloak["Keycloak<br/>localhost:8080<br/>identity provider"]
        issuer["ad_issuer<br/>localhost:8200<br/>OAuth server + consent page"]
        gateway["ad_gateway<br/>localhost:8100<br/>/notes/mcp"]
        notes["notes MCP server<br/>(compose network only)"]
    end
    user -- "sign in" --> keycloak
    user -- "consent" --> issuer
    issuer -- "OpenID Connect login" --> keycloak
    client -- "OAuth: authorize, token" --> issuer
    issuer -- "catalog token: read tool schemas" --> gateway
    client -- "MCP calls + Biscuit token" --> gateway
    gateway -- "allowed calls,<br/>gateway's own credential" --> notes
```

| Service  | From the host           | Role                                                      |
| -------- | ----------------------- | --------------------------------------------------------- |
| keycloak | http://localhost:8080   | identity provider, realm `agentdiet` (admin: `admin` / `demo-only-admin-password`) |
| issuer   | http://localhost:8200   | OAuth 2.1 authorization server, consent page, issues Biscuit tokens |
| gateway  | http://localhost:8100   | MCP endpoint `http://localhost:8100/notes/mcp`, enforces tokens |
| notes    | (compose network only)  | sample MCP server: `notes_list`, `notes_get`, `notes_create`, `notes_update`, `notes_delete` |

Users (password = user name):

- `alice`, group `writers`: may be granted every notes tool;
- `bob`, no group: may be granted `notes_list` and `notes_get` only.

The operator's rights per group are in `issuer/rights.json`. The user can
only narrow them on the consent page.

## The token flow

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant G as ad_gateway
    participant I as ad_issuer
    participant B as Browser (user)
    participant K as Keycloak
    participant N as notes server
    C->>G: MCP request without token
    G-->>C: 401, resource_metadata URL
    C->>G: GET protected resource metadata
    G-->>C: authorization server: ad_issuer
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
before handing it to a sub-agent, with the agentdiet framework
(`ad_framework_python`).

## Requirements

- Docker with Compose v2.
- The AgentDiet repositories cloned side by side in one folder. The images
  are built from that folder, from sources:

  ```text
  agentdiet/
  ├── ad_demo/              this repository
  ├── ad_framework_python/
  ├── ad_gateway/
  ├── ad_issuer/
  └── ad_studio/
  ```

  This demo follows the issuer work: `ad_framework_python`, `ad_gateway`
  and `ad_studio` on branch `issuer_shift`, `ad_issuer` on `main`.

## Run

From the parent folder (`agentdiet/` above):

```bash
docker compose -f ad_demo/compose.yaml up --build -d
docker compose -f ad_demo/compose.yaml logs -f gateway issuer   # call and issuance logs
docker compose -f ad_demo/compose.yaml down                     # stop (notes are lost)
```

Keycloak takes about 20 s to start. The gateway restarts until the notes
server answers.

Check that everything works (needs [uv](https://docs.astral.sh/uv/)):

```bash
uv run ad_demo/scripts/smoke_test.py
```

It plays the client and the user: discovery at the gateway, sign-in as
`alice`, consent (`notes_list` with `limit` at most 5, `notes_get`), token,
then an allowed call, a refused call and an unapproved tool. It prints one
line per check and exits 1 on the first failure.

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

## Standard MCP clients

Point an MCP client at `http://localhost:8100/notes/mcp`; it finds the issuer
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
  issuer's `idp.issuer` (`http://keycloak:8080/realms/agentdiet`) is where it
  fetches discovery from; the ID tokens' `iss` is the `localhost` one.
- **Keycloak realm** (`keycloak/agentdiet-realm.json`, imported at start):
  confidential client `ad-issuer` (secret `demo-only-keycloak-client-secret`,
  PKCE S256, redirect `http://localhost:8200/login/callback`) and a group
  membership mapper putting `groups` (short names) in the ID token. The
  token's `user` fact is the Keycloak user id (`sub`), not the user name.
- **Keys.** The issuer signs with root key id 1 (`AD_ISSUER_SIGNING_KEY` in
  `compose.yaml`, `ed25519-private/deadbeef...`).
  `gateway/gateway_config.json` trusts the matching public key with
  `"catalog": true`, so the issuer can read the notes tools through the
  gateway. To use another key, change both.
- **Gateway credential.** The gateway calls the notes server with its own
  bearer token (`NOTES_TOKEN`, `demo-only-notes-token`); the notes server
  refuses any other caller.
- **Images.** Build context: the parent folder. `python.Dockerfile` serves the
  gateway and the notes server: the framework is copied beside the project,
  which is installed with `uv sync --frozen --no-dev`. `issuer.Dockerfile`
  does the same for the issuer and first builds the consent page
  (`ad_studio/frontend`) in a Node stage, served from
  `AD_ISSUER_STUDIO_DIR=/studio`.
- **Notes server** (`notes_server/server.py`): optional arguments are
  `int | None` / `str | None` (`anyOf` with `null` in the schema), which the
  caveat compiler types like their non-null branch.

## Contents

| Path                            | What it is                                       |
| ------------------------------- | ------------------------------------------------ |
| `compose.yaml`                  | the four services and their demo secrets         |
| `python.Dockerfile`             | image of a Python project (gateway, notes server) |
| `issuer.Dockerfile`             | image of the issuer with the consent page        |
| `*.Dockerfile.dockerignore`     | what the builds leave out (venvs, keys, ...)      |
| `gateway/gateway_config.json`   | gateway: public URL, authorization server, trusted issuer, notes server |
| `issuer/issuer_config.json`     | issuer: public URL, signing key, gateway, Keycloak, `demo-cli` client |
| `issuer/rights.json`            | operator rights per Keycloak group               |
| `keycloak/agentdiet-realm.json` | realm, users, groups and the issuer's client     |
| `notes_server/`                 | the sample MCP server (uv project)               |
| `scripts/smoke_test.py`         | end-to-end check of the running demo             |
