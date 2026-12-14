# issuer

Issuer of Leastward [Biscuit](https://www.biscuitsec.org/) tokens: the OAuth
2.1 authorization server that MCP (Model Context Protocol) clients get their
tokens from, deployed by the operator of a [gateway](../gateway)
beside it, or of embedded MCP servers that verify tokens themselves
(framework's embedded mode). It is the root of authority: it holds the
signing keys the gateway and embedded servers trust.

When a client asks for a token for one server:

1. the user signs in at the operator's identity provider (IdP, OpenID
   Connect);
2. the issuer computes what the operator grants this user on that server
   (rights policy by IdP group);
3. on the consent page ([studio](studio)), the user chooses which of
   those tools the client may call, with which argument constraints and for
   how long, then approves or denies;
4. the client receives a token made of two blocks: the operator's rights for
   this user (root block) and the user's choices (caveat block).

The token without the user's choices never leaves the issuer. Clients can
narrow the token further, offline, with the `leastward` framework
([framework](../../python/leastward)); nothing can widen it.

Standard MCP clients need no adaptation: they find the issuer through the
gateway's (or embedded server's) protected resource metadata (RFC 9728) and
run the usual
authorization code flow with PKCE. See [demo](../../demo) for the whole
flow running in Docker Compose, with Keycloak as IdP.

## Requirements

- Python 3.11+; [uv](https://docs.astral.sh/uv/) to run from the sources.
- A gateway that trusts the issuer's public key, with `"catalog": true`
  and every server the issuer grants (see [Gateway](#gateway)), and/or
  embedded servers that trust it with catalog access.
- An OpenID Connect IdP where the issuer is a confidential client, with the
  user's groups in the ID token.
- From the sources, the consent page built: `cd studio/frontend && pnpm install && pnpm build`
  (the published package has it built in).

## Run

```bash
pip install leastward-issuer
LW_ISSUER_CONFIG=issuer_config.json \
LW_ISSUER_SESSION_SECRET=<32+ random characters> \
LW_ISSUER_IDP_CLIENT_SECRET=<secret> \
    lw-issuer
```

From the sources, in this directory, with the consent page built:

```bash
uv sync
LW_ISSUER_CONFIG=issuer_config.json \
LW_ISSUER_STUDIO_DIR=studio/frontend/dist \
LW_ISSUER_SESSION_SECRET=<32+ random characters> \
LW_ISSUER_IDP_CLIENT_SECRET=<secret> \
    uv run lw-issuer
```

| Variable               | Default     | Meaning                                         |
| ---------------------- | ----------- | ----------------------------------------------- |
| `LW_ISSUER_CONFIG`     | (required)  | path to the configuration file                  |
| `LW_ISSUER_STUDIO_DIR` | (packaged)  | built consent page; by default the one built into the published package; from the sources, none, and `/consent` answers 503 |
| `LW_ISSUER_HOST`       | `127.0.0.1` | listen address                                  |
| `LW_ISSUER_PORT`       | `8200`      | listen port                                     |

The secrets are read from the variables the configuration names
(`session_secret_env`, `idp.client_secret_env`, and `private_key_env` for a
key not in a file). Issued tokens, catalog tokens included, are audit events
(`token_issued`, profile chapter 10: client, server, tools, approved
policies, expiry, revocation ids, user), written with failed logins to
stderr at INFO level. `audit_fail_closed` (optional, default `false`) answers
`server_error` instead of a token whose event could not be recorded.

## Configuration

Start from the [example config](issuer_config_example.json):

```json
{
  "public_url": "https://issuer.example.com",
  "signing_keys": [
    {"root_key_id": 1, "private_key_file": "issuer-1.key", "active": true}
  ],
  "gateway": {
    "public_base_url": "https://gateway.example.com",
    "url": "http://10.0.0.4:8100"
  },
  "policy_file": "rights.json",
  "max_lifetime_seconds": 86400,
  "session_secret_env": "LW_ISSUER_SESSION_SECRET",
  "idp": {
    "issuer": "https://idp.example.com/realms/leastward",
    "client_id": "lw-issuer",
    "client_secret_env": "LW_ISSUER_IDP_CLIENT_SECRET",
    "groups_claim": "groups"
  },
  "clients": [
    {
      "client_id": "inspector",
      "name": "MCP Inspector",
      "redirect_uris": ["http://127.0.0.1:6274/oauth/callback"]
    }
  ]
}
```

Unknown keys are rejected. Relative paths are resolved against the
configuration file's folder.

- **Public URL.** `public_url` is the issuer identifier (`issuer` in its
  metadata, `iss` in authorization responses). Clients compare it byte for
  byte with the gateway's `authorization_server`, so it must be canonical:
  http(s), lowercase scheme and host, no user info, query, fragment or
  trailing slash.
- **Signing keys.** Each has a `root_key_id`, written in every token it
  signs, and a private key in a file (`private_key_file`) or an environment
  variable (`private_key_env`), as `ed25519-private/<hex>`. Exactly one is
  `active`: it signs new tokens; the others stay published in the JWKS so
  their tokens keep verifying during a rotation. Create a key:

  ```bash
  uv run python -c "from biscuit_auth import KeyPair; print(repr(KeyPair().private_key))" \
      > issuer-1.key && chmod 600 issuer-1.key
  ```

- **Gateway.** `public_base_url` must equal the gateway's own
  `public_base_url`: a client asks for a token for
  `<public_base_url>/<server>/mcp` (RFC 8707 `resource`), the token is bound
  to that URI, and the gateway checks it on each call. `url` is where the
  issuer reaches the gateway to read tool schemas (it can be an internal
  address). `tools_file` (inline `tools/list` results per server) replaces
  or completes it, for development and tests.
- **Resource servers.** `resource_servers` (optional) lists embedded MCP
  servers, which verify tokens themselves (framework's `leastward.mcp_server`),
  by server name:

  ```json
  "resource_servers": {
    "notes": {"resource": "https://notes.example.com/mcp",
              "url": "http://10.0.0.5:8300/mcp"}
  }
  ```

  `resource` is the canonical URI clients ask a token for, and the
  `mcp:resource` the server checks; it must not be a gateway server's URI.
  `url` is where the issuer reads the server's tools with a catalog token (it
  can be an internal address); without it, the tools come from `tools_file`.
  At least one of `gateway` and `resource_servers` is required. A gateway
  server with a resource server's name gets no tokens.
- **Rights policy.** `policy_file` (optional) maps IdP groups to tools, in the
  framework's JSON form. A user gets the union of `default` and the entries
  of their groups:

  ```json
  {"default": [{"server": "orders", "tool": "query_orders"}],
   "groups": {"support": [{"server": "orders", "tool": "refund_order"}]}}
  ```

  Without a policy file, every signed-in user gets every tool of the
  requested server. Rights are tool-level only: entries with argument
  constraints are rejected. Tools the server does not have are ignored.
- **Lifetime.** `max_lifetime_seconds` caps the lifetime the user picks on
  the consent page.
- **IdP.** `issuer` is where OpenID Connect discovery is fetched from.
  `groups_claim` names an ID token claim holding a list of group names
  (default `groups`); the token's `user` fact is the ID token's `sub`. The
  issuer's redirect URI at the IdP is `<public_url>/login/callback`. The
  issuer keeps no IdP token after login.
- **Clients.** `clients` are pre-registered public clients (no secret, PKCE
  required). Redirect URIs must be https, or http on a loopback host
  (`127.0.0.1`, `[::1]`, `localhost`), where any port is accepted (RFC 8252).
  Clients not listed may use a Client ID Metadata Document (below). There is
  no dynamic client registration.

## Endpoints

| Endpoint | Purpose |
| -------- | ------- |
| `GET /.well-known/oauth-authorization-server` | server metadata (RFC 8414): endpoints, `jwks_uri`, PKCE `S256`, `iss` in responses, metadata documents supported |
| `GET /jwks.json` | public keys as OKP JWKs (RFC 8037), `kid` = `root_key_id` |
| `GET /authorize` | authorization request: client, redirect URI, PKCE, `resource` (a gateway server or a configured resource server); leads to the IdP login, then the consent page |
| `POST /token` | `authorization_code` grant: code (60 s, single use), PKCE verifier; returns `access_token` (the Biscuit token, compressed: `leastward-deflate-2.…`), `token_type`, `expires_in` |
| `GET /login`, `GET /login/callback` | OpenID Connect login at the IdP |
| `GET /consent?request=<id>` | the consent page (static files from `LW_ISSUER_STUDIO_DIR`) |
| `/consent/api/requests/<id>/...` | the consent page's API: request details, compile, dry run, approve, deny |

The metadata, `/jwks.json` and `/token` can be read from any origin (CORS,
without credentials) for browser-based clients. The login and consent pages
and the consent API are same-origin only; the API's POSTs need the
session's CSRF token. No page can be framed (`frame-ancestors 'none'`).

Pending requests and codes are kept in memory: run one issuer process.

`/authorize` is open to anyone before login, so its cost is bounded: at
most 1000 requests may wait for a login at once (beyond, HTTP 503 until
some are signed in or expire, after 10 minutes), and the servers' tool
lists read through the gateway are kept 60 s. A flood can hold off new
authorizations for a while, but cannot exhaust the issuer's memory or load
the gateway; issued tokens keep working, since the gateway verifies them
offline.

## Tokens

The root block holds the operator's rights for the user on the server, the
user, a binding of its tools to their schemas, the expiry and the audience:

```datalog
lw:compiler(3);
user("8fee2798-...");
right("notes", "notes_list");
right("notes", "notes_get");
check if mcp:projection($v), $v >= 2;
check if mcp:schema("notes", "notes_list", hex:...) or mcp:schema("notes", "notes_get", hex:...);
check if time($t), $t <= 2026-10-30T17:44:32Z;
check if mcp:resource("https://gateway.example.com/notes/mcp");
```

This is the grant block of the [Leastward profile](../../spec/profile.md)
(sections 6.1 and 9.1), which says what each statement does.

The caveat block holds the user's choices on the consent page: only the
approved tools, with their argument constraints. One token per server: a
client that uses several servers of the gateway gets one token for each.

No refresh tokens: when the token expires, the gateway answers 401 and the
client runs the flow again (consent is asked each time).

## Client ID Metadata Documents

A client id that starts with `https://` and is not pre-registered is the URL
of the client's metadata document. The issuer fetches it once per cache
period and checks it: `client_id` equal to the URL, a `client_name`,
`redirect_uris` (https or loopback http), public client only
(`token_endpoint_auth_method` `none`, no secret).

The fetch is guarded against server-side request forgery: public addresses
only, checked on the address actually connected to (no DNS rebinding), no
redirects followed, 5 KB and 5 s limits. Documents are cached as their
`Cache-Control` allows (at most an hour).

The consent page names the document's host and the redirect URI's host, and
warns when the redirect URI is on a loopback host: any local program can
claim such a client.

## Gateway

The gateway trusts the issuer's public key for its servers. Get the public
key from the private key:

```bash
uv run python -c "from biscuit_auth import KeyPair, PrivateKey; \
print(repr(KeyPair.from_private_key(PrivateKey(open('issuer-1.key').read().strip())).public_key))"
```

and add it to the gateway's configuration, with `"catalog": true` so the
issuer can read the tools:

```json
{
  "public_base_url": "https://gateway.example.com",
  "authorization_server": "https://issuer.example.com",
  "issuers": {
    "lw_issuer": {"root_key_id": 1, "public_key": "ed25519/<hex>",
                  "servers": ["orders"], "catalog": true}
  }
}
```

To read the tools, the issuer signs short-lived catalog tokens
(`catalog_index(true)` for `GET /servers`, `catalog("<server>")` for
`tools/list`). They allow no call, and it never hands them out: the tokens
it issues to clients carry no catalog facts.

An embedded server trusts the issuer the same way, with catalog access so
the issuer can read its tools:
`TrustedIssuer("lw_issuer", 1, public_key, frozenset({"notes"}), catalog=True)`
(see the framework's README, "Embedded mode").

## Limitations

- No refresh tokens, no device authorization grant, no revocation.
- Operator rights are tool-level: no argument constraints from the operator.
- One process: pending requests and codes are in memory.
- A flood of `/authorize` requests can hold off new authorizations for up
  to 10 minutes (the cap above is global, not per client or address).
- A client with a metadata document and a loopback redirect URI can be
  impersonated by any local program: the consent page warns, nothing more.

## Development

```bash
uv run pytest
```

The tests run an in-process fake IdP (discovery, JWKS, token endpoint), a
client running the code flow with PKCE, and end-to-end flows through a real
gateway in front of an MCP server and with a real embedded server.
