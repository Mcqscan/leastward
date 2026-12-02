# studio

Leastward Studio: the **consent page** of the Leastward issuer
([issuer](..)). When an MCP (Model Context Protocol) client asks
for a token, the user signs in at their organisation's identity provider and
lands here: they choose which of the tools the organisation grants them the
client may call, restrict their arguments, set budgets (a total of a numeric
argument over calls, a number of calls), pick a lifetime, preview and dry-run
the result, then approve or deny. The issuer turns the choices into
the token's caveat block. Studio holds no key and issues nothing itself.

- `frontend/`: React + TypeScript single-page app (Vite). It talks only to the
  issuer's consent API (`/consent/api/requests/<id>/...`, same origin, session
  cookie, CSRF token).

## Run

The issuer serves the built page at `/consent`:

```bash
cd frontend
pnpm install
pnpm build                    # dist/
# then run the issuer with LW_ISSUER_STUDIO_DIR=<path to>/deployments/issuer/studio/frontend/dist
```

The [demo](../../../demo/README.md) (`docker compose -f demo/compose.yaml up
--build` from the repository root) builds the page into the
issuer image.

### Develop with hot reload

```bash
cd frontend
pnpm dev                      # proxies /consent/api to LW_ISSUER_URL (default http://localhost:8200)
```

Start an authorization at the issuer as usual. When the login lands on
`http://localhost:8200/consent?request=<id>`, open the same request on the dev
server instead: `http://localhost:5173/consent/?request=<id>`. The session
cookie is shared (cookies ignore ports), and the proxy rewrites `Origin` to the
issuer's, which the consent API requires on POSTs.

## Check

```bash
cd frontend
pnpm build                    # type check + build
pnpm lint
```

The consent API itself is tested in `issuer` (`tests/test_consent_api.py`).
Manual check with the demo: sign in as `alice`, tick `notes_list`, add `limit`
at most `5`, dry-run `{"limit": 9}` (denied) and `{"limit": 3}` (allowed),
approve: the client's callback receives `code`, `state` and `iss`. Type a value
in a constraint form without adding it: Approve is disabled and the tool is
named under it until the value is added or cleared. Budgets: add `limit`
"total over calls at most" `10` and "Limit calls" `3`; dry-run
`{"limit": 12}` (denied, budget exhausted) and `{"limit": 4}` (allowed: the
dry run counts budgets as for the token's first call).
