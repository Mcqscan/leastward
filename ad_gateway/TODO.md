# TODO

## Non-tool methods

- **Authorization model for resources, prompts, completion and
  subscriptions.** v1 refuses them unless the server's config opts in to
  passthrough, in which case any verified token can use them unrestricted:
  the token only describes tools, so attenuation cannot narrow them (a
  sub-agent limited to `query_orders(customer="alice")` could still read
  `orders://all`). Needs facts such as `mcp:method(...)`, a fact for the
  MCP resource URI, `mcp:prompt(name)` and matching rights and caveats in
  the framework. The resource fact needs a name other than `mcp:resource`,
  which is the audience fact (the called endpoint's canonical URI).

## Refusals

- **Refusal format.** Decided for v1:
  - token missing, malformed, not from a registered issuer, bad signature,
    issuer not trusted for the called server, or expired: HTTP 401;
  - tool not granted by the authority block or removed by a caveat block:
    JSON-RPC error `-32602` (unknown tool), consistent with the tool
    missing from `tools/list`;
  - call denied by the token's checks (caveats): tool result with
    `isError: true` and a short reason, so the model can adjust its call.
    The reason may quote the failed checks: any holder can read the token's
    checks anyway.
- **403 vs `isError`.** MCP maps "insufficient permissions" to HTTP 403
  (`insufficient_scope`). Caveat failures are closer to argument
  validation errors (tool execution errors in MCP terms), hence `isError`;
  revisit if harnesses expect 403.

## Token lifecycle

- **Revocation.** No revocation check in v1. Option: a file of revoked
  revocation ids (`token.revocation_ids`), re-read on change.
- **Budgets.** Cumulative spending limits need server-side counters fed to
  the authorizer through `extra_fact_list`; no fact format yet.

## Protocol

- **OAuth discovery.** MCP servers MUST serve OAuth 2.0 Protected Resource
  Metadata (RFC 9728) and send `WWW-Authenticate` with `resource_metadata`
  on 401. The Biscuit issuer is not an OAuth authorization server, so
  standard MCP clients cannot obtain a token by themselves; harnesses are
  configured with the token. Decide whether the gateway publishes metadata
  and how an issuer maps to an authorization server.

## Project

- **License.** Open source; pick one (Apache-2.0 for its patent grant, or
  MIT) and add `LICENSE`.
