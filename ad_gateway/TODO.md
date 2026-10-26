# TODO

## Tool discovery

- **Filtering `tools/list` by attenuation.** v1 lists the tools for which the
  authority block grants `right(server, tool)`. Tools removed by a caveat
  block (a sub-agent's attenuation) are still listed, and refused when
  called. Root cause: the framework cannot ask "is this tool allowed,
  whatever its arguments?". Checks read like "if the call is
  `query_orders`, `amount` must be <= 100"; a listing has no call, so there
  is no `amount`, the check fails and the tool looks forbidden.
  Proposed fix (framework change): compile argument checks with an extra
  alternative, `... or mcp:listing(true)`, and have the gateway add
  `mcp:listing(true)` only when computing the list. Server, tool and expiry
  checks still apply, so attenuation hides tools. A holder can only add
  the fact to their own block, whose checks they could weaken anyway. Raw
  Datalog caveats without the alternative hide the tool (fails closed).
  MCP 2026-07-28 allows this: the tool set "MAY vary by the authorization
  presented on the request". Filtered results must carry
  `cacheScope: "private"` so shared intermediaries do not cache them.

## Non-tool methods

- **Authorization model for resources, prompts, completion and
  subscriptions.** v1 refuses them unless the server's config opts in to
  passthrough, in which case any verified token can use them unrestricted:
  the token only describes tools, so attenuation cannot narrow them (a
  sub-agent limited to `query_orders(customer="alice")` could still read
  `orders://all`). Needs facts such as `mcp:method(...)`,
  `mcp:resource(uri)`, `mcp:prompt(name)` and matching rights and caveats
  in the framework.

## Refusals

- **Refusal format.** Decided for v1:
  - token missing, malformed, not from a registered issuer, bad signature,
    or issuer not trusted for the called server: HTTP 401;
  - tool not granted by the authority block: JSON-RPC error `-32602`
    (unknown tool), consistent with the tool missing from `tools/list`;
  - call denied by the token's checks (caveats): tool result with
    `isError: true` and a short reason, so the model can adjust its call.
    The reason may quote the failed checks: any holder can read the token's
    checks anyway.
- **Expired tokens.** Expiry is a Datalog check, so an expired token
  currently yields an `isError` result that goes to the model, and the
  harness never learns it should fetch a fresh token. MCP 2026-07-28 says
  "Invalid or expired tokens MUST receive a HTTP 401 response". Needs a way
  to tell an expiry failure from other check failures (e.g. a dedicated
  expiry fact or check shape in the framework).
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
