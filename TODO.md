# TODO

Known issues and open design questions of the current code, by subproject.

## Repository

- **License.** Decided direction (2026-11-13): Apache-2.0 for the code,
  CC BY 4.0 for the profile (`spec/`); `LICENSE` files come with the open
  source release.

## core library

- **"One or many" arguments can't be constrained.** Scalar constraints are
  refused on paths that also allow `object` / `array` (e.g. `id: string |
  string[]`, Pydantic `Union[str, list[str]]`), and Studio doesn't offer
  them. This holds for the typed string constraints too (`EmailInDomain`,
  `UrlHostIn`, ...). Uncommon in tool schemas, but real. Possible support: a
  constraint meaning "the scalar, or each item, satisfies it", compiled like
  `AllItemsIn` for the array branch (which already compiles on such paths:
  it accepts a type set holding `array`, unlike `MaxItems`). Recipients
  sent as one comma-separated string are covered by `EmailListInDomain`. A
  later profile version.
- **Path caveats.** `PathBeneath` is a lexical check of the path as sent
  (no `.` or `..` segments, no `//`): it holds only if the server does not
  follow symlinks out of `root`. The authorizer cannot verify this; Studio
  and the models' descriptions state it. POSIX only. Stays a stated limit;
  the profile's constraint catalogue repeats it.
- **Hand-written blocks can mislead a listing.** Blocks are read back from
  the text Biscuit renders, which does not escape strings. Compiled blocks
  read back exactly (the compiler refuses `"`, `\` and line breaks in the
  strings it writes), but a hand-written check can hide a fake one in a
  string value and be listed with other constraints than it enforces
  (`agentdiet.resource_server.listing`, "known limit"); decisions are
  unaffected. Decided
  2026-11-13: the text stays the way blocks are read back; no structured
  block API is asked for upstream, and the token's protobuf is not decoded
  (`spec/rationale.md`, "Reading blocks back").

### Attenuation without the tool schema (necessity to be reviewed)

Not planned. Goal: an intermediate holder can add valid caveats knowing only
the token, not the tool's `inputSchema`. The checks in a token can't provide
this: they omit number units (`$v <= 100000000` reads the same for `number`
100 and `integer` 100M) and never mention unconstrained arguments. So the
issuer must write that information into the token. Builds on the summary and
hash of the profile (sections 3.5, 3.6). Steps, in dependency order:

1. **Signed summary in the authority block.** The issuer adds one
   `ad:arg(server, tool, path, kind)` fact per summarised argument of each
   granted tool. Holder API: read the facts from the token (`Fact` exposes its
   terms in `agentdiet.biscuit`), rebuild a minimal schema, then compile with the
   existing `compile_caveat_block`, which rejects wrong paths, types and units
   before the block is appended. Open: every holder sees the argument names and
   types of the granted tools (acceptable?).
2. **Optional: per-constraint assumption checks.** The authorizer adds one
   `mcp:arg_kind(server, tool, path, kind)` fact per argument of the called
   tool, from the current schema; the compiler emits, with each constraint, a
   guarded `check if mcp:arg_kind(...)` for the path and type it compiled
   against. A caveat with a typo'd path or a wrong unit (e.g. compiled against
   a wrong summary) then denies instead of silently restricting nothing.
   Complements the schema hash; decide once step 1 is in place.
3. **Size fallback: summary by hash reference.** Measured: about 45-70 bytes
   (base64) per argument; 4 tools / 13 args add about 0.8 KB, 300 args add
   13-21 KB. Common header limits are 8 KB (nginx, Apache) to 16 KB (Node.js),
   so the ceiling is about 100-150 arguments. Above a set limit (e.g. 4 KB),
   the token carries no `ad:arg` facts, and the holder fetches the summary
   from any source and accepts it only if it matches the token's schema
   hash. Open: where holders fetch it from.

Deferred: **existing constraints for a holder** (Studio display, detecting
contradictions such as `AtLeast 200` over `AtMost 100`). Reading them back is
done: with the tool's schema, a check is read as a constraint only when
compiling that constraint writes the same statement (profile, section 8.3);
left: a holder API built on it, and the contradiction check. Biscuit can't
make holders use the compiler (raw Datalog can still be appended), which is
acceptable: a bad caveat only weakens the holder's own restriction, never
the issuer's grant.

## gateway and embedded servers

The gateway is a reference deployment: no new gateway
features; items below are kept because they also apply to embedded servers
or to the core library.

### Non-tool methods

- **Authorization model for resources, prompts, completion and
  subscriptions.** v1 refuses them unless the server's config opts in to
  passthrough, in which case any token listing at least one tool of the
  server can use them unrestricted: the token only describes tools, so
  attenuation cannot narrow them (a sub-agent limited to
  `query_orders(customer="alice")` could still read `orders://all`). Needs
  facts such as `mcp:method(...)`, a fact for the MCP resource URI,
  `mcp:prompt(name)` and matching rights and caveats in the core library.
  The resource fact needs a name other than `mcp:resource`, which is the
  audience fact (the called endpoint's canonical URI). A later profile
  version.

### Token lifecycle

- **Revocation.** No revocation check in issuer mode. Option: a file of
  revoked revocation ids (`token.revocation_ids`), re-read on change. A
  JWT-bound mode would get revocation from the JWT; issuer-mode revocation
  only if a user of that mode asks.
- **Budgets.** Cumulative spending limits need server-side counters fed to
  the authorizer through `extra_fact_list`; no fact format yet. A later
  profile version.

### Authorizer cost

- **No rate limit per token or user.** The compiler's cost budget bounds
  the blocks it compiles (about 10 ms), but a holder can append hand-written
  checks that use the whole `authorizer_max_time_ms` (20 ms by default) on
  every call. Embedded servers have the same issue. The profile states the
  cost model as parameters and leaves time limits to deployments; a rate
  limit is a deployment concern.
- **Authorizations on the event loop.** Authorizations release the GIL, but
  the gateway and embedded servers call the core on their event loop, which
  each authorization blocks for its duration (up to the time limit).
  Offloading to threads (`anyio.to_thread`) frees the loop but brings
  parallel load into one process (next item).
- **Time limit refusals on a busy host.** The time limit is wall time
  (biscuit-auth's `Instant`), not CPU time. A block near the compiler's cost
  budget (about 10.5 ms alone on a development laptop) is refused once the
  host is loaded: none up to 8 threads on 12 logical cores, 20% at 12
  threads, about 70% at 24 and 48; on GitHub's Intel macOS runner it takes
  19.2 ms unloaded. The refusal fails closed, but its text blames the
  call's size, so the agent retries smaller calls that would have passed.
  Options: reword it, tell a refusal well past the block's cost estimate
  apart, or CPU-time limits (a change in biscuit-auth).
