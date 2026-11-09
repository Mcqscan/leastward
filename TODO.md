# TODO

Known issues and open design questions of the current code, by subproject.
Planned work lives in the roadmap of the docs repository.

## Repository

- **License.** Open source; pick one (Apache-2.0 for its patent grant, or
  MIT) and add `LICENSE`.

## framework

- **"One or many" arguments can't be constrained.** Scalar constraints are
  refused on paths that also allow `object` / `array` (e.g. `id: string |
  string[]`, Pydantic `Union[str, list[str]]`), and Studio doesn't offer
  them. This holds for the typed string constraints too (`EmailInDomain`,
  `UrlHostIn`, ...). Uncommon in tool schemas, but real. Possible support: a
  constraint meaning "the scalar, or each item, satisfies it", compiled like
  `AllItemsIn` for the array branch. Recipients sent as one comma-separated
  string are covered by `EmailListInDomain`.
- **Version handshake: the projection half (before the first release).**
  The compiler half is done: the issuer writes `ad:compiler(N)` in its
  blocks, and authorizers require `ad:compiler($v), $v >= MIN`
  (`cv.MIN_COMPILER_VERSION`), to raise after a compiler security fix
  (holder blocks stay as compiled; short expiry bounds that). Left: a token
  newer than the authorizer. The authorizer emits `mcp:projection(N)`;
  blocks relying on facts added in projection `N` (e.g.
  `mcp:arg_container`) carry `check if mcp:projection($v), $v >= N`, so an
  older authorizer denies instead of skipping the rule. Needed before any
  constraint on a derived value (an IP in a range, a resolved path), since
  a `reject if` on a fact an older authorizer does not emit fails open.
- **Path caveats.** `PathBeneath` is a lexical check of the path as sent
  (no `.` or `..` segments, no `//`): it holds only if the server does not
  follow symlinks out of `root`. The authorizer cannot verify this; Studio
  and the models' descriptions state it. POSIX only.

### Schema drift

Today a token is not bound to the schema it was compiled against:
`AtMost(amount, 100)` on a `number` compiles to `<= 100000000`; if `amount`
later becomes `integer`, `150` passes. Affects every token, attenuated or not.

1. **Complete argument summary.** A per-tool list of the paths a constraint
   can target, with their types only. It must cover everything the compiler
   and the argument conversion read, or changes there go undetected by the
   hash: `json_form.get_argument_list()` skips untyped arguments, arrays of
   objects and `additionalProperties` paths (e.g. `AtMost(["filters",
   "max_price"], 100)` compiles through `additionalProperties`, but `filters`
   is absent from the listing). Keep the summary separate from that listing:
   hashing descriptions or `constraint_types` would break tokens for no
   reason. The studio listing can be derived from the summary.
2. **Schema hash per tool.** Hash a canonical form of the tool's summary (not
   the full `inputSchema`, so description or `enum` edits don't break tokens).
   The authorizer adds `mcp:schema(server, tool, hash)` from the current
   schema; compiled grant and caveat blocks carry a guarded `check if
   mcp:schema(S, T, H)` with the hash they were compiled against. On drift,
   calls to that tool deny; any summary change requires reissuing tokens for
   that tool.

### Attenuation without the tool schema (necessity to be reviewed)

Goal: an intermediate holder can add valid caveats knowing only the token, not
the tool's `inputSchema`. The checks in a token can't provide this: they omit
number units (`$v <= 100000000` reads the same for `number` 100 and `integer`
100M) and never mention unconstrained arguments. So the issuer must write that
information into the token. Builds on the summary and hash of "Schema drift".
Steps, in dependency order:

1. **Signed summary in the authority block.** The issuer adds one
   `ad:arg(server, tool, path, kind)` fact per summarised argument of each
   granted tool. Holder API: read the facts from the token (`Fact` exposes its
   terms in biscuit-python), rebuild a minimal schema, then compile with the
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

Deferred: **reading existing constraints back** (studio display, detecting
contradictions such as `AtLeast 200` over `AtMost 100`). biscuit-python 0.4.0
gives no syntax tree, only `block_source()` strings, which are stable (equal to
`str(BlockBuilder)`). Options: a decompiler matching the compiler's templates
(`agentdiet.caveats.decompiler` now recognizes single checks, for refusal
reasons), or a holder-written `ad:policy(json, version)` descriptor per
block. Either way,
recompile with the summary and compare to `block_source()`; on a mismatch, show
the block as opaque Datalog. Biscuit can't make holders use the compiler (raw
Datalog can still be appended), which is acceptable: a bad caveat only weakens
the holder's own restriction, never the issuer's grant.

## gateway

### Non-tool methods

- **Authorization model for resources, prompts, completion and
  subscriptions.** v1 refuses them unless the server's config opts in to
  passthrough, in which case any token listing at least one tool of the
  server can use them unrestricted: the token only describes tools, so
  attenuation cannot narrow them (a sub-agent limited to
  `query_orders(customer="alice")` could still read `orders://all`). Needs
  facts such as `mcp:method(...)`, a fact for the MCP resource URI,
  `mcp:prompt(name)` and matching rights and caveats in the framework. The
  resource fact needs a name other than `mcp:resource`, which is the
  audience fact (the called endpoint's canonical URI).

### Token lifecycle

- **Revocation.** No revocation check in v1. Option: a file of revoked
  revocation ids (`token.revocation_ids`), re-read on change.
- **Budgets.** Cumulative spending limits need server-side counters fed to
  the authorizer through `extra_fact_list`; no fact format yet.

### Authorizer cost

- **No rate limit per token or user.** Biscuit holds the GIL while it
  evaluates, so each authorization pauses the process. The framework's
  cost budget bounds the blocks it compiles (about 10 ms), but a holder can
  append hand-written checks that use the whole `authorizer_max_time_ms`
  (20 ms by default) on every call. Embedded servers have the same issue.
