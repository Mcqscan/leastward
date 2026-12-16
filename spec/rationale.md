# Leastward profile: rationale

Why the profile is written the way it is: the evaluations behind its choices, with what was measured and how to measure it again. Not normative; the profile text says what an implementation must do. Written for version 0.1 of the profile and updated with each version since, against biscuit-python 0.4.0, biscuit-rust 6.0.0 and biscuit-cli 0.6.0. The reference implementation has since moved to a Rust core on biscuit-rust 6.0.0, then 7.0.0, with Python as its binding: the measurements below were made with biscuit-python, on the same Biscuit engine, except those of the expansion budgets (0.6.1), made on the Rust core.

## Conformance: vectors, by role

- **Vectors as the test of conformance.** Two implementations agree when they give the same results on the same inputs; prose read by two people does not guarantee that. Every normative rule names the cases that pin it, a test of the reference checks that every case is cited and every citation exists, and an implementation passes the vectors with nothing but their files: no access to the reference's code or its tests.
- **Generated from the reference, checked against intent.** The cases are written by the Python generator, but each states the outcome it is meant to show (allowed, refused with a given code), and generation fails when the reference disagrees. So the vectors do not inherit a bug of the reference silently: reviewing the cases and writing the text found and fixed several before version 0.1 (a crash on a boolean sub-schema, a `forbid` that never fired, values ordered by Python's `repr`).
- **Roles.** Few programs do everything: an issuer compiles, a gateway authorizes and explains, a harness appends blocks, a log collector reads events. Conformance per role lets each claim what it does, and the table of section 1.2 says which families test it.
- **Tokens stored, not rebuilt.** Biscuit signs each block with a fresh key, so the same policies give a different token each time. The vectors keep the tokens, with the rendered text of each block beside them: a runner checks the text first, which catches a change in the library's rendering before it shows up as a puzzling difference elsewhere.

## Versions: profile, compiler, projection

Three numbers, because three things change at different paces and are checked in different places:

- the **profile version** names the document and its vectors, which an implementation claims to conform to;
- the **compiler version** is written in every grant block, so that a resource server can retire tokens whose compiled text it would read differently. Version 2 added the schema binding and the projection check to every block; version 3 wrote the bindings of a block as one check, with the hashes as byte arrays. Tokens of older compilers are refused with a reason that says to get a new token, since they would otherwise lose their tools from listings without explanation;
- the **projection version** is emitted by the authorizer and required by every block. Blocks use `reject if` for optional constraints, which passes when the fact it looks for is absent: a block relying on a fact an older authorizer does not emit would be satisfied by its absence. Requiring the projection version makes such an authorizer deny instead.

No migration rules are given for earlier versions: no Leastward token was in circulation when version 0.1 was written.

## Schema reading: what public tool schemas look like

Question: is the normalisation the profile specifies (local `$ref` inlined when its siblings are annotations only, an `anyOf` / `oneOf` with one typed branch besides `{"type": "null"}` branches merged into its parent, a one-branch `allOf` likewise, every other keyword ignored) enough to type the arguments of tools in use? And do the keywords it deliberately ignores as typing sources (`prefixItems` and tuple `items`, `patternProperties`, `const`, `enum`) matter in practice?

Answer: **yes, and they do not.** The rule set stays as specified, with no addition in version 0.

### Method

`python/leastward/scripts/survey_schemas.py`, run on 2026-11-13. The official MCP registry (`registry.modelcontextprotocol.io`) lists servers but not their tools, so the script takes the latest version of every server with a `streamable-http` remote that needs no URL variable and no header (the registry held about 63,000 entries, all versions counted, 43,000 of them with a remote), shuffles them with a fixed seed, and asks each, without credentials, for `initialize` then `tools/list`, until 400 servers have returned at least one tool. It then counts keywords per tool and per server, and the argument nodes (every path the compiler can target: through `properties`, `additionalProperties` and `items`) that have a `type` before and after normalisation.

Rerun: `uv run python python/leastward/scripts/survey_schemas.py fetch --output schemas.jsonl --target 400`, then `... analyze schemas.jsonl`. The dump of tools is not kept in the repository (third-party data); a rerun gets a different sample as servers come and go.

Bias: only remote servers that answer without credentials are reached. Packages to run locally (npm, PyPI, containers) and remote servers behind sign-in (29 % of those probed) are not surveyed.

### Results

646 servers probed: 410 returned tools, 186 required authorization, 50 failed (HTTP error, protocol or network). 7,363 tools; median 7 tools per server, two servers with 885 and 464 tools (18 % of all tools), one registry namespace with 51 servers. Shares are given per tool and per server; the per-server share is the one to read, since a few servers weigh heavily in per-tool counts.

| Keyword | Tools | Servers |
| --- | --- | --- |
| `$ref` | 0.1 % | 1.5 % |
| `$defs` / `definitions` | 0.1 % / 0 | 1.0 % / 0 |
| `anyOf` | 2.3 % | 10.2 % |
| `oneOf` | 0.1 % | 1.2 % |
| `allOf` | 0.0 % | 0.2 % |
| `prefixItems`, tuple `items` | 0 | 0 |
| `patternProperties` | 0 | 0 |
| `const` | 0.3 % | 3.2 % |
| `enum` | 17.4 % | 57.6 % |
| `not` | 0.1 % | 0.7 % |
| `if` | 0.0 % | 0.2 % |
| `dependentSchemas`, `$dynamicRef`, `$recursiveRef`, `$anchor` | 0 | 0 |
| `$schema` | 22.0 % | 32.0 % |
| `format` | 1.5 % | 8.5 % |
| `pattern` | 4.2 % | 18.5 % |

- **Typing.** 98.6 % of argument nodes are typed in the raw schema, 99.4 % after normalisation (99.7 % of top-level arguments); 98.4 % of tools have every argument typed; 36 servers (8.8 %) have at least one untyped argument.
- **What stays untyped** (212 nodes): unions with several typed branches (144), nodes with no keyword at all (`{}`, 66), unions with an untyped branch (2). No node is untyped because of a `$ref` left as is, a tuple, or a `const` / `enum` without `type`: wherever `enum` or `const` appears, `type` is there too, so using them as typing sources would type nothing more.
- **The unions left untyped** are concentrated: `number | string` 80 occurrences in 4 servers (70 in one), `string | string` (two branches with different patterns or formats) 13 in 2, `string | array of string` 10 in 6, `integer | string` 8 in 3, the rest in one or two servers each. The "one or many" shape (`string | array of string`) is the most widespread and is the known limit of scalar constraints on such paths, left to a later profile version.
- **Unions that normalisation does merge:** 324 nullable one-branch `anyOf`, the Pydantic rendering of optional arguments, against 148 multi-branch unions it leaves.
- **References:** 29 local `$ref`, 7 into `#/$defs/`, 22 into other JSON pointers (`#/properties/...`); none external, no anchor. All were inlined: resolving by JSON pointer, without naming a dialect, covers them. `$schema` names draft-07 (1,165 tools) and 2020-12 (457); neither changes how the normalisation reads the schema.
- **Formats:** `date` 84, `uri` 55, `uuid` 44, `email` 18, `date-time` 12. Only `date-time` is projected as a Biscuit date; `date` is more common and stays a string. A later profile version may project it; nothing in version 0 depends on it.

### Consequence

The normalisation rules and their negative list stay as written: every keyword not named is ignored, an untyped node gets no constraint, `const`, `enum`, tuples and `patternProperties` are not typing sources. Candidates for a later version, by reach: "one or many" scalar constraints, same-type unions merged, `format: date`.

### Expansion budgets (0.6.1)

Schemas come from servers, which an authorizer does not control, and are read at every listing and call. The count budget (1000 expansions) stops exponential blow-up but not a large target referenced many times: a 206 KB schema whose definition of 6,000 values (2,000 properties) is referenced a thousand times normalises to two million nodes. In the reference implementation, its hash took 8.8 s and 1.9 GB before the implementation was tuned, 3.3 s and 1.1 GB after (a development laptop; `get_schema_hash` from Python). A failed allocation aborts a native process, the gateway with it. The size budget (100,000 values inlined per schema) bounds the result to the schema plus 100,000 values: the same schema hashes in 70 ms, the Python process peaking at 38 MB. The survey above found 29 references in all, in 1.5 % of servers: the budget is set far above what such schemas inline (its size was not measured per reference), and no vector's hash changed.

## Compiled blocks: generated checks, not data facts with fixed rules

Question: should a compiled block carry one data fact per constraint plus a fixed rule text per constraint kind, the same text in every block and every language, instead of one generated check per constraint? The idea is that the security logic becomes one Datalog text reviewed once, that each implementation only writes facts, and that reading a block back becomes reading facts rather than matching check text.

Answer for version 0: **no**. The compiler keeps one generated check per constraint, with the shapes the profile gives. The evaluation follows.

### What was tested

`python/leastward/scripts/thin_compiler_spike.py` (rerun: `uv run python python/leastward/scripts/thin_compiler_spike.py` from the repository root; needs `biscuit` on `PATH`). Two constraint kinds, `AtMost` on a `number` and `EmailInDomain` on a `string`, each required and optional, in two fixed-text designs, run through biscuit-cli with a 20 ms limit, then measured with biscuit-python against the current compiler.

Biscuit has no negation, and a required constraint means "for every required argument of this tool, an argument is present", which a fixed rule cannot say over today's facts. Hence two designs:

- **A, no change to the projection.** Each constraint fact carries an id; fixed rules derive `lw:holds(id)` when the call is for another tool, is a listing, or satisfies the constraint; each required constraint adds `check if lw:holds(id)`, the one per-constraint statement, with one integer.
- **B, one fact added to the projection.** The authorizer emits `mcp:arg_paths([...])`, the paths present in the call (an array: Biscuit sets cannot hold arrays). Every statement but the facts is fixed text:

  ```
  check if mcp:server($s), mcp:tool($t), lw:tool($s, $t);
  reject if lw:required($s, $t, $p), mcp:server($s), mcp:tool($t), mcp:arg_paths($q), !$q.contains($p);
  reject if lw:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), mcp:arg($p, $v), !($v <= $m);
  reject if lw:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), mcp:arg_container($p, $k);
  reject if lw:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), mcp:arg($p, $v), !$v.matches($r);
  reject if lw:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), mcp:arg_container($p, $k);
  ```

  A listing has no `mcp:arg_paths`, so no `reject if` fires for it, which replaces the `or mcp:listing(true)` alternative of the generated checks.

### Results

**Same decisions as the generated checks.** Both designs give the current compiler's outcome in every case run: an allowed call, a bound exceeded, an address in another domain, a required argument absent, an explicit `null` (an evaluation error, so a deny), a container where a scalar is expected, a listing, a tool outside the block's allow-list, an optional argument absent or out of bounds. The pattern of `EmailInDomain` works as a fact term (`$v.matches($r)` with `$r` bound by the fact). The other kinds look expressible in design B as well (sets as fact terms for `OneOf` and `AllItemsIn`, dates for `DateRange`, the index path of `MaxItems` computed at compile time, the extra conditions of `NamePrefix` as fixed text); they were not run.

**The scope rule holds.** A block's rules see the authority block, the authorizer and the block itself, so a later block cannot change what an earlier block reads. A second block that forges `mcp:arg_paths` for an absent argument, adds a looser `lw:at_most` fact and a rule deriving one, or adds `mcp:listing(true)` to a call leaves the first block's decision unchanged (deny in each case).

**But the authority block is read by every later block.** Its facts are visible to all blocks, so:

- In design B, constraints written by the issuer in the authority block are evaluated again by the fixed rules of each appended block (the case "constraints in block 0" fails in block 0 and in block 1). Harmless for the decision, but the cost of the authority's patterns is multiplied by the number of blocks, which the cost model would have to count.
- In design A, a fact derived in the authority block satisfies a later block's `check if lw:holds(id)` when the ids coincide: with the same id in both blocks, a call to an address outside the later block's domain is **allowed**. Ids must be unique across the token's blocks, a correctness rule every implementation would have to get right and that no Biscuit mechanism enforces.

**Size and time: larger and slower for the common block.** Bytes a caveat block adds to a token (first block; a second identical block reuses the token's symbol table) and median time of one authorized call:

| Policies | Form | Required | 1st block (bytes) | 2nd block (bytes) | Call (µs) |
| --- | --- | --- | --- | --- | --- |
| `AtMost` | current | yes | 354 | 293 | 40 |
| `AtMost` | A | yes | 618 | 496 | 76 |
| `AtMost` | B | yes | 623 | 495 | 67 |
| `AtMost` | current | no | 340 | 276 | 37 |
| `AtMost` | B | no | 478 | 381 | 53 |
| `EmailInDomain` | current | yes | 420 | 291 | 101 |
| `EmailInDomain` | A | yes | 684 | 494 | 195 |
| `EmailInDomain` | B | yes | 683 | 487 | 130 |
| `EmailInDomain` | current | no | 406 | 274 | 96 |
| `EmailInDomain` | B | no | 538 | 373 | 119 |
| both, one tool | current | yes | 579 | 442 | 119 |
| both, one tool | A | yes | 888 | 671 | 216 |
| both, one tool | B | yes | 939 | 720 | 146 |
| both, one tool | current | no | 548 | 408 | 109 |
| both, one tool | B | no | 768 | 580 | 136 |
| both, three tools | current | yes | 1231 | 1094 | 159 |
| both, three tools | A | yes | 1230 | 1013 | 280 |
| both, three tools | B | yes | 1205 | 986 | 189 |
| both, three tools | current | no | 1132 | 992 | 145 |
| both, three tools | B | no | 930 | 742 | 147 |

Times are medians of 200 runs on one machine and move by about 10 % between runs; sizes are exact. The fixed text costs more than it saves until a block holds several tools: for one tool, design B adds 33 to 76 % to the block and 23 to 68 % to the time of a call; at three tools it is about even with required constraints and 18 to 25 % smaller with optional ones. A sub-agent's attenuation block usually restricts one or two tools.

**Reading a block back does not become reading facts.** With the current libraries, a block can only be read from its rendered text: biscuit-python has `block_source(index)` and nothing structured; an authorizer query does not reach facts of appended blocks (`trusting previous` is ignored in the authorizer); biscuit-rust keeps its block accessor crate-private (`Biscuit::block`), and `Authorizer::dump()` merges the checks of all blocks without their index; biscuit-wasm has `getBlockSource(index)`. So design B would still parse `block_source`. The grammar of facts is simpler than the shapes of the generated checks, but strings are rendered the same way (unescaped), so the rule that refuses `"`, line breaks and `\` in string parameters is needed in both. Refusals get harder: a failed fixed rule names the constraint kind, not the instance, so explaining which argument and which bound failed means re-evaluating the block's facts against the arguments; a failed generated check carries its own path and bound.

**Side finding: rendered compiled text does not parse back through Biscuit.** `block_source` renders backslashes as they are, and Biscuit's parser rejects a lone `\` before `.` in a string. The patterns of the typed string constraints contain `\.`, so the rendered text of those blocks does not parse back with `BlockBuilder(source)`, while numeric constraints do. The profile's statement grammar is therefore its own (a string is `"` followed by any characters but `"` up to the next `"`, no escapes, which the parameter rule makes exact), and the vectors compare rendered text byte for byte without feeding it to a Biscuit parser.

### Decision

Not adopted for version 0, on the criteria set before the spike:

- the scope rule holds, but the authority block's visibility to every later block makes one design unsafe without a cross-block id rule and the other costlier per block;
- every kind tested has a fixed-text form, but required arguments need either per-constraint text (design A) or a new projection fact (design B), so neither design removes generated text and an unchanged projection at once;
- blocks are larger and calls slower for the one- or two-tool blocks that are the common case;
- reading back stays a text parse with the same string problem, and refusals lose the instance.

What the thinner compiler was meant to bring is obtained another way in version 0: the compiled shapes are written in the profile, the vectors pin the rendered text of every compiled block byte for byte, and the parameter rule makes that text parse by the profile's grammar.

To reopen when one of these changes: the Biscuit libraries come to expose a block's facts and checks as objects (then facts are read without a text grammar), a third implementation language is planned, or the projection gains a presence fact for another reason. A later profile version can then switch, with the projection version and a compiler version bump.

## Reading blocks back: the rendered text, parsed by the profile's grammar

Question: listings and refusals read a block back after it is written (which tools it allows, with which bounds; which constraint a refused call failed). How should an implementation get at a block's content?

Answer for version 0: **from the text the Biscuit library renders** (`block_source(index)` in biscuit-python, `getBlockSource(index)` in biscuit-wasm), split into statements and matched against the compiled shapes by the grammar the profile gives. No change to the Biscuit libraries is asked for, and the token's binary format is not decoded by Leastward.

### Options considered

1. **A structured block API in the Biscuit libraries**, a read-only accessor returning a block's facts, rules and checks as objects. It does not exist: biscuit-rust 6.0.0 keeps its block accessor crate-private (`Biscuit::block`) and exposes `print_block_source()` only, `Authorizer::dump()` merges the checks of all blocks without their index, and the bindings pass through what the crate offers. It would need a change in biscuit-rust first, then in each binding, and their releases. Not asked: the profile would depend on an upstream design discussion and release schedule it does not control, for a need (describing a token) the text already meets for compiled blocks. There may also be a reason the libraries do not offer it, though none is stated: facts of appended blocks are untrusted by design (a holder writes what they like there), and Biscuit's scoping keeps them from granting anything; an accessor to "the facts of block N" invites decisions made outside that scoping, which authorizer queries, the documented access, respect.
2. **Decoding the token's binary format** (the protobuf messages the Biscuit specification defines) in Leastward, after the library has verified the signature. The format is specified, so this needs no upstream change, but it sits below the libraries' public API: each implementation would rebuild the symbol tables (default symbols, symbols added per block, the separate tables of third-party blocks), decode terms and the stack-based expressions back into readable form, and follow format versions. Two implementations of that, in Python and TypeScript, are a larger and more error-prone surface than a text grammar, and a second reader of the wire format next to the library's own. Not taken.
3. **Parsing the rendered text.** Taken. What makes it exact for compiled blocks:
   - the compiler refuses `"`, line breaks and `\` in string parameters, so every string in a compiled statement is `"` followed by characters other than `"` up to the next `"`, and every statement is one line ending in `;`;
   - the grammar is the profile's own, not Biscuit's parser: the rendered text of the typed string constraints contains patterns with `\.`, which Biscuit renders unescaped and its parser rejects (see the side finding above);
   - the vectors pin the rendered text of every compiled block byte for byte, and the Python tests compare `block_source` against them, so a rendering change in a Biscuit release is caught before it is adopted;
   - a statement that matches no compiled shape (a block written by hand, or a crafted one) is shown as "other checks", never read as a constraint, and nothing read back is used to allow a call. Since 0.7.9, verification refuses a token holding one (section 7.1, step 5), and a call is priced from the pattern checks read back (section 7.5): reading back refuses, never allows.

Cost accepted: each implementation carries the statement grammar and the shape matcher, and a change in Biscuit's rendering means a profile update (new vectors, a profile version), not a silent change in behaviour.

### What the authorizer reads (0.7.7)

The text explains; decisions read blocks through Biscuit's documented API. Budget declarations are facts of the authorizer that allowed the call (`Authorizer::dump()`), which carry no block, so each declaration states the block it counts against (`lw:budget(I, …)`), and its key takes that block's id from `revocation_identifiers()`. Decisions that read rendered text are chosen so that a line forged by a string can only refuse a token or keep a ledger entry longer: the recognition of every block at verification (section 7.1, step 5; until 0.7.9, the facts only the authorizer states, read from the authority block alone), which refuses a block whose strings hold a quote or a line break, so that each statement of the text it accepts is one of the block, and the call's price read from it (section 7.5); and the expiry of ledger entries (section 7.6). The expiry and audience checks that verification evaluates are the checks `Authorizer::dump()` returns, in block order, for an authorizer built on the token and never run. The length of expressions (section 7.5) was the last reading of a token's binary form in the reference, Biscuit 6 having no limit of its own on it; since 0.7.8 it is biscuit-rust 7's deserialization limit (`max_ops_per_expression`), which counts operations as section 7.5 does, and the reference no longer decodes the binary form.

## Projection: a type check instead of validation

Question: must an authorizer validate a call's arguments against the tool's `inputSchema` before projecting them?

Answer: **no**. The projection checks the JSON type of every typed argument itself, and a value whose type is not in its node's type set makes the call unprojectable (`wrong_type`), refused before any check. Validation stays a deployment's option.

- Full JSON Schema validators differ: dialects, `format` assertions, `pattern` engines, and how far they follow references. Making one a precondition would make the decision depend on which validator an implementation picked, which no vector can pin.
- Without any check, a value of another type reaches the checks and slips past them: a string `"0"` under `integer` never equals the `forbid` value `0`, an object where an array is typed leaves no item for `max_items` to count. The compiler used to write container rules for these cases; they were dropped once the projection refused such values, since no conforming authorizer could reach them and a rule no vector exercises is one a second implementation can get wrong unnoticed.
- The type check is the one part of validation the checks depend on, and it is deterministic. An integral number is both `integer` and `number`, as in JSON Schema, so `5.0` passes under `integer`.
- **Which value is reported.** A call with several unprojectable values is refused for one of them, and the reason names its path, byte for byte. The order of an object's members cannot decide: ECMAScript's `JSON.parse` moves keys that look like array indexes (`"1"`) ahead of the others, so an implementation would need its own parser to keep the text's order. Keys are taken in code point order instead, which every language can sort, with care in ECMAScript, whose default sort compares UTF-16 code units.

## Requests the authorizer refuses to read

- **Duplicate member names.** RFC 8259 leaves an object with two members of the same name to the parser, and parsers differ: Python's `json` and `JSON.parse` keep the last, others keep the first or refuse. An authorizer that reads one value and a server that reads the other would authorize one call and run another, the tool's name included. Refusing the body is the only rule that leaves no second reading; it binds whoever parses the bytes, since a parsed value has lost the duplicate.
- **Lone surrogates.** The JSON grammar allows `"\ud800"`, and both `json.loads` and `JSON.parse` return a string holding it, but it is not Unicode text: Biscuit strings (Rust's `String`) cannot hold it, and implementations would fail in different places, or replace it with U+FFFD and compare another value. The authorizer refuses the request, and the compiler refuses such a parameter (the parameter rule).
- **Nesting depth** (added in 0.2, found by property tests). Every reader of a JSON value recurses or keeps a stack, and stops somewhere: Python's `json` near 1000 levels, the reference's own walks near 330, serde_json at 128, some parsers never. Without a limit in the profile, the same body reads in one implementation and fails in another, and the failure is an exception of each implementation's own (a stack overflow, a 500) rather than a refusal. One limit, `MAX_DEPTH` = 64, applies to request bodies and to schema reading: far above real tools (arguments typed by Pydantic or zod models nest a few levels; free-form JSON documents passed as arguments a few tens at most), and far below where common readers break. Schemas are not refused for their depth: nodes below the limit are kept without children, so the arguments there are untyped and no constraint compiles on them.
- **`arguments: null`.** MCP sends an object or nothing. Reading `null` as the empty object would be a guess that another implementation need not make; refusing it is the rule both can follow.

## Numbers, dates and the ranges they are projected in

- **Integers within ±(2^53 − 1).** JavaScript, and many JSON parsers elsewhere, read every JSON number as an IEEE 754 double, which is exact for integers up to 2^53. Beyond, two implementations would project different integers from the same text. Refusing them (`out_of_range`) is the only rule both can follow. Scaled numbers stay within the signed 64-bit range of Biscuit integers; at six decimals that is about ±9.2 × 10^12, well inside the exact range of a double, so reading the text as a double loses nothing that the projection keeps.
- **Integral numbers by value.** `5.0` is projected as the integer 5 when the node has no `number`, whatever its text: a language that reads JSON numbers as doubles cannot tell `5.0` from `5`.
- **Beyond binary64.** `1e400` is valid JSON that parsers read as infinite (or refuse). It is `out_of_range` on any node, checked before the type check: an infinite value is not integral, so under `integer` it would otherwise be a `wrong_type` that names the wrong cause.
- **Six decimals, never rounded.** Biscuit has no fractional numbers. A value with more decimals is refused (`too_precise`) rather than rounded, since rounding could pass a bound the value does not meet.
- **Dates from 1970 to 9999.** Biscuit dates count whole seconds from 1970-01-01T00:00:00Z, unsigned; earlier dates have no representation, and years after 9999 have no RFC 3339 form. Fractions of a second are truncated for arguments, as Biscuit does, but refused in constraint values and bounds (`sub_second_date_time`): truncating a bound would loosen it, and an `equals` on a truncated value would pass a call later in the same second.
- **Strict RFC 3339.** Date-time parsers accept many variants of ISO 8601 (no offset, a space for `T`, an offset without its colon, offset minutes past 59). Each variant one implementation accepts and another refuses is a call allowed by one and refused by the other, so the profile accepts the RFC 3339 grammar only.

## Compiled text: the parameter rule

Biscuit renders strings without escaping them, and the profile reads blocks back from that text (see "Reading blocks back"). The compiler therefore refuses, in every string it writes, the characters that would make the text ambiguous: `"` (it would end the literal), `\` (a reader could take it for an escape), and the mandatory line breaks of Unicode's line breaking algorithm (UAX #14, classes BK, CR, LF and NL), since a text editor, a log viewer or a reader splitting lines with its language's own rules may break a statement at any of them. Other characters, `;`, tabs and non-ASCII included, are written as they are: the statement grammar handles them, and refusing them would refuse legitimate values.

## The schema hash

- **What it covers.** The summary holds only what the compiler reads: paths, type sets and `format`. Editing a description, `enum` or bounds keeps tokens valid; a change in what a bound means (an `integer` becoming a `number`, whose values are scaled) retires them.
- **Entry order.** Entries are sorted by the canonical JSON of their path, compared by code points. Python and JavaScript sort strings differently (code points against UTF-16 code units) for characters beyond U+FFFF, so the order is stated rather than inherited from a language; `normalization/hash_order_code_points` holds a name where the two orders differ. The serialization itself is RFC 8785's; for the summary, whose object keys are ASCII, it is also what `JSON.stringify` and Python's `json.dumps` with sorted keys and no spaces give.
- **16 bytes.** The hash is compared, not used as a key: 128 bits leave no practical collision. 8 bytes were considered in 0.5, when bindings were found to be the largest part of a compressed grant: they would have taken a further 8% off it, but a collision would then cost about 2^32 work to whoever controls the schemas. That is the server, which can already ignore the arguments, but through a gateway it can be a compromised upstream, which could make a token's checks read an argument in other units.
- **A byte array.** Since 0.5 the hash is a Biscuit byte array, not a string of hex digits: the same 16 bytes, and the same comparison, in half the encoded size. Random bytes are what DEFLATE cannot shrink, and a hex digit costs it more than the 4 bits it carries; as bytes, the hashes of the 74-tool AgentDojo grant cost 9% less compressed, 1% plain. The projection version changed with it (2), since an authorizer stating the hash as a string would never match a block's bytes: it denies on the projection check instead, with the reason that names it.

## Binding checks

Until 0.4 each policy had its own binding, `check if mcp:server($s), mcp:tool($t), ($s != S || $t != T) or mcp:schema(S, T, H)`, and a caveat block had a tool allow-list besides. On the 74-tool AgentDojo grant the bindings were 43% of the compressed token, and their hashes alone 27%.

- **One check per block, without guards.** `check if mcp:schema(S1, T1, H1) or mcp:schema(S2, T2, H2) or ...` passes exactly when the called tool is one of the block's tools with the schema it was compiled against, since the authorizer states `mcp:schema` for the called tool only. The guard is not needed: an alternative of another tool cannot match. The same check denies the tools the block does not name, which was the allow-list's job, so the allow-list is gone; in a grant block, a tool without a policy has no right either. Measured on the AgentDojo grant: 30% smaller plain, 18% compressed, with the hashes as bytes; 15% plain on grids that repeat one small tool. Evaluating it is one fact lookup per alternative, and at most one alternative matches: in the overhead benchmark, authorization got 7 to 11% faster on grants of many tools or blocks, and stayed the same elsewhere.
- **Readers keep both answers.** A failed binding check that names the called tool (with another hash) is a schema change, which the holder is told so that it gets a new token; one that does not name it is a tool the block removed, which stays unknown. The texts of refusals and listings did not change: the removed tool's reason (for an authorizer that does not ask the listing question) is the allow-list's, listing the block's tools, and a tool without a right is still refused as not granted.
- **Considered.** A set of `[server, tool, hash]` arrays tested with `.contains` (biscuit-python 0.4.0 refuses arrays inside a set literal); a hash of all the block's tools at once (one schema change would retire every tool of the block, and the authorizer would need every schema at each call).

## Blocks

- **No empty blocks.** A caveat block without policies would allow no tool, and a grant block without policies would grant none: both are almost certainly mistakes, refused as `empty_block`.
- **No merging.** A policy given twice compiles twice. Merging policies would need rules for combining constraints (two bounds, two sets) that every implementation would have to reproduce; writing each policy as it is keeps the text a direct function of the input.
- **Sets in the rendered text.** Biscuit renders the strings of a set in the order of the token's symbol table, not by value: its default symbols first, then the strings already in the token, then the new ones. The text of a caveat block thus depends on the token it is appended to, and the vectors fix that token (an empty authority block). Readers accept set items in any order.
- **One kind of value per set.** The JSON form refuses `values` holding more than one kind (strings, numbers, booleans). A Biscuit set holds terms of one type ("set elements must have the same type"), so `one_of` with `["x", 1]` on a `["string", "integer"]` argument would pass the schema checks and then fail to build. Python sets also merge `true` with `1` and `false` with `0`, silently dropping a value.
- **Bounds on one type.** `at_most`, `at_least` and `between` need an argument typed `integer` and / or `number` only, and `date_range` a date-time string. On `["string", "integer"]`, a bound compiles but a string can only deny, with an evaluation error whose reason says nothing about the bound; refusing the policy tells its author instead.
- **Integer costs.** The cost model is stated in hundredths of a microsecond, so that the sum of a block is exact in every language: summed as floating-point microseconds, two patterns can add up to just above the budget when their exact sum is the budget (`compilation/cost_at_budget`).

## Absence and URLs without a scheme

Both were added in 0.3, found by checking that the grants of prompt injection benchmarks (AgentDojo, AgentDyn) compile and accept the tasks' own calls.

- **A constraint for absence.** A grant written from a task names the arguments the task sets; an optional argument it never sets stayed free. On AgentDojo's banking suite, `update_scheduled_transaction` takes an optional `recipient`, which injections use to redirect a standing order while the task only changes its amount. Arrays had `max_items: 0`; scalars had nothing. `absent` passes `null` because a nullable argument with a `null` default is how most tool frameworks write "optional" (`str | None = None`), and models send that `null` for "unchanged": refusing it would refuse calls that do what the grant allows. It applies to any declared argument, typed or not, since absence needs no type, and it has no `required`, which would contradict it. It is not offered by the argument list: a planner or a person names the arguments to keep unset from the task, not from the schema.
- **Two conditions, own variables.** A leaf other than `null` and a container are the two ways an argument can be present; `!=` across types is defined in Biscuit 3.3, so `$absent != null` raises no evaluation error on a string or a number. The variables `$absent` and `$absent_kind` keep the conditions from reading as `max_items` or `forbid` (section 8.3).
- **URLs without a scheme.** Tools that fetch pages, and models that call them, often write `www.example.com/page`; the reference solutions of AgentDojo's Slack suite and AgentDyn's dailylife suite do in about half their tasks, and `url_host_in` refused every such call. The string is ambiguous to parsers: RFC 3986 and WHATWG read it as a relative reference, resolved against a base URL, and `example.com:8080` as a URL of the scheme `example.com`. It means a URL on the named host only to a tool that adds a scheme first, so the form is accepted only when the policy says which scheme the tool adds, and never by default. The rest of the grammar is unchanged: what follows the host is what follows it in a URL with a scheme, so the host is still the first thing in the string and no user info can precede it.
- **The default scheme first.** A pattern says that the scheme may be left out, not which one the tool adds. Rather than a second fact or a marker in the pattern, the compiler writes the default scheme first among the schemes, and readers take the first one: the pattern alone reads back exactly, and the order of the schemes, which never changed a decision, now carries the default.

## Compressed tokens

Added in 0.4. A token travels in `Authorization: Bearer` on every MCP request, and common servers and proxies accept 8190 bytes per header line by default (Apache, gunicorn; nginx 8 KB). Over it, the proxy answers 400 or 431 before the authorizer reads the token: fail closed, but without a reason the client can act on. A plain token passes the limit beyond about 12 tools of two constraints, 35 constraints in one block, or 9 blocks; each constraint compiles to a check of about 157 bytes, most of it the same guard and listing alternative repeated.

- **Compression, not another carrier.** MCP authorization puts the token in the `Authorization` header of every HTTP request, the event stream's GET and the session's DELETE included, which have no body; off-the-shelf clients send nothing else, and the 401 and `WWW-Authenticate` discovery assume the header. A body parameter would lift the limit only for clients written for Leastward, and bodies are logged and forwarded more often. Another header meets the same per-line limit, and splitting a token across several meets the total limits (16 to 32 KB) for a factor of 2 to 4. Compressed, a grant of one tool shrinks from about 1300 header characters to about 450, and a grant of real tool schemas (AgentDojo's 74 tools, one or two constraints each) from about 30 KB to 5.8 KB: the limit moves from about 20 such tools to about 100. Grants that repeat one tool compress far better (256 copies to about 7 KB), but real grants differ in names, schema hashes and values.
- **A fixed dictionary.** Most of a small token is the shape of compiled checks, which DEFLATE alone cannot find repeated in so few bytes; a dictionary holding those shapes halves it again (a 958-byte token: 614 bytes without the dictionary, 295 with). It depends on the compiler only, so every implementation ships the same file; the dictionary gains much less on large grants (about 8% on the AgentDojo one), and a dictionary built from a server's own tool schemas would gain more there (20 to 30% on the grants measured), but needs both ends to agree on the schemas. The serialized blocks were preferred to a whole token as its content: a whole token compresses tokens under 1% better, but holds random keys and signatures, so it cannot be built again to check it.
- **A readable prefix.** `leastward-deflate-2.` costs 20 characters and says in a log what the text is; `.` keeps it apart from every plain token, so plain Biscuit tokens (from biscuit-cli, or written by hand) keep working without a flag.
- **The cap, without a refusal class of its own.** A small stream can expand a thousand times; 1 MiB is three times the largest token of the benchmarks (307 KB). A token past it is not one a client should be told how to fix, so it is a token that does not decode.
- **Compressed bytes are never compared.** The level only sets how hard a compressor looks for matches, and zlib versions differ in what they find: the vectors pin what a stream decompresses to.
- **Dictionary 2 (0.5).** A dictionary is kept while the compiler's blocks change only a little, since another one is another version that every reader must ship. The binding check of 0.5 replaced a statement that dictionary 1 held almost whole, and a one-tool token compressed 18% worse against it (296 B to 348 B), while the large grants it was built for gained as planned. Averaged over the benchmark's tokens, a fresh dictionary was only 6% better, under the 10% at which a new version was to be cut; the small tokens, which most calls carry, decided it. Against dictionary 2 the one-tool token is 278 B. Version 1 was dropped rather than kept for reading: no token of compiler 2, the only ones it suits, is accepted any more.
- **The compiled form stays.** A smaller compiled form (each guard written once per tool, as rules) was considered: it halves a plain token, but gains nothing once compressed (from 2% smaller to 32% larger).

## Budgets

Added in 0.7. A per-call bound (`at_most`) does not stop an agent from splitting a transfer into payments under it; a budget limits the sum over calls.

- **The limit in the token, the total in a ledger.** A token cannot change once signed, and Biscuit is stateless: what is left of a budget is state, kept by the authorizer. Copying a token copies its limits, never "what remains". Keeping the limits in the ledger too was considered: the ledger would become a policy store, every budget registered at issuance, and a holder could no longer narrow a budget offline.
- **No check reads a total.** A check comparing `$spent + $amount` with a limit would need the block's ledger key in its text. A block's revocation id is its signature, which exists only once the block is signed, so the block cannot name it; a key of another kind (a random id) written in the block lets a holder append a block with the same key and an entry of its own, and the earlier check then passes on either total, the holder's low one included. The declaration is a fact the core reads per block, keyed on the block's id, and the ledger alone decides: all of Datalog's decision is kept, except the budgets.
- **A presence check, so that a budget is never ignored.** An authorizer that keeps no ledger, or predates budgets, sees a declaration it does not read; the presence check, which only `lw:ledger(true)` passes, makes it refuse the tool instead. An optional `total_at_most` in the `reject` form of other optional constraints would have passed at such an authorizer, matching no total. A listing passes it, so an exhausted tool stays listed: what is left is not known offline.
- **Declarations read from the authorizer's facts** (0.7.7). Biscuit renders strings unescaped, so a string of a holder's block can read as another statement in the text; a declaration read from the text could be forged. Until 0.7.7 the core decoded each block's facts from the token's bytes, rebuilding Biscuit's symbol tables, a second reader of the wire format next to the library's. The facts of the authorization are Biscuit's own reading: every declaration counts, written in any block, a third-party block, or derived by a rule, as any of them only tightens. They carry no block, so a declaration states the one it counts against; a block stating another block's index can only tighten too, since the smallest limit per key wins and a declaration binds only the tokens that carry it. A fact of another number of terms denies every call of the token: a query of five terms would not see it, and a mistyped declaration dropped silently would be a budget ignored. Rejected: the totals stated by the authorizer as facts and checked in Datalog (the authorizer cannot tell which blocks declare a budget, so every call would spend into one counter per block and per numeric argument, and a denied call would need a refund); budgets in the authority block only (holders could no longer narrow budgets offline).
- **Entries expire with the grant** (0.7.7). Checks are not facts, so an entry's expiry cannot come from the authorization's facts, and a date read from a holder's text can be forged earlier, deleting the entry while a token still spends against it. The authority block's expiry bounds the life of every token of the family; read as the latest expiry line of its text, a forged line can only keep an entry longer. A grant without expiry gives entries without one: the deployment keeps them, or sets a retention after which the budgets of such tokens start again.
- **Keys per block.** A key of the block a declaration names makes every rule of delegation follow: copies share every count, a narrowed token spends against its parent's budgets, a holder's budget counts from its block on and never extends an inherited one, and siblings share a budget exactly when they share its block. One key per root, every holder's budget a lower ceiling on the root's count (as in TokenCrumb, a Biscuit MCP proxy), cannot give a sub-agent "50 from now", only lower the ceiling of the whole family.
- **Low-s keys** (0.7.8). An ECDSA signature `(r, s)` also verifies as `(r, n − s)`, and P-256 and P-384 signers do not pick one form, so the holder of a token can write the other form of its last block's signature: a valid copy with another revocation id, whose budgets would count against other keys. Taking the low-s form in the key gives both copies one key. The ids in audit events stay Biscuit's, one per block: a revocation list holds those. Biscuit's own list of alternate ids (biscuit-rust 7) was not used for the key: it lists them after the blocks' ids, only for ECDSA blocks, without saying which block each belongs to.
- **Spent before the call, never refunded.** A crash between spending and running costs budget, the safe direction; reservations with timeouts would need every store to implement them, for little gain. A client that retries after a timeout spends twice.
- **Integers.** Amounts and limits are the projection's integers (millionths for numbers), so every store adds plain integers (`INCRBY`, `bigint`), and a limit is converted exactly as a bound is: budgets bring no rounding.
- **Per ledger.** A budget holds across the authorizers that share its ledger. The issuer binds a token to one endpoint (its audience check), so the authorizers that accept a token are that endpoint's replicas and workers, which share a ledger; a gateway in front of a server that authorizes its own calls counts in series, each enforcing the whole limit.

## Limits: a cost model, not a clock

Biscuit compiles a regular expression each time `.matches()` evaluates it, so the time of an authorization grows with the patterns of the token's blocks and the items they are applied to. The authorizer's time limit (section 7.5) bounds it, but a time limit depends on the host and its load: the same token would pass on one machine and fail on another, which no vector can pin. The compiler therefore bounds an estimate instead, computed from the patterns' lengths and the item bounds, with parameters measured on Python and biscuit-rust; a block is accepted or refused the same way everywhere. The time limit stays, as a deployment's safety net, outside conformance.

The number of Datalog steps (0.7.8, section 7.5) is a count too, so it refuses the same tokens on every host; biscuit-rust 7 adds it with a default of 1,000, which a call on a grant of 64 tools exceeds, so the reference sets it at 100,000, about 2.4 times the steps of a block at the pattern cost bound (41,129), the costliest compiled shape measured on the overhead benchmark's cases. Value constraints on one tool take steps in the square of their number, each check scanning every argument fact: 256 `equals` take about 35,000 steps, 1,024 about 533,000. A step costs from 26 to 570 ns on the shapes where steps dominate, and the step limit stops comparisons of value constraints at about 3 ms of work; but one step can be a pattern compiled and run over a whole value, so steps do not bound pattern checks: the cost of a call does (below). It stays a deployment setting: the compiler bounds the cost of patterns, not the steps of a block.

**Blocks a compiler writes** (0.7.9). Biscuit reads its limits between steps, and one step of a hand-written check can be long: a pattern of seven bytes takes about 100 ms to compile, and a check of many matches runs them in one evaluation. Rules, joins and patterns written by hand have no cost the profile could state as a count, so verification accepts only blocks that read back as compiler output (section 7.1, step 5), whose cost section 5.6 bounds. The reading is the one of section 8, without the schemas. It replaces the reserved-predicate step: an authority block of recognised statements states no fact only the authorizer states. Considered: refusing only what is known to be costly (rules, long expressions, patterns outside the grammars), which leaves the shapes nobody has listed yet; and bounds inside Biscuit (steps weighted by their work, patterns compiled once per authorization), which need upstream changes. Accepted cost: on the reference machine, 20 to 40 µs per statement and 150 to 250 µs per pattern check at each verification (a grant of 74 AgentDojo tools: about 3.5 ms more), and holders attenuate with a compiler only.

**The cost of a call** (0.7.9). The compiler bounds each block's patterns with the item bounds of its arrays, but a call may send more items than the bound, and each check runs on every item before `max_items` refuses the call; values may be long. The work then grows with what the caller sends, which only the time limit stopped: 2000 items under one email check took 84 to 117 ms on the reference machine, and Biscuit counts a pattern's compilation and its run as one step. Pricing the call with the compiler's model before any authorizer runs refuses the same calls on every host, in microseconds. The bound holds two blocks at `MAX_PATTERN_COST`, a grant and one caveat block at their item bounds, and a tenth more for the bytes of their values: at twice `MAX_PATTERN_COST` exactly, such a call with short values priced at 20.02 to 20.11 ms and was refused, though each block compiled. The input term, 20 ns per byte, is above the measured time of every pattern (1.5 to 15 ns per byte), so a value of 1 MiB under one check is refused for about 3 ms of work. Considered: metering patterns inside Biscuit, which needs upstream changes.

**Time is not a refusal** (0.7.9). A time limit stops on a busy host what passes on an idle one. Answered as a refusal at 20 ms, it denied 43 to 70 % of the calls at the pattern cost bound when one busy thread ran next to them. The counts above now bound the work; the time limit is a safety net at 200 ms, about ten times the cost bound, and a stop there is a transient server error the client may retry.

**Size, symbols and rules** (0.7.9). Every authorization loads the whole token, and biscuit-rust interns a token's symbols in time quadratic in their number when it builds an authorizer. 131 072 bytes hold a grant of 256 tools; 4096 symbols are about twice those of a grant of 2048 tools. Rules run at every query, verification included, and the compiler writes none.

The length of an expression is bounded the same way, by a count (0.7.4, section 7.5): without it, an expression a holder appends could be as long as the token, and every request with the token would pay for its length. The compiler writes at most 23 operations; 128 leaves room for a hand-written list of alternatives, 26 comparisons joined by `||`. The count includes the bodies of closures, as Biscuit's own limit on expressions does: Biscuit puts the right side of a lazy `||` in a closure, so a chain of them holds few operations at its top level.

## The audience as a token error

A token bound to another endpoint used to fail its audience check at every listing and call: the tool list was empty and every call an unknown tool, so a client had no sign that it needed a new token. MCP authorization answers a token issued for another audience as an invalid token (HTTP 401), which is what makes a client get a new one; the schema binding had an exception in the listing for the same reason. A failed check of exactly the audience shape is therefore a token error, found at verification as expiry is. With `mcp:resource(U)` among the facts, such a check fails only when it names another endpoint. A holder who appends an audience check of their own only gets their own token refused.

## Texts for the agent

Refusal reasons and listing descriptions are read by models, which act on them; two implementations that word them differently would teach the same model different things. The texts are therefore normative, byte for byte, as the vectors pin them. Where a text depends on a value, the profile writes it from the value, not from Python's rendering of it:

- **numbers by value**, positionally: `2` for a JSON `2.0`, `0.00001` for `1e-05`. A language reading JSON numbers as doubles cannot tell `2.0` from `2`, and the thresholds at which languages switch to an exponent differ;
- **values in a fixed order**: booleans, numbers in numeric order, strings by code point, date-times in time order. Python's former order (type name, then `repr`) put 10 before 9 and depended on Python's quoting of strings;
- **quoted strings escape every non-ASCII character**, so a value cannot carry text that looks like something else (a right-to-left override, a line separator) into the reason.

## Authority modes

- **The issuer mode** is how Leastward started: an issuer signs a grant block for each user and server, compiled against the tools' schemas. It needs the issuer to read those schemas, hence catalog tokens: they grant no call, so an issuer that can read every server's tools still cannot call one, and they never leave the issuer.
- **Audience by default.** MCP authorization asks resource servers to accept only tokens issued for them. The grant block already names its server in `right` facts, but server names are the deployment's labels; the audience check binds the token to the endpoint's canonical URI, which client and server agree on.
- **No fact of the authorizer in the grant** (0.7.6). The facts of the authority block are visible to the checks of every block, so a grant stating a fact the authorizer states (`mcp:tool`, `mcp:listing(true)`, `mcp:arg`, `time`, `mcp:resource`, `lw:ledger(true)`…) passes the checks that holders append to narrow it, silently: the narrowed token is as wide as its grant. The issuer is trusted to grant, not to undo a holder's narrowing, so verification refuses such a grant, as it refused `lw:ledger` alone since 0.7.
- **Read from the rendered text.** Biscuit's documented API has no structured view of one block: a query sees the authority block together with the authorizer, which states most of these facts itself, and the protobuf form is Biscuit's internals. Biscuit prints each statement on a line of its own, checks after `check` or `reject`, so a line starting with one of these predicates is a fact or a rule head; a search anywhere in the text would refuse every budgeted grant, which holds `check if lw:ledger(true)`. A string holding a line break can add such a line only to the block its writer signs, so it can only get the writer's own token refused, and compiled strings hold no line break. Printing the authority block is paid at every verification: on the largest grants measured, 74 and 256 tools, about a seventh of its time (`benchmarks/overhead`).
- **The JWT-bound mode** lets an operator keep the authorization server it has: rights come from the JWT's scopes, and the Biscuit only subtracts. It is written at the level of its design in version 0.1, so that the rest of the profile (reserved predicates, the authorizer's facts, the `mode` of audit events) is shaped for it, and is not part of conformance until it is implemented and has vectors.
- **An authority block that grants nothing.** In the JWT-bound mode the agent signs the authority block itself. Biscuit's authorizer policies read the authority block, so a `right` fact written there would grant a tool the JWT does not. Refusing every reserved fact and every rule in that block, rather than relying on the policies, keeps the allow policy the same in both modes.
- **Binding by `jti` and `cnf`.** `lw:bound_jwt` ties the Biscuit to one JWT, and the `cnf` key ties both to the agent: a JWT without its Biscuit is refused, and a Biscuit cannot be moved to another JWT. Sub-agents get the pair, never the key, since the key could sign a new Biscuit without their blocks.

## Audit events

- **Revocation ids as the key.** Biscuit gives every block a revocation id, and appending a block keeps the earlier ones, so the ids of an attenuated token start with those of its parent. Events written by different programs (the issuer, a harness, a gateway) join into one delegation chain on them, with no identifier of Leastward's own to issue and keep unique. For the same reason `block_appended` carries the child's ids and the index of the new block, not the parent's list as well: two lists that could disagree would need a rule for when they do.
- **Arguments hashed, not copied.** Arguments carry the data the agent works on (messages, addresses, file contents); an audit log that copied them would hold it too, with the log's retention and readers. The hash still answers whether two calls, or a call and a known request, had the same arguments. It is plain SHA-256, not keyed: a key would have to be shared by every emitter for hashes to compare across them, which makes it a secret with no owner. The cost is stated in the text: arguments with few possible values can be guessed. Operators who need the arguments opt in per server.
- **RFC 8785 for the hash.** The hash must be the same in every language for the same call. RFC 8785 fixes member order (by UTF-16 code units, the order ECMAScript sorts strings in) and number text (ECMAScript's), the two places where serializers differ. A number beyond binary64 has no RFC 8785 form; such a call is always refused, so a `null` hash marks it rather than a hash some implementations could not compute.
- **The reason as told, and each check on its own.** `reason` records what the agent was told, which is the fact an audit asks about (why did the agent change its call?), and it is the only record for denials without a failed check. The text is cut at 300 characters and repeated messages are merged, so each failed check also carries its own message, uncut: the complete answer to why the call was denied.
- **Failed checks of unknown tools.** A tool a caveat block removed is answered to the agent as an unknown tool, so that the holder does not learn it exists (section 7.4). The operator does not need that protection: the event keeps the failed checks of the listing question, which say which block removed the tool.
- **Catalog tokens are issuances.** They never reach an agent, but they reach the gateway or a server, whose `listing_served` events name their revocation ids; an issuance event for them keeps every id in the log explained.
- **No event without a token.** An MCP client's first request carries no token, to learn where to get one; logging it as a rejection would fill the log with the normal flow.
- **Invalid requests are recorded.** A request refused as invalid (section 4.6) reaches no decision, so neither `call_decided` nor `token_rejected` fits it. But its token is verified first, so its sender is known, and the refusals that section 4.6 adds are those an attacker uses to make two parsers disagree: an audit trail that left them out would miss the probes it exists to catch. They get their own kind, `request_rejected`, without anything of the body, which may be what the attack is made of. A request on another protocol revision is a client's version, not a probe, and is left out.
- **Delivery left to deployments.** Where events go (a log, a queue, a collector) and what happens when they cannot be delivered are deployment choices with no effect on what two implementations decide; the profile fixes what an event says, and that it is emitted before the call runs or the token leaves, so that a deployment that must refuse unaudited requests can.

## The JSON form

- **Unknown members refused.** A policy is a restriction: a misspelt member (`"constriants"`, or `"maximum"` where the form says `max`) that was ignored would drop a restriction and still produce a valid token. Refusing every member the form does not define makes the mistake visible when the policy is written.
- **Bounds as decimal strings.** A bound such as `0.1` has no exact binary64 value, and a language reading JSON numbers as doubles cannot tell `0.1` from its nearest double. A decimal string keeps the exact value, which the compiler scales by 10^6 without rounding. Values (`value`, `values`) stay JSON numbers: a decimal string there would be a string value, refused on a number argument.
- **One written form.** Policies are written back in audit events and in what a reader reports, and compared as JSON values across implementations. Every member is written, defaults included, so that a reader of an event need not know the defaults, and values follow the order refusals and listings already use, since a set has no order of its own and Biscuit renders sets in symbol-table order.
- **The argument list is informative.** It is advice for people and planners: which constraints make sense for an argument, which to propose first. Its name heuristics are English words chosen by hand, and two implementations offering different advice decide nothing differently. What it is derived from, the argument summary, is normative.
