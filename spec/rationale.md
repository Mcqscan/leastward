# AgentDiet profile: rationale

Why the profile is written the way it is: the evaluations behind its choices, with what was measured and how to measure it again. Not normative; the profile text says what an implementation must do. Written for version 0.1 of the profile, against biscuit-python 0.4.0, biscuit-rust 6.0.0 and biscuit-cli 0.6.0.

## Schema reading: what public tool schemas look like

Question: is the normalisation the profile specifies (local `$ref` inlined when its siblings are annotations only, an `anyOf` / `oneOf` with one typed branch besides `{"type": "null"}` branches merged into its parent, a one-branch `allOf` likewise, every other keyword ignored) enough to type the arguments of tools in use? And do the keywords it deliberately ignores as typing sources (`prefixItems` and tuple `items`, `patternProperties`, `const`, `enum`) matter in practice?

Answer: **yes, and they do not.** The rule set stays as specified, with no addition in version 0.

### Method

`python/agentdiet/scripts/survey_schemas.py`, run on 2026-11-13. The official MCP registry (`registry.modelcontextprotocol.io`) lists servers but not their tools, so the script takes the latest version of every server with a `streamable-http` remote that needs no URL variable and no header (the registry held about 63,000 entries, all versions counted, 43,000 of them with a remote), shuffles them with a fixed seed, and asks each, without credentials, for `initialize` then `tools/list`, until 400 servers have returned at least one tool. It then counts keywords per tool and per server, and the argument nodes (every path the compiler can target: through `properties`, `additionalProperties` and `items`) that have a `type` before and after normalisation.

Rerun: `uv run python python/agentdiet/scripts/survey_schemas.py fetch --output schemas.jsonl --target 400`, then `... analyze schemas.jsonl`. The dump of tools is not kept in the repository (third-party data); a rerun gets a different sample as servers come and go.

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

## Compiled blocks: generated checks, not data facts with fixed rules

Question: should a compiled block carry one data fact per constraint plus a fixed rule text per constraint kind, the same text in every block and every language, instead of one generated check per constraint? The idea is that the security logic becomes one Datalog text reviewed once, that each implementation only writes facts, and that reading a block back becomes reading facts rather than matching check text.

Answer for version 0: **no**. The compiler keeps one generated check per constraint, with the shapes the profile gives. The evaluation follows.

### What was tested

`python/agentdiet/scripts/thin_compiler_spike.py` (rerun: `uv run python python/agentdiet/scripts/thin_compiler_spike.py` from the repository root; needs `biscuit` on `PATH`). Two constraint kinds, `AtMost` on a `number` and `EmailInDomain` on a `string`, each required and optional, in two fixed-text designs, run through biscuit-cli with a 20 ms limit, then measured with biscuit-python against the current compiler.

Biscuit has no negation, and a required constraint means "for every required argument of this tool, an argument is present", which a fixed rule cannot say over today's facts. Hence two designs:

- **A, no change to the projection.** Each constraint fact carries an id; fixed rules derive `ad:holds(id)` when the call is for another tool, is a listing, or satisfies the constraint; each required constraint adds `check if ad:holds(id)`, the one per-constraint statement, with one integer.
- **B, one fact added to the projection.** The authorizer emits `mcp:arg_paths([...])`, the paths present in the call (an array: Biscuit sets cannot hold arrays). Every statement but the facts is fixed text:

  ```
  check if mcp:server($s), mcp:tool($t), ad:tool($s, $t);
  reject if ad:required($s, $t, $p), mcp:server($s), mcp:tool($t), mcp:arg_paths($q), !$q.contains($p);
  reject if ad:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), mcp:arg($p, $v), !($v <= $m);
  reject if ad:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), mcp:arg_container($p, $k);
  reject if ad:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), mcp:arg($p, $v), !$v.matches($r);
  reject if ad:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), mcp:arg_container($p, $k);
  ```

  A listing has no `mcp:arg_paths`, so no `reject if` fires for it, which replaces the `or mcp:listing(true)` alternative of the generated checks.

### Results

**Same decisions as the generated checks.** Both designs give the current compiler's outcome in every case run: an allowed call, a bound exceeded, an address in another domain, a required argument absent, an explicit `null` (an evaluation error, so a deny), a container where a scalar is expected, a listing, a tool outside the block's allow-list, an optional argument absent or out of bounds. The pattern of `EmailInDomain` works as a fact term (`$v.matches($r)` with `$r` bound by the fact). The other kinds look expressible in design B as well (sets as fact terms for `OneOf` and `AllItemsIn`, dates for `DateRange`, the index path of `MaxItems` computed at compile time, the extra conditions of `NamePrefix` as fixed text); they were not run.

**The scope rule holds.** A block's rules see the authority block, the authorizer and the block itself, so a later block cannot change what an earlier block reads. A second block that forges `mcp:arg_paths` for an absent argument, adds a looser `ad:at_most` fact and a rule deriving one, or adds `mcp:listing(true)` to a call leaves the first block's decision unchanged (deny in each case).

**But the authority block is read by every later block.** Its facts are visible to all blocks, so:

- In design B, constraints written by the issuer in the authority block are evaluated again by the fixed rules of each appended block (the case "constraints in block 0" fails in block 0 and in block 1). Harmless for the decision, but the cost of the authority's patterns is multiplied by the number of blocks, which the cost model would have to count.
- In design A, a fact derived in the authority block satisfies a later block's `check if ad:holds(id)` when the ids coincide: with the same id in both blocks, a call to an address outside the later block's domain is **allowed**. Ids must be unique across the token's blocks, a correctness rule every implementation would have to get right and that no Biscuit mechanism enforces.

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

Answer for version 0: **from the text the Biscuit library renders** (`block_source(index)` in biscuit-python, `getBlockSource(index)` in biscuit-wasm), split into statements and matched against the compiled shapes by the grammar the profile gives. No change to the Biscuit libraries is asked for, and the token's binary format is not decoded by AgentDiet.

### Options considered

1. **A structured block API in the Biscuit libraries**, a read-only accessor returning a block's facts, rules and checks as objects. It does not exist: biscuit-rust 6.0.0 keeps its block accessor crate-private (`Biscuit::block`) and exposes `print_block_source()` only, `Authorizer::dump()` merges the checks of all blocks without their index, and the bindings pass through what the crate offers. It would need a change in biscuit-rust first, then in each binding, and their releases. Not asked: the profile would depend on an upstream design discussion and release schedule it does not control, for a need (describing a token) the text already meets for compiled blocks. There may also be a reason the libraries do not offer it, though none is stated: facts of appended blocks are untrusted by design (a holder writes what they like there), and Biscuit's scoping keeps them from granting anything; an accessor to "the facts of block N" invites decisions made outside that scoping, which authorizer queries, the documented access, respect.
2. **Decoding the token's binary format** (the protobuf messages the Biscuit specification defines) in AgentDiet, after the library has verified the signature. The format is specified, so this needs no upstream change, but it sits below the libraries' public API: each implementation would rebuild the symbol tables (default symbols, symbols added per block, the separate tables of third-party blocks), decode terms and the stack-based expressions back into readable form, and follow format versions. Two implementations of that, in Python and TypeScript, are a larger and more error-prone surface than a text grammar, and a second reader of the wire format next to the library's own. Not taken.
3. **Parsing the rendered text.** Taken. What makes it exact for compiled blocks:
   - the compiler refuses `"`, line breaks and `\` in string parameters, so every string in a compiled statement is `"` followed by characters other than `"` up to the next `"`, and every statement is one line ending in `;`;
   - the grammar is the profile's own, not Biscuit's parser: the rendered text of the typed string constraints contains patterns with `\.`, which Biscuit renders unescaped and its parser rejects (see the side finding above);
   - the vectors pin the rendered text of every compiled block byte for byte, and the Python tests compare `block_source` against them, so a rendering change in a Biscuit release is caught before it is adopted;
   - a statement that matches no compiled shape (a block written by hand, or a crafted one) is shown as "other checks", never read as a constraint, and nothing read back is used to allow a call.

Cost accepted: each implementation carries the statement grammar and the shape matcher, and a change in Biscuit's rendering means a profile update (new vectors, a profile version), not a silent change in behaviour.
