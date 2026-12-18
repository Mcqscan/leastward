# Changelog of the Leastward profile

Changes to the profile ([`profile.md`](profile.md)) and its conformance vectors ([`vectors/`](vectors/)), one section per version, newest first. Every change to a vector or a normative rule makes a new version (section 1.3 of the profile); corrections that change no rule are listed under the version they were made in, as "Editorial". Changes to the reference implementation are in the repository's own changelog.

## 0.7.10 (in progress)

Verification bounds the number of blocks of a token, before any signature is verified. No compiled text, compiler, projection or compressed form changes; every issued token is accepted.

- **Blocks** (sections 7.1, 7.5, 10.2, 10.8): an authorizer MUST limit the number of blocks of a token, the authority block included, and read it before it verifies any signature; a token past the limit is a token error of class `too_costly`, with its text of section 7.1, and its `token_rejected` event has no `token` member. Biscuit verifies one signature per block, and any holder of a token can append blocks with keys of their choice: a token at `MAX_TOKEN_BYTES` held 771 blocks signed with P-384 keys and took 0.6 s to verify on the reference machine, from any token a trusted issuer signed, an expired one too. The limit is a deployment setting; the reference's is `DEFAULT_MAX_TOKEN_BLOCKS` = 32.
- `emitter.profile` of audit events is `"0.7.10"`.
- **Vectors**: 793 cases (`verification` 70, `audit` 53, the others unchanged); `vectors/VERSION` 0.7.10. New input `max_blocks` (section 1.4). Added: `verification/blocks_at_limit`, `verification/blocks_past_limit`, `verification/blocks_past_limit_unknown_key` (the count read before the signature), `audit/rejected_too_many_blocks`. The 50 earlier `audit` cases that expect an event change with `emitter.profile`.

## 0.7.9 (in progress)

Tokens are bounded before any authorizer is built on them: in size, in symbols, without rules, and made of compiler output only; calls are priced against the token's pattern checks; the time limit is a transient error, no longer a refusal. No compiled text, compiler, projection or compressed form changes; every compiled token is accepted.

- **Size** (sections 6.7, 7.1, 7.5): `MAX_TOKEN_BYTES` drops from 1 048 576 to 131 072 bytes and applies to both forms: a plain token past it is a token error of class `malformed_or_untrusted`, as a compressed one that inflates past it. Every authorization loads the whole token.
- **Rules** (sections 7.1, 7.5, 7.6): a token holding a rule in any block is `too_costly` at verification. Biscuit runs a token's rules at every query, verification included, and the compiler writes none. Budget declarations are no longer derived by rules.
- **Symbols** (sections 7.1, 7.5): a token holding more than `MAX_TOKEN_SYMBOLS` = 4096 symbols over its blocks is `too_costly` at verification: biscuit-rust interns them in quadratic time when it builds an authorizer.
- **Recognized blocks** (sections 6.2, 7.1, 10.8): verification refuses a token with a block that is not compiler output: every statement must read back as a compiled check or budget declaration (section 8.3, without the schemas), or, in the authority block, as a fact an issuer writes (`lw:compiler`, `user`, `right`, `catalog`, `catalog_index`); a block whose symbols hold `"` or a line break never reads back. New rejection class `unrecognized_lw_block`, text `token block N was not written by a Leastward compiler; get a new token`. It replaces the reserved-predicate step and its class `reserved_predicate`: an authority block of recognised statements states no fact only the authorizer states. Authorization stays defined on any token.
- **Cost of a call** (sections 5.6, 7.3, 7.5, 8.4, 10.8): before any authorizer is built, a call is priced with the compiler's pattern model and the values it sends, plus `INPUT_BYTE_COST` = 2 per byte of each value a pattern check reads, against `MAX_AUTHORIZATION_COST` = 2 100 000 (two blocks at `MAX_PATTERN_COST`, and a tenth more for the values' bytes). Past it, the call is denied with the new cause `cost` and the text `the call is too large for the token's checks; send fewer items per call`. The compiler's item bounds do not bound a call: a check runs on every item the call sends before `max_items` refuses it.
- **Run limits** (sections 7.5, 8.4, 10.8): a stop at the step limit (or another limit that does not depend on the host) is answered by where it happens: in the listing question or a query of the authority block, the token is `too_costly`; in the call only, the call is denied with cause `cost` and the cost text. A stop at the time limit is no longer a refusal: a transient server error with the text `the server is too busy to authorize this call; try again later`, cause `limit` in the call's audit event. The reference's time limit goes from 20 ms to 200 ms, a safety net for hosts whose CPU quota pauses the process; the step limit and the cost of a call bound the work.
- `emitter.profile` of audit events is `"0.7.9"`.
- **Vectors**: 789 cases (`verification` 67, `refusal` 69, `audit` 52, `budget` 36, the others unchanged); `vectors/VERSION` 0.7.9. Added: `verification/rule_appended`, `verification/expired_and_rule_appended`, `verification/symbols_at_cap`, `verification/symbols_past_cap`, `verification/plain_past_cap`, `verification/hand_written_check_appended`, `verification/pattern_outside_grammars`, `verification/quote_in_grant_string`, `verification/pattern_bomb_appended`, `verification/join_bomb_appended` (twenty pattern matches in one check, a three-way join over 100 facts: refused before they run), `refusal/call_past_cost_bound`, `refusal/call_past_item_bound`, `refusal/call_within_item_bound` (355 items under one email check, 21, 20), `audit/call_past_cost_bound`. Removed: `budget/rule_declaration`. The `*_fact_in_grant` cases, `verification/line_break_in_grant_string`, `verification/ledger_fact_appended`, `verification/appended_outdated_compiler`, `verification/expiry_other_shape`, `verification/audience_other_shape` and `verification/expression_at_cap` expect `unrecognized_lw_block`; `verification/ledger_rule_in_grant` and `verification/listing_rule_in_grant` expect `too_costly`, `verification/compressed_past_cap` a stream one byte past the new cap. The 49 earlier `audit` cases that expect an event change with `emitter.profile`.

## 0.7.8 (2026-12-11)

The reference moves to biscuit-rust 7.0.0, which renders blocks as 6.0.0 does. Budget keys no longer depend on which form of an ECDSA signature a token carries. No compiled text, compiler, projection or compressed form changes.

- **Budget keys of ECDSA-signed blocks** (section 7.6): the revocation id in a key is taken in its low-s form when the block is signed with a P-256 or P-384 key. An ECDSA signature `(r, s)` also verifies as `(r, n − s)`, so the holder of a token could write the other form of its last block's signature and spend the budgets of that block a second time, against other keys: at most twice each limit. Ed25519 signatures, which the issuer writes, have one form; their keys do not change.
- **Revocation ids of audit events** (section 10.2): one per block. biscuit-rust 7 lists, after them, the other form of each ECDSA block signature; events leave those out.
- **Step limit** (section 7.5): the reference stops an authorization after 100,000 Datalog steps (`AUTHORIZER_MAX_STEPS`), a limit biscuit-rust 7 adds with a default of 1,000, which a call on a grant of 64 tools exceeds. Like the time limit, a deployment setting; an authorization it stops is denied with the text of section 8.4.
- **Expression length** (sections 7.1, 7.5): unchanged; the reference counts operations with biscuit-rust 7's deserialization limit instead of its own reading of the token's binary form.
- `emitter.profile` of audit events is `"0.7.8"`.
- **Vectors**: 776 cases (`budget` 37, `audit` 51, the others unchanged); `vectors/VERSION` 0.7.8. Added: `budget/ecdsa_signed_block`, `budget/ecdsa_signature_flipped` (a token whose block 2 is signed with a P-256 key, and its copy with that signature in its other form: both have one key), `audit/call_ecdsa_signed_block`. The 48 earlier `audit` cases that expect an event change with `emitter.profile`.

## 0.7.7 (2026-12-11)

Budget declarations state their block and are read from the authorization's facts, not from the token's bytes; ledger entries expire with the grant. The compiled text of budgets changes (a declaration has five terms); the compiler version stays 3, since no token is in circulation. No projection or compressed form changes.

- **Declarations** (sections 2.2, 5.4): `lw:budget(I, S, T, PATH, MAX)`, `I` the index of the declaring block, 0 in a grant block. A caveat block is compiled for the index it will have; a compiler not given it refuses a caveat block declaring a budget, code `block_index` (section 5.7), after every other refusal.
- **Reading declarations** (section 7.6): every `lw:budget` fact of the authorization that allowed the call counts, written in any block, a third-party block, or derived by a rule; no longer only the facts written in a block. A fact of another number of terms denies every call of the token, with the reason `token: a budget of the tool Q this server cannot read`; so does a declaration of the call whose `I` names no block of the token. A limit below 0 is unreadable. An entry is keyed by the revocation id of the block `I` names; declarations naming one block and path are one entry, of the smallest limit. Entries are ordered by `I`, then by key: within a block, `"calls"` before argument paths, no longer in the order written.
- **Expiry of entries** (section 7.6): the authority block's, the latest expiry line of its rendered text; no longer the earliest expiry of the blocks up to the declaring one. A grant without expiry gives entries without one, kept or deleted after a retention the deployment sets.
- **Reading back** (sections 8.3, 8.4): a declaration is recognised only in the block whose index it states; a refusal of an exhausted budget names that block.
- `emitter.profile` of audit events is `"0.7.7"`.
- **Vectors**: 773 cases (`decompilation` 54, `budget` 35, `rejection` 135, the others unchanged); `vectors/VERSION` 0.7.7. Added: `budget/one_block_order`, `budget/grant_without_expiry_holder_expiry`, `budget/negative_limit`, `budget/index_past_block_count`, `budget/string_index`, `budget/four_terms`, `budget/six_terms`, `budget/rule_declaration`, `budget/looser_limit_for_earlier_block`, `budget/tighter_limit_for_earlier_block`, `decompilation/budget_of_its_block`, `decompilation/budget_of_another_block`, `decompilation/budget_four_terms`, `rejection/budget_without_block_index`. Every case holding a declaration changes with its text (`compilation`, `decompilation`, `authorization`, `listing`, `verification`, `budget`, `audit`); `budget/chain`, `budget/holder_exhausted` and `budget/first_exhausted_in_chain_order` expect the holder's entry to expire with the grant. The 48 `audit` cases that expect an event change with `emitter.profile`. Inputs: `block_index` (section 1.4).

## 0.7.6 (2026-12-11)

Every fact the authorizer states is refused in the authority block, not only `lw:ledger`. No compiled text, compiler, projection or compressed form changes; no compiled grant states one.

- **Reserved predicates** (sections 2.2, 7.1 step 5, 10.8): an authority block stating, as a fact or a rule's head, a fact of the first table of section 2.2 (`mcp:server`, `mcp:tool`, `time`, `mcp:projection`, `mcp:schema`, `mcp:resource`, `mcp:arg`, `mcp:arg_container`, `mcp:listing`, `lw:ledger`) is a token error at verification, class `reserved_predicate`, text `token grant states P, which only a server may; get a new token`, `P` the predicate. Each of them, visible to the checks of every block, passes checks that holders append; only `lw:ledger` was refused. The text for `lw:ledger` is unchanged.
- **Read from the rendered text** (section 7.1 step 5): the authority block is read line by line from its rendered text, no longer as written in the token; a line that, leading spaces left aside, starts with `mcp:`, `time(` or `lw:ledger(` states one. Checks, such as `check if lw:ledger(true)` of a budgeted grant, start with `check` or `reject` and do not count. A string holding a line break can add a matching line; the token is then refused.
- `emitter.profile` of audit events is `"0.7.6"`.
- **Vectors**: 759 cases (`verification` 57, the others unchanged); `vectors/VERSION` 0.7.6. Added: `verification/server_fact_in_grant`, `verification/tool_fact_in_grant`, `verification/time_fact_in_grant`, `verification/projection_fact_in_grant`, `verification/schema_fact_in_grant`, `verification/resource_fact_in_grant`, `verification/arg_fact_in_grant`, `verification/arg_container_fact_in_grant`, `verification/listing_fact_in_grant`, `verification/listing_rule_in_grant`, `verification/line_break_in_grant_string`, `verification/budgeted_grant`. The 48 `audit` cases that expect an event change with `emitter.profile`.

## 0.7.5 (2026-12-11)

A vector for a schema hash the reference got wrong, found by fuzzing. No rule, compiled text, compiler, projection or compressed form changes.

- **Skipped names** (section 3.6): the name of a property whose schema is not an object is not in the summary, so it is not hashed, even when it holds a lone surrogate, which has no canonical form. Section 3.6 says so; the reference refused to hash such a schema.
- `emitter.profile` of audit events is `"0.7.5"`.
- **Vectors**: 747 cases (`normalization` 60, the others unchanged); `vectors/VERSION` 0.7.5. Added: `normalization/hash_kept_by_skipped_surrogate_name`. The 48 `audit` cases that expect an event change with `emitter.profile`.

## 0.7.4 (2026-12-10)

A bound on the length of a token's expressions. No compiled text, compiler, projection or compressed form changes; no compiled block comes near the bound.

- **Expression length** (sections 7.1, 7.5, 10.8): a token holding an expression, in a check or a rule of any block, of more than `MAX_EXPRESSION_OPS` = 128 operations is a token error at verification, class `too_costly`, text `the token's checks are too costly to evaluate; the token cannot be used`, before any of its checks is evaluated. A closure, such as the right side of a lazy `&&` or `||`, counts one plus the operations of its body. The compiler writes at most 23; the expressions a holder writes by hand were unbounded. The steps of verification after the signature are numbered one more (expiry and audience 3, compiler version 4, reserved predicates 5).
- `emitter.profile` of audit events is `"0.7.4"`.
- **Vectors**: 746 cases (`verification` 45, the others unchanged); `vectors/VERSION` 0.7.4. Added: `verification/expression_at_cap`, `verification/expression_past_cap`, `verification/expired_and_expression_past_cap`. The 48 `audit` cases that expect an event change with `emitter.profile`.

## 0.7.3 (2026-12-04)

A reader rule for dates Biscuit cannot hold, found by the property tests. No compiled text, compiler, projection or compressed form changes. Version 0.7.2 is held by another change, not yet published.

- **Dates out of range, read back** (section 8.2): a date literal whose instant is before 1970-01-01T00:00:00Z or in a UTC year after 9999 (section 2.5) is no literal, as a date naming no instant is, and a check holding one is unrecognised. Biscuit renders no such date, but a reader is given text: `$v == 0001-01-01T00:00:00Z` was read as an `equals` whose value no Biscuit date, and no JSON form, holds.
- `emitter.profile` of audit events is `"0.7.3"`.
- **Vectors**: 743 cases (`decompilation` 51, the others unchanged); `vectors/VERSION` 0.7.3. Added: `decompilation/date_literal_before_1970`, `decompilation/date_literal_after_year_9999`. The 48 `audit` cases that expect an event change with `emitter.profile`.

## 0.7.1 (2026-12-02)

The profile is renamed: the Leastward profile, formerly the AgentDiet profile. The names it reserves change with it; no rule changes otherwise. The compiler (3), the projection (2) and the compressed form (2) keep their versions.

- **Reserved prefix** (section 2.2): `lw:` instead of `ad:`, for every predicate of the profile: `lw:compiler`, `lw:at_most`, `lw:at_most_req`, `lw:holds`, `lw:matches`, `lw:matches_req`, `lw:tool`, `lw:target`, `lw:required`, `lw:bound_jwt`, `lw:budget`, `lw:ledger`. The refusal text of an authority block stating `lw:ledger` names it.
- **Compressed form** (section 6.7): the prefix `leastward-deflate-2.` instead of `agentdiet-deflate-2.`; the dictionary `compression/dictionary_2.bin` holds `lw:compiler` (its SHA-256 changes, its size does not).
- `emitter.profile` of audit events is `"0.7.1"`.
- **Vectors**: 741 cases, none added or removed; `vectors/VERSION` 0.7.1. Every token is signed again with the test key, whose seed text names the profile; the budget keys hold the new revocation ids.

## 0.7 (2026-11-27)

Budgets: a token can limit a tool across calls, not only per call. The limit is in the token, signed and narrowed like any constraint; the running total is kept by the authorizer, in a budget ledger. The compiled text of blocks without budgets, the compiler (3), the projection (2) and the compressed form (2) do not change: an authorizer of 0.6.2 refuses the calls of a budgeted tool, as one without a ledger does.

- **Budget constraints** (sections 5.4, 11.2): `total_at_most(path, max, required)`, the sum of a numeric argument over calls, on a path of object keys only (`budget_path`); `max_calls(max)`, a count of calls, without a path. Each compiles to a declaration, the fact `ad:budget(S, T, PATH, MAX)` (`PATH` the string `"calls"` for `max_calls`), and the first budget of a policy to a presence check, `check if ... or ad:ledger(true) or mcp:listing(true)`; a required `total_at_most` also requires its argument. Two budgets of one block on the same tool and path are refused (`duplicate_budget`). Caveat blocks may now hold facts: their declarations, first (sections 6.1, 6.2).
- **The ledger fact** (sections 2.2, 7.3): `ad:ledger(true)`, stated by an authorizer that keeps a budget ledger only. Without it, a budgeted call is refused by the presence check, never let through. An authority block stating `ad:ledger`, as a fact or a rule's head, is a token error at verification, of the new class `reserved_predicate` (sections 7.1, 10.8). The `ad:compiler` version of section 2.2 is corrected to 3.
- **The budget step** (section 7.6): after the authorization allows a call, the declarations of the called tool, read block by block as written in the token, give its entries in chain order: a key (the canonical JSON of the declaring block's revocation id, server, tool and path), the call's amount (projected units; 0 when absent; a negative amount refused, cause `budget`; `null` refused as an evaluation error), the limit, and an expiry (the earliest of the blocks up to the declaring one). The ledger adds every amount or none; a refusal names the first exhausted budget in chain order. What follows for delegation (a narrowed token spends against its parent's budgets, a holder's limit never extends an inherited one, a budget counts from its block on, siblings share a budget block or not), and that a budget holds per ledger.
- **Readers** (chapter 8): the shapes `ledger` (the presence check) and `required_argument`; declarations read back as their budget (`budget`, `total_at_most` not required). Listings read appended blocks whose facts are declarations, show `total_at_most` as `minimum` 0 and `maximum`, and describe `max_calls` as a line of the tool. The refusal texts of a missing ledger, an exhausted budget, a negative amount, an unreadable declaration and an unavailable ledger.
- **Audit** (section 10.6): the causes `budget` and `ledger_unavailable`; `call_decided` carries the decision after the budgets are spent.
- `emitter.profile` of audit events is `"0.7"`.
- **Vectors**: 741 cases (`compilation` 72, `rejection` 134, `decompilation` 49, `authorization` 144, `listing` 29, `verification` 42, `audit` 50, `budget` 25, a new family; the others unchanged); `vectors/VERSION` 0.7. The 44 `audit` cases of 0.6.2 that expect an event change with `emitter.profile`.
- **Editorial**: section 1 no longer lists budgets outside the profile; the note on the compression dictionary says it holds the constraint types of 0.5. The argument list of section 11.4 (informative) offers `total_at_most` on numbers, and says that `max_calls` is offered with the tool, not on an argument.

## 0.6.2 (2026-11-27)

Two cases the rules decided but no vector pinned, where the reference implementation decided them otherwise; both found by the property tests. No compiled text, compiler, projection or compressed form changes.

- **Names holding lone surrogates** (section 4.6): two member names are the same when their UTF-16 code units are, lone surrogates included. `"\ud800"` and `"\udbff"` are two names, so a body holding both is refused for its surrogates (`surrogate`), not as a duplicate (`duplicate_name`); a reader replacing lone surrogates with U+FFFD before comparing names read them alike. Both were refused, for another reason.
- **Values beyond binary64, read back** (section 8.3): a value read back at a number path that is not integral is the binary64 nearest to it, as its JSON form holds it (section 11.3), and the round trip compiles that value. A check `$v == 9223372036854775807` at a number path (9223372036854.775807 in real units, which binary64 cannot hold) compiles back to `9223372036854775000`: it is unrecognised, where it was read as `equals` 9223372036854.775807, a constraint no JSON form or model holds.
- `emitter.profile` of audit events is `"0.6.2"`.
- **Vectors**: 680 cases (`decompilation` 43, `audit` 46, the others unchanged); `vectors/VERSION` 0.6.2. Added: `audit/request_surrogate_distinct_names`, `decompilation/number_value_beyond_binary64`, `decompilation/number_value_beyond_binary64_without_schema`. The 43 `audit` cases that expect an event change with `emitter.profile`.

## 0.6.1 (2026-11-25)

A bound on the size of a normalised schema. No compiled text, compiler, projection or compressed form changes; the hash of every schema within the new budget, every schema of the vectors included, is unchanged.

- **Size budget** (section 3.1): a reference is expanded only when its target's size, the number of JSON values it holds, is at most what is left of `MAX_REF_EXPANSION_SIZE` = 100000 values per schema; each expansion spends its target's size, besides one of the 1000 expansions of `MAX_REF_EXPANSION_COUNT`. A target too large for what is left keeps its `$ref`, and a smaller one met later is still expanded. Within the count budget alone, a 200 KB schema whose definition of 6000 values was referenced a thousand times normalised to two million nodes, and took seconds and gigabytes to hash at every read; a normalised schema now holds at most 100000 values more than the schema.
- `emitter.profile` of audit events is `"0.6.1"`.
- **Vectors**: 677 cases (`normalization` 59, the others unchanged); `vectors/VERSION` 0.6.1. Added: `normalization/ref_expansion_size_budget`. The 43 `audit` cases that expect an event change with `emitter.profile`.
- **Editorial**: `forbid` compares strings exactly, without case folding, trimming or Unicode normalisation, and is no way to limit a free-text argument (section 5.4). The rationale's preamble says which of its measurements were made on the Rust core.

## 0.6 (2026-11-25)

Readers state what they guarantee, and read a holder's check as a constraint only when a compiler would write it. No compiled text, compiler, projection or compressed form changes.

- **Reader guarantees** (chapter 8): a reader never fails on any text; a reading changes no decision; the reading of compiled checks is exact, that of a holder's checks best effort, values always quoted.
- **Round trip** (section 8.3): with the tool's schema, a check is read as a constraint only when compiling that constraint for that tool and schema writes the same statement, sets compared as sets; otherwise it is unrecognised. A holder's check matching a shape at a node of another type (the shape of `email_in_domain` on a string, at an array of strings, which never fires) was described in listings as a limit the token does not enforce. Blocks compiled against another schema of the tool are read without the round trip.
- **Literals and paths** (sections 8.2, 8.3): a date naming no instant is no literal; a set read back is of one kind (strings and dates, integers, or booleans); every `PATH` read back, that of `required_array` included, follows the path rules of a constraint. Each case leaves the check unrecognised. A date among strings keeps its kind and is written after them (section 11.3).
- `emitter.profile` of audit events is `"0.6"`.
- **Vectors**: 676 cases (`decompilation` 41, `listing` 27, `refusal` 66, the others unchanged); `vectors/VERSION` 0.6. Added: `decompilation/mixed_kind_set`, `invalid_date_literal`, `invalid_date_in_set`, `required_array_boolean_step`, `required_array_negative_index`, `date_and_string_set`, `shape_on_another_type`, `shape_on_another_type_without_schema`, `listing/invalid_date_literal`, `refusal/one_of_date_and_string`. Changed: `refusal/all_items_in_object_item`, a hand-written `all_items_in` on untyped items, which no compiler writes: refused with the check's text. Every `audit` case changes with `emitter.profile`.
- **Editorial**: the vectors are generated by the reference implementation's Rust core on biscuit-rust 6.0.0, through its Python binding, instead of biscuit-python 0.4.0 on the same biscuit-rust; the text they compare is the same (sections 1.3 and 6.6; the rationale's preamble).

## 0.5.2 (2026-11-24)

A case the rules of 0.5.1 decided but no vector pinned, where the reference implementation decided it otherwise. No compiled text, compiler, projection or compressed form changes.

- **Limit and evaluation error texts** (section 8.4): the fixed reasons of a call stopped at a limit or on a value a check cannot compare are given when the evaluation stopped so, read from the kind of the error, never from a text in its message. A reader searching the message refused a call as stopped at a limit, or on an evaluation error, when a failed check of a holder's block held that text in a string; it is a failed check, refused with its own reason, of cause `checks`.
- `emitter.profile` of audit events is `"0.5.2"`.
- **Vectors**: 666 cases (`refusal` 65, `audit` 45, the others unchanged); `vectors/VERSION` 0.5.2. Added: `refusal/limit_text_in_check`, `refusal/type_error_text_in_check`, `audit/limit_text_in_check`. Every `audit` case changes with `emitter.profile`.

## 0.5.1 (2026-11-24)

Cases the rules of 0.5 decided but no vector pinned, found by reading the profile against the reference implementation, where it decided them otherwise; and one rule changed to match the vectors' reading. No compiled text, compiler, projection or compressed form changes.

- **Long decimal bounds** (section 5.3): a bound is never rounded before it is scaled, whatever its number of digits. A reader computing in a decimal context of 28 digits (Python's default) rounded `0.99999999999999999999999999999` to `1`, so `max` compiled to `1000000` and allowed `1`; it is `unprojectable_value`.
- **Fractions past the microsecond** (section 5.3): a date-time bound or value with a non-zero digit anywhere in its fraction is `sub_second_date_time`. A reader keeping six digits of the fraction read `12:00:00.0000001Z` as whole seconds. A fraction of zeros, of any length, is whole seconds.
- **Forged failed checks** (sections 8.4, 10.6): Biscuit renders string literals unescaped, so a literal in a holder's check can read as more failed checks in the text that lists them, an expired authorizer check among them. Those are not failed checks: the call is refused with the reason of the check holding the literal, not as an expired token.
- **U+007F** (section 8.6): quoted values escape DEL as `\u007f`, with the characters below U+0020. The text said to keep it literal; the reference implementation escaped it.
- **Member order** (section 3.1): a vector where the expansion budget runs out inside the second member of `properties` in schema order, so that a reader sorting the members gets another hash.
- **Patch versions** (section 1.3): a patch version pins cases with vectors and corrects rules where text and vectors disagree, and changes no other version.
- `emitter.profile` of audit events is `"0.5.1"`.
- **Vectors**: 663 cases (`normalization` 58, `compilation` 66, `rejection` 125, `refusal` 63, `audit` 44, the others unchanged); `vectors/VERSION` 0.5.1. Added: `normalization/ref_expansion_budget_member_order`, `compilation/date_time_zero_long_fraction`, `rejection/bound_beyond_28_digits`, `rejection/bound_long_too_precise`, `rejection/sub_second_beyond_microsecond`, `refusal/value_with_del`, `refusal/forged_failed_check`, `audit/forged_failed_check`. Changed: `verification/compressed_past_cap`, which still held a stream of version 1 and was refused at the version, not at the cap, is a stream of version 2; the note of `verification/compressed_other_dictionary` names dictionary 2. Every `audit` case changes with `emitter.profile`.

## 0.5 (2026-11-19)

Smaller tokens: each block binds its tools to their schemas in one check, with the schema hashes as byte arrays. A grant of real tool schemas (AgentDojo's 74 tools) is 30% smaller plain and 18% compressed; every token of the overhead benchmark is 11 to 31% smaller plain, and all but one 2 to 19% smaller compressed (a one-tool grant of real schemas: 4% larger).

- **Binding check** (sections 6.1 to 6.4): every block has one binding check after its projection check, `check if mcp:schema(S1, T1, H1) or mcp:schema(S2, T2, H2) or ...`, one alternative per policy in policy order, instead of one guarded binding per policy. It also denies the tools the block does not name: the tool allow-list of caveat blocks is removed. Compiler 3: `ad:compiler(3)`, and `MIN_COMPILER_VERSION` 3 (section 7.1, 7.3).
- **Schema hash as a byte array** (sections 2.2, 3.6, 4.1): the 16 bytes of the hash are a Biscuit byte array (`hex:` and 32 lower-case digits in the rendering), in blocks and in the authorizer's `mcp:schema` fact. Projection 2: `mcp:projection(2)`, and every block checks `$v >= 2`.
- **Readers** (sections 7.4, 8.2, 8.3, 8.4, 10.6): the literal grammar has byte arrays; the recognised shape `schema_binding` is the binding check, read as its (server, tool, hash) alternatives; `tool_allow` is removed. A failed binding check naming the called tool is a schema change (`schema_changed` at the listing question, the same reason as before); one not naming it is a removed tool, unknown at the listing question, and gives the reason `only the tools Q are allowed` (the allow-list's) when the tool is granted, no message otherwise, so that a tool without a right is still refused as not granted. The texts of refusals and listings do not change; the audit `type` of such a failed check is `schema_binding`.
- **Compressed form 2** (sections 1.3, 6.7): `agentdiet-deflate-2.`, dictionary `compression/dictionary_2.bin` (13 445 bytes, SHA-256 `21e98f98…9b1d10`), built from the blocks of compiler 3: against dictionary 1, the new blocks of a small token compressed 13 to 18% worse. Version 1 is no longer defined.
- `emitter.profile` of audit events is `"0.5"`.
- **Vectors**: 655 cases (`decompilation` 33, the others unchanged in number); `vectors/VERSION` 0.5. Every compiled block changes. Renamed: `authorization/caveat_tool_allow_list` and `caveat_tool_allow_list_listing` to `caveat_removes_tool` and `caveat_removes_tool_listing`, `refusal/tool_allow_list` and `tool_allow_list_unknown` to `removed_tool` and `removed_tool_unknown`, `decompilation/tool_allow_list_two_tools` to `schema_binding_two_tools`, `decompilation/tool_allow_with_condition` to `binding_with_condition`; removed: `decompilation/tool_allow_list`; added: `decompilation/schema_hash_as_string`, `decompilation/guarded_schema_binding`.

## 0.4 (2026-11-19)

A compressed text form of tokens, so that grants fit the usual 8190-byte header line far longer.

- **Compressed tokens** (sections 1.3, 1.4, 6.7, 7.1, 10.8): a token's text is plain (URL-safe base64, as before) or compressed: `agentdiet-deflate-1.` followed by the unpadded URL-safe base64 of a raw DEFLATE stream of the serialized token, compressed with a preset dictionary, the file `compression/dictionary_1.bin` (13 645 bytes, SHA-256 `1aa895a3…f843ec`), normative. Readers read both forms; a text that starts with the prefix but names an unknown version, is not unpadded base64, holds a stream that does not end or is followed by data, or decompresses past `MAX_TOKEN_BYTES` (1 MiB) is a token error of class `malformed_or_untrusted`. Producers should write the compressed form. The compression level is not normative. New version line: the compressed form, `1`.
- **Verification vectors** give the `class` of a token error, and its `reason` only where the profile states the text.
- `emitter.profile` of audit events is `"0.4"`.
- **Vectors**: 654 cases (`verification` 39, the others unchanged), with the new input `compressed_token`; `vectors/VERSION` 0.4. Every `audit` case changes with `emitter.profile`; every `verification` token error gains its `class`.

## 0.3 (2026-11-19)

Two constraints found by checking the grants of prompt injection benchmarks (AgentDojo, AgentDyn) against the tasks' own calls.

- **`absent`** (sections 5.4, 8.3, 8.5, 8.7, 11.2, 11.4): a new constraint type, `{path}`, on any argument the schema declares. The argument must not be sent; an explicit `null` passes. Compiles to `reject if ..., mcp:arg(PATH, $absent), $absent != null` and `reject if ..., mcp:arg_container(PATH, $absent_kind)`. Not offered by the argument list.
- **`default_scheme` of `url_host_in`** (sections 5.4, 5.5, 8.3, 8.7, 11.2, 11.3): optional, one of `schemes`. When set, a URL without a scheme (`host[:port]`, then the end or `/`, `?` or `#` and the rest) is also accepted, read as a URL of that scheme. The scheme part of the pattern becomes optional, and the default scheme is written first among the schemes, which is how a reader finds it. Absent, nothing changes: no compiled text of 0.2 differs.
- `emitter.profile` of audit events is `"0.3"`.
- **Vectors**: 646 cases (`compilation` 65, `authorization` 138, `rejection` 122, `decompilation` 32, `listing` 26, `refusal` 61, the others unchanged); `vectors/VERSION` 0.3. Every `audit` case changes with `emitter.profile`.

## 0.2 (2026-11-17)

Changes found by property-based tests of the reference implementation.

- **Nesting depth** (sections 3.1, 4.6, 10.9): `MAX_DEPTH` = 64. A request body nested deeper is an invalid request, and so are parsed `arguments` nested deeper than 62 levels; `request_rejected` gets the class `too_deep`. Schema reading keeps no node deeper than 64 levels (union branches count as a level): a node at the limit loses its children and its union. Readers used to fail at depths of their own (the reference near 330 levels).
- **Member order and the expansion budget** (sections 3.1, 3.6): the schema hash is kept by reordering properties only while the expansion budget is not spent; readers must keep the members of `properties` in schema order. Clarifies a contradiction of 0.1; no vector changes.
- `emitter.profile` of audit events is `"0.2"`.
- **Vectors**: 619 cases (`normalization` 57, `projection` 71, `audit` 43, the others unchanged); `vectors/VERSION` 0.2. Every `audit` case changes with `emitter.profile`.

## 0.1 (2026-11-17)

First version.

- **Scope**: authorization of MCP `tools/call` and `tools/list` with Biscuit tokens; four conformance roles (compiler, authorizer, reader, emitter), each with its vector families.
- **Vocabulary and projection**: the facts of a call, numbers scaled by 10^6 or kept as integers within ±(2^53 − 1), date-times as whole UTC seconds from 1970; a type check instead of schema validation; requests refused before projection (duplicate member names, lone surrogates, `arguments` that is not an object).
- **Schema reading**: an enumerated normalisation (local `$ref`, nullable unions, one-branch `allOf`), the argument summary and its 16-byte schema hash, which binds every compiled policy to the schema it was compiled against.
- **Constraints**: 15 constraint types with their parameter rules, the strict grammars of the typed strings, the compiled Datalog of each, and a deterministic cost model for patterns.
- **Blocks**: grant and caveat blocks, compiler version 2, projection version 1, the fixed shapes (projection, schema binding, tool allow-list, expiry, audience).
- **Authorization**: verification (expiry, audience, compiler version as token errors), reading the authority block, calls, listings, limits.
- **Reading back**: the statement grammar, recognised shapes, refusal reasons and listing descriptions, normative byte for byte.
- **Authority modes**: the issuer mode with catalog tokens; the JWT-bound mode specified at the level of its design, not part of conformance.
- **Audit events**: `token_issued`, `block_appended`, `listing_served`, `call_decided`, `token_rejected`, `request_rejected`; arguments hashed with SHA-256 over RFC 8785.
- **JSON form** of policies, and the form in which they are written back.
- **Vectors**: 613 cases in ten families (`normalization` 55, `projection` 68, `compilation` 62, `rejection` 118, `verification` 31, `authorization` 123, `decompilation` 31, `listing` 25, `refusal` 58, `audit` 42), generated with biscuit-python 0.4.0 on biscuit-rust 6.0.0, and a test key pair.
