# Changelog of the AgentDiet profile

Changes to the profile ([`profile.md`](profile.md)) and its conformance vectors ([`vectors/`](vectors/)), one section per version, newest first. Every change to a vector or a normative rule makes a new version (section 1.3 of the profile); corrections that change no rule are listed under the version they were made in, as "Editorial". Changes to the reference implementation are in the repository's own changelog.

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
