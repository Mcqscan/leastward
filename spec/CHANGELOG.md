# Changelog of the AgentDiet profile

Changes to the profile ([`profile.md`](profile.md)) and its conformance vectors ([`vectors/`](vectors/)), one section per version, newest first. Every change to a vector or a normative rule makes a new version (section 1.3 of the profile); corrections that change no rule are listed under the version they were made in, as "Editorial". Changes to the reference implementation are in the repository's own changelog.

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
