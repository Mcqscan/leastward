# The Leastward profile

Version 0.7.7, 2026-12-11. Copyright 2026 MCQ SAS. Licensed under CC BY 4.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).

The conformance vectors of this version are in [`vectors/`](vectors/) (`vectors/VERSION`); changes between versions are in [`CHANGELOG.md`](CHANGELOG.md). The reasons behind the rules are in [`rationale.md`](rationale.md), which is not normative.

The profile says how an MCP (Model Context Protocol) `tools/call` is authorized with a Biscuit token: how a call becomes facts, how a tool's input schema is read, what each constraint compiles to, how a block is read back for refusals and listings, and which limits apply. Two different implementations (e.g., *Python* and *TypeScript*) that follow it accept and refuse the same calls with the same tokens, and explain their refusals in the same words.

## Contents

1. [Scope and conformance](#1-scope-and-conformance)
2. [Vocabulary](#2-vocabulary)
3. [Schema reading](#3-schema-reading)
4. [Projection of a call](#4-projection-of-a-call)
5. [Constraints](#5-constraints)
6. [Blocks](#6-blocks)
7. [Authorization](#7-authorization)
8. [Reading a block back](#8-reading-a-block-back)
9. [Authority modes](#9-authority-modes)
10. [Audit events](#10-audit-events)
11. [JSON form of policies and the argument list](#11-json-form-of-policies-and-the-argument-list)

## 1. Scope and conformance

The profile covers the two MCP methods that tool rights are about, `tools/call` and `tools/list`: the facts of a call (chapters 2 to 4), the constraints and the blocks they compile to (chapters 5 and 6), the authorization of calls and listings, and the budgets a call spends (chapter 7), the texts that describe a token to its holder (chapter 8), where a token's authority comes from (chapter 9), the audit events (chapter 10), and the JSON form of policies (chapter 11).

It does not cover:

- other MCP methods (resources, prompts), except that an authorizer forwarding them asks for one listed tool (section 7.4);
- how a client obtains a token (MCP authorization, OAuth flows, consent), and how a resource server decides which root keys it trusts and for which servers (section 7.1);
- revocation and rate limits;
- how a budget ledger stores its totals, beyond the rules of section 7.6;
- validation of arguments against the tool's schema beyond the type check of the projection (section 4.2), and anything about a tool's results;
- time limits of an authorization (section 7.5) and the delivery of audit events (section 10.10), which are deployment settings.

### 1.1 Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in all capitals, as shown here.

- Grammars are written in ABNF ([RFC 5234](https://www.rfc-editor.org/rfc/rfc5234)), with `%x` code points standing for Unicode scalar values where the text is Unicode. Quoted strings in a grammar are case-sensitive, as `%s"..."` of [RFC 7405](https://www.rfc-editor.org/rfc/rfc7405) is: a grammar admits both cases of a letter only where it lists both (`"T" / "t"`). Regular expressions that the compiler writes into blocks are quoted as data, in `code`; they are not grammars of this document.
- "Character" means a Unicode scalar value; lengths in characters count scalar values, not UTF-16 code units or bytes, unless the text says bytes.
- "Code point order" compares two strings scalar value by scalar value, a shorter string first when it is a prefix of the other.
- A **vector** is named `family/case`: the file `vectors/<family>/<case>.json`. A rule followed by vector names is pinned by those cases; an implementation that passes them shows the behaviour the rule describes.
- Datalog is written as the Biscuit library renders it (section 6.6). In templates, a name in capitals (`S`, `PATH`, `VALUE`) stands for a literal, written as section 6.6 says.
- JSON values are those of [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259). The order of an object's members is the order of the text the object was read from; where a rule depends on it, it says so.
- Sections marked informative, notes ("Note:") and examples are not normative; neither is [`rationale.md`](rationale.md). Everything else is.

### 1.2 Roles

An implementation conforms in one or more **roles**. It conforms in a role when it follows the rules of that role's chapters and gives the expected result of every vector of that role's families (section 1.4).

| Role | What it does | Chapters | Vector families |
| --- | --- | --- | --- |
| compiler | reads tool schemas and turns policies into grant and caveat blocks | 2, 3, 5, 6, 11 | `normalization`, `compilation` (`block_source`), `rejection` |
| authorizer | verifies tokens, projects calls, decides calls and listings, lists the budgets a call spends | 2, 3, 4, 6.7, 7, 9 | `normalization`, `projection`, `verification`, `authorization` (`decision`, `failed_checks`), `budget` (`entries`) |
| reader | describes a token to its holder: refusal reasons and listings | 8, 11 | `decompilation`, `compilation` (`recognized`), `authorization` (`reason`, `token_error`), `refusal`, `listing`, `budget` (`outcome`, `cause`, `reason`) |
| emitter | builds audit events | 10, 11 | `audit` |

An authorizer that answers a refused call with a reason, as section 8.4 says it does, is also a reader; one that records its decisions is also an emitter. An issuer is a compiler, and an emitter when it records issuances. A harness (a program that appends caveat blocks for agents) is a compiler, and an emitter when it records them.

The vectors show the rules; they do not replace them. A rule no vector pins (a SHOULD, a requirement on what a deployment configures) is still part of its role, and a result the vectors give for one input does not license another rule for inputs they do not cover.

### 1.3 Versions

| Version | Value | Where it is written | Changes when |
| --- | --- | --- | --- |
| Profile | `0.7.10` | this document, `vectors/VERSION`, `emitter.profile` of audit events (section 10.2) | a vector or a normative rule changes |
| Compiler | `3` | `lw:compiler(3)` in grant blocks (section 6.1) | the compiled text changes so that an authorizer or a reader of the previous version would decide or read a block differently |
| Projection | `2` | `mcp:projection(2)`, emitted by authorizers (section 2.2), and the projection check of every block (section 6.4) | the projection emits facts the previous version does not |
| Compressed form | `2` | the prefix of a compressed token, `leastward-deflate-2.` (section 6.7) | its dictionary changes |

Version 0.7.10 of the profile requires compiler 3 (`MIN_COMPILER_VERSION`, section 7.1) and projection 2, and reads compressed form 2 only. Blocks and authorizers use Biscuit's Datalog 3.3 (section 2.1), and blocks are compared in the rendering of biscuit-rust 7.0.0, the same as 6.0.0's (section 6.6). The vectors are generated by the reference implementation, the Rust core of the repository on biscuit-rust 7.0.0, through its Python binding (`python/leastward/scripts/generate_vectors.py`).

After 0.1, every change to a vector or to a normative rule gives a new profile version, recorded in [`CHANGELOG.md`](CHANGELOG.md). Corrections that change no rule (wording, notes, examples, the rationale) do not. While the major version is 0, a new minor version may refuse what the previous one accepted; an implementation states the profile version it conforms to. A patch version (0.5.1) pins with vectors cases the previous version's rules decided but no vector covered, and corrects a rule where its text and the vectors disagreed; it changes no other version of the table.

### 1.4 Vectors

The vectors are JSON files, `vectors/<family>/<case>.json`, each an object with `name` (the case's file name), `input`, `expected`, and `notes`, which says what the case shows and is not compared. `vectors/VERSION` holds the profile version. `vectors/keys.json` holds the Ed25519 test key pair that signs the vectors' tokens, raw bytes in hexadecimal; it is public, and an implementation MUST NOT trust it outside tests.

Members common to several families:

- `token`: a Biscuit token in plain form (section 6.7), URL-safe base64, signed with the test key, without root key id. Block keys are random, so a token is data: a runner reads it, never regenerates it.
- `compressed_token`: a text in compressed form (section 6.7), of `token` when the case has one, or one that must not decode. Compressors may write different streams for the same token: a runner compares what a stream decompresses to, never the text.
- `blocks`: the rendered text of each block of `token` (section 6.6). A runner compares it with its library's rendering, byte for byte, before anything else: a different rendering is a different profile.
- `time`: the time of the request, RFC 3339; `resource`: the canonical URI of the called endpoint (section 4.1).
- `schema`: a tool's `inputSchema`; `schemas`: a list of `server`, `tool`, `schema`.
- `server`, `tool`, `arguments`: the called server, tool and arguments.
- `ledger`: `true` when the authorizer keeps a budget ledger (section 7.6), and states `lw:ledger(true)`; absent or `false` otherwise.
- `spent`: the totals a ledger holds before the call, one per entry of the call in chain order (section 7.6), `0` for the entries past its end.
- `block_index`: the index of the block a check is read from (section 8.3), `0` when absent; in `compilation` and `rejection`, `null` compiles a caveat block without its index (section 5.4).
- `max_blocks`: the most blocks the resource server accepts in a token (section 7.5); when absent, any limit that the case's tokens do not pass.

What each family checks:

| Family | Operation | `expected` |
| --- | --- | --- |
| `normalization` | read `schema` (chapter 3); `edited_schema`, when present, too | `normalized`, `summary`, `schema_hash` when given (in lower-case hexadecimal); `edited_schema_hash` and `same_hash` for an edit |
| `projection` | project a call (chapter 4): `arguments`, or the raw text of a `tools/call` request in `request` (section 4.6) | `facts`, the rendered facts in any order; or `error`: `unprojectable` with `code` and `path` (section 4.5), or `invalid_request` |
| `compilation` | compile `policies` (chapter 11) into a grant or a caveat block (`block`), the caveat block for index 1, appended to a token whose authority block is empty | `block_source`, byte for byte; `recognized`, what each statement reads back as in its block (section 8.3), `null` for a fact or an unrecognised check |
| `rejection` | compile policies that are refused | `stage` (`policy`, `resource`, `compile`) and `class`, the code (section 5.7) |
| `verification` | `operation`: verify the token (section 7.1), `compressed_token` when the case has one, else `token`; or read its user or catalog access (section 7.2); the runner trusts the test key for every server, with catalog access | `outcome`, and for a token error its `class` (section 10.8) and, when the profile states the text, `reason`; `allowed`; or `user` |
| `authorization` | authorize a call, or a listing when `listing` is true (chapter 7), with `lw:ledger(true)` when `ledger` is true | `decision`; `failed_checks`, each `origin` (a block index or `authorizer`) and `check` (its text), in any order; for a denied call, `reason` (section 8.4) or `token_error` |
| `decompilation` | read a `check` back with `schemas`, in the block `block_index` (section 8.3), or split the blocks of a `token` (section 8.1) | `recognized`, or `statements` |
| `listing` | list `tools` for a token (sections 7.4 and 8.5) | `tools`, as listed |
| `refusal` | `operation`: decide a call as a resource server, or ask whether the token lists the tool (section 7.4) | `outcome` (`allowed`, `denied`, `token_error`, `listed`, `unknown_tool`) and `reason` |
| `budget` | decide a call as a resource server (section 7.4), with `ledger`, then spend its entries in a ledger at `spent` (section 7.6) | `outcome` (`allowed`, `denied`), `cause` and `reason` of a denial; for a call the authorization allowed, `entries`, each `block`, `key`, `amount`, `limit` and `expires_at` (RFC 3339, or `null`) |
| `audit` | `operation` (`issue`, `append`, `listing`, `call`, `verify`, `request`) by an `emitter` at `time` (chapter 10); a `call` with `ledger` and `spent` as in `budget` | `event`, compared as a JSON value, or `null` when none is emitted |

The reference runner, `python/leastward/tests/test_vectors.py` in the source repository, reads nothing but the vector files and the implementation's public interface; it is the model for runners in other languages.

## 2. Vocabulary

### 2.1 Terms

The facts of the profile use these Biscuit terms: strings, integers (signed 64-bit), dates (whole seconds since 1970-01-01T00:00:00Z, UTC), booleans, `null`, arrays, and sets. Bytes and maps are not used.

Blocks and authorizers use version 3.3 of Biscuit's Datalog: `null`, arrays, `reject if`, and `==` and `!=` between terms of different types are not in earlier versions. An authorizer MUST evaluate them as Biscuit 3.3 does.

### 2.2 Predicates

The authorizer adds these facts for a call or a listing (chapter 4, chapter 7):

| Fact | Meaning |
| --- | --- |
| `mcp:server(S)` | The name of the called MCP server, a string. |
| `mcp:tool(T)` | The name of the called tool, a string. |
| `time(D)` | The time of the request being authorized (a call, or a listing), a date in UTC, in whole seconds. |
| `mcp:projection(N)` | The projection version of the authorizer, an integer: `2` in this version. |
| `mcp:schema(S, T, H)` | The schema hash (section 3.6) of the called tool's current input schema, a byte array. |
| `mcp:resource(U)` | The canonical URI of the called endpoint ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), a string. |
| `mcp:arg(PATH, V)` | One per leaf of the call's arguments: its path (section 2.3) and its value (section 4.3). |
| `mcp:arg_container(PATH, K)` | One per object or array below the root of the arguments; `K` is `"object"` or `"array"`. |
| `mcp:listing(true)` | Present when filtering `tools/list`, where the authorizer asks whether the tool is allowed for some arguments, leaving the argument checks aside (section 7.4). Never on a `tools/call`. |
| `lw:ledger(true)` | Present when the authorizer keeps a budget ledger (section 7.6), on calls and listings alike. |

The compiler writes these facts, the first three in a grant block only (section 6.1), the last in any block (section 6.2):

| Fact | Meaning |
| --- | --- |
| `right(S, T)` | The token grants the tool `T` of the server `S`. |
| `user(U)` | The subject the token was issued to, a string. |
| `lw:compiler(N)` | The version of the compiler that wrote the block: `3` in this version. |
| `lw:budget(I, S, T, PATH, MAX)` | A budget on the tool `T` of the server `S` (section 5.4), counted against the block of index `I`, the block that declares it (0 for the authority block): `PATH` the argument's path, or the string `"calls"`; `MAX` its limit, an integer. |

The issuer mode (chapter 9) adds `catalog(S)` and `catalog_index(true)` to the authority block of catalog tokens; section 7.2 says how they are read.

The profile reserves the predicates whose names start with `mcp:` or `lw:`, and `time`, `right`, `user`, `catalog` and `catalog_index`: the authorizer's queries (section 7.2) and its allow policy read them, so another fact of one of them could grant or change authority. An authorizer MUST NOT add facts of reserved predicates other than its own facts of the first table (and, in the JWT-bound mode, the `right` and `user` facts of section 9.2), nor rules whose head is a reserved predicate, MUST NOT add `mcp:listing(true)` when it authorizes a call, and MUST NOT add `lw:ledger(true)` unless it keeps a budget ledger. A block SHOULD NOT state a fact of the first table, as a fact or a rule's head. The facts of the authority block are visible to the checks of every block, so stated there such a fact would pass the checks holders append (`mcp:tool` or `mcp:listing(true)` the constraint checks, `mcp:arg` a bound, `time` an expiry, `mcp:resource` an audience check, `lw:ledger(true)` the presence check of every budget at an authorizer that keeps no ledger), and verification rejects it (section 7.1); in an appended block it weakens only that block's own checks.

### 2.3 Paths

The path of an argument is an array of steps from the root of the call's arguments, which is an object: a string step is the key of an object member, an integer step is the index of an array item, from 0. The root has no path and no fact. For example, in `{"filter": {"limit": 5}, "to": ["a", "b"]}`, the leaves are at `["filter", "limit"]`, `["to", 0]` and `["to", 1]`.

Vectors:

- `projection/nested_object`
- `projection/array_items`

Integer steps are in [0, 2^53 − 1]. A step that is a string MUST satisfy the parameter rule (section 5.2) when the compiler writes it; the projection writes the keys of the arguments as they are.

The argument summary (section 3.5) uses two more kinds of step: `null` for any key that `additionalProperties` covers, and `0` for any index of `items`.

### 2.4 Numbers

Biscuit has no fractional numbers. A JSON number is projected (section 4.3) in one of two encodings, chosen by the schema node of the argument:

- **Scaled**: the number times 10^6 (`NUMBER_SCALE`), an integer in the signed 64-bit range. `12.5` is `12500000`. A number with more than 6 decimals is unprojectable (`too_precise`), never rounded; one outside the range once scaled is unprojectable (`out_of_range`).
- **Integer**: the number itself, which MUST be within ±(2^53 − 1), else it is unprojectable (`out_of_range`).

A JSON number is read as the IEEE 754 binary64 value nearest to its text, and its decimal value is the shortest decimal that converts back to that binary64 value (as ECMAScript's `Number::toString` and Python's `repr` of a float give it). A number is **integral** when its value has no fractional part: `5`, `5.0` and `1e2` are integral. A number beyond the binary64 range (`1e400`, which parsers read as infinite) is unprojectable (`out_of_range`) on any node, before the type check of section 4.2 (`projection/number_beyond_binary64`).

Note: an implementation MAY read integer texts (digits with an optional `-`, no fraction, no exponent) exactly instead; the two readings differ only beyond 2^53 − 1, which both refuse. Other texts MUST be read as binary64: `9007199254740991.4` is integral in binary64, not in an exact reading.

### 2.5 Dates

A string argument whose schema node has `"format": "date-time"` is projected as a date (section 4.3): the instant it names, in UTC, truncated to whole seconds. Dates before 1970-01-01T00:00:00Z, and instants whose UTC year is after 9999, are unprojectable (`out_of_range`).

### 2.6 Canonical JSON

Where the profile hashes JSON, it serializes it with the JSON Canonicalization Scheme ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)), then encodes the text in UTF-8: no white space, object members sorted by the UTF-16 code units of their names, strings escaped as ECMAScript's `JSON.stringify` escapes them (`"`, `\`, control characters), numbers written from their binary64 value as ECMAScript's `Number::toString` writes it. A JSON value holding a number beyond binary64 or a lone surrogate has no canonical form. The schema hash (section 3.6) and the hash of a call's arguments (section 10.7) use it.

## 3. Schema reading

The compiler and the authorizer read the tool's `inputSchema`, as the server lists it in `tools/list`, to type each argument. Both MUST read it the same way: the projection types call arguments by it (chapter 4), and the compiler types the constraints and converts their values by it (chapter 5). Reading starts with a normalisation (sections 3.1 to 3.3) that is enumerated: every keyword this chapter does not name is ignored, and no dialect of JSON Schema is assumed (`$schema` is ignored).

### 3.1 Normalisation

The tool's `inputSchema` is the **root**. The **depth** of a node is 0 for the root, and one more than its parent's for a child through `properties`, `additionalProperties` or `items`, and for a branch of a union. A node at depth 64 (`MAX_DEPTH`, the limit of section 4.6) is not normalised: it is kept without its `properties`, `additionalProperties`, `items`, `anyOf`, `oneOf` and `allOf` members, any reference unexpanded and its other members as they are. So no argument path is longer than 64 steps, and reading a schema never goes deeper, whatever the schema's nesting.

- `normalization/depth_limit`
- `normalization/depth_limit_union`

Every other object node is normalised in three steps, with the set of references being expanded on the current path (empty at the root) and two expansion budgets shared by the whole schema: a count, `MAX_REF_EXPANSION_COUNT` = 1000 expansions, and a size, `MAX_REF_EXPANSION_SIZE` = 100000 JSON values. The **size** of a target is the number of JSON values it holds, itself included: every object, array, string, number, boolean and null at any depth, member names not counted (`{"type": "string"}` has size 2).

1. **Inline references.** While the node has a `$ref` member whose value is a string, and:
   - the reference is not in the set being expanded,
   - the count budget is not spent,
   - every other member of the node is an annotation: `title`, `description`, `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`, `$comment`,
   - the reference resolves (section 3.2) to an object,
   - and the target's size is at most what is left of the size budget,

   the node becomes the target's members overlaid by the node's own members other than `$ref` (the node's annotations win), the count budget decreases by one and the size budget by the target's size, and the reference joins the set. A target that is itself a reference is followed the same way (`normalization/ref_chain`). Otherwise the node keeps its `$ref` and stays as it is.

   - `normalization/ref_with_other_sibling`
   - `normalization/ref_dangling`
   - `normalization/ref_external`
   - `normalization/ref_recursive`
   - `normalization/ref_expansion_budget`
   - `normalization/ref_expansion_size_budget`

   The size budget bounds what normalisation writes: the normalised schema holds at most 100000 values more than the schema. Within the count budget alone, a schema of 200 KB whose definition is referenced a thousand times normalises to two million nodes, and its summary (section 3.5) to as many entries. A target larger than what is left is not expanded, and a smaller one met later still is.
2. **Collapse a nullable union.** When the node has exactly one of `anyOf`, `oneOf`, `allOf`, has neither `type` nor `format`, and the value of that keyword is an array of objects:
   - steps 1 and 2 are applied to every branch, in order, with the current set of references, not step 3: each branch ends with its own set, the current set plus the references expanded in it, a nested union's included;
   - the typed branches are, for `anyOf` and `oneOf`, the branches whose type set (section 3.3) is not exactly `{null}`; for `allOf`, all branches;
   - when there is exactly one typed branch and its type set is not empty, the node becomes its own members without the union keyword, overlaid by that branch's members (the branch wins); when branches were dropped, its `type` becomes the branch's type set plus `"null"`, as an array sorted in code point order. The node's set of references becomes the typed branch's set. Steps 1 and 2 are not applied again to the merged node: a branch whose `$ref` has a sibling other than an annotation keeps its `$ref`, and the node still collapses on the branch's type (`normalization/ref_with_type_in_union_branch`).

   Otherwise the node is left as it was, its branches unnormalised.

   The dropped branches contribute no references. The children of the merged node are normalised once, by step 3, with the typed branch's set: a recursive reference behind a nullable union stays a `$ref` at the same depth as without the union.

   - `normalization/ref_recursive_in_nullable_union`
   - `normalization/ref_recursive_in_nested_union`

   - `normalization/nullable_any_of`
   - `normalization/nullable_one_of`
   - `normalization/one_branch_all_of`
   - `normalization/one_branch_any_of_without_null`
   - `normalization/ref_in_nullable_union`
   - `normalization/two_typed_branches`
   - `normalization/two_branch_all_of`
   - `normalization/two_union_keywords`
   - `normalization/union_beside_type`
   - `normalization/union_beside_format`
   - `normalization/untyped_branch`
   - `normalization/null_only_union`
3. **Recurse** into the members of `properties` that are objects (when `properties` is an object), into `additionalProperties` when it is an object, and into `items` when it is an object, with the set of references of this node. Nothing else is visited: `$defs` and other members stay as they are in the result.
   - `normalization/additional_properties`
   - `normalization/array_items`

The nodes are normalised depth first, each in the order of the steps: its references, then the branches of its union in order (their references and unions only), then the members of `properties` in schema order, then `additionalProperties`, then `items`. The budgets are spent in that order, so the order decides which references are expanded once they run out: a reader MUST keep the members of `properties` in the order of the schema's text (`normalization/ref_expansion_budget_member_order`). Expansions made in branches that are dropped, or in a union that is left as it was (step 2), stay spent.

Note: a root that is not an object (not valid MCP, but possible from a non-conforming server, e.g. the boolean schema `true`) is left as it is: its summary is empty, and the projection reads every argument as untyped (`normalization/non_object_schema`).

### 3.2 References

A reference resolves against the root, by JSON pointer only ([RFC 6901](https://www.rfc-editor.org/rfc/rfc6901), in a URI fragment):

- `#` is the root (`normalization/ref_to_root`);
- `#/` followed by tokens separated by `/`: each token is percent-decoded (UTF-8), then `~1` becomes `/` and `~0` becomes `~`, in that order (`normalization/ref_pointer_escapes`). A token holding a `%` not followed by two hexadecimal digits, or whose percent-encoded bytes are not UTF-8, does not resolve (`normalization/ref_pointer_invalid_percent`). A token selects the member of an object with exactly that key, or the item of an array when it is ASCII digits without a leading zero (`0`, `12`; not `01`) and less than the array's length (`normalization/ref_pointer_array_index`). Pointers into `$defs`, draft-07's `definitions` and any other member resolve alike;
  - `normalization/ref_into_defs`
  - `normalization/ref_into_definitions`
  - `normalization/ref_into_properties`
- anything else (another document, an anchor, `$id` resolution) does not resolve.

### 3.3 Type sets

The **type set** of a node is read from its `type` member: a string gives a one-name set, an array gives the set of its items, an absent `type` gives the empty set. Repeated names count once (`normalization/type_list_cleaned`).

A node is **untyped** when its type set is empty. An untyped node gets no constraint (chapter 5), and the projection types its values by their JSON type only (chapter 4).

A `type` holding anything but the seven names of JSON Schema (`null`, `boolean`, `object`, `array`, `number`, `string`, `integer`) gives the empty set: the node is untyped.

Vectors:

- `normalization/non_standard_type_names`
- `projection/non_standard_type_name`

### 3.4 Sub-schemas

The sub-schema of a step, below a node:

- for a string step: the member of `properties` with that key when `properties` is an object holding it; otherwise `additionalProperties`;
- for an integer step: `items`.

The sub-schema at a path follows its steps from the root of the normalised schema.

When that value is missing or is not an object (the boolean schemas `true` and `false` included), the step has no sub-schema: the projection reads the value below it as untyped (`projection/boolean_sub_schema`), and the compiler refuses a constraint on its path (`unknown_path`, section 5.3). A key held by `properties` whose value is not an object does not fall back to `additionalProperties`.

### 3.5 Argument summary

The **argument summary** of a tool lists every path the compiler can target in its normalised schema, with what the compiler reads there. It is a list of entries, built depth first from the root (excluded):

- the children of a node are, in this order: the members of `properties` in schema order (when `properties` is an object), then `additionalProperties` (step `null`), then `items` (step `0`); children that are not objects are skipped;
- each child gets an entry `{"path": [...], "type": [...]}`, its type set as an array sorted in code point order (empty when untyped), plus `"format"` with the value of its `format` member when that is a string; the entry is followed by the entries of the child's own children.

Nothing else is read: descriptions, `enum`, `const`, `required`, bounds and patterns are not in the summary, so editing them keeps every token valid. Untyped nodes are in it, with an empty type set, so typing one changes the hash (`normalization/hash_changed_by_typing_untyped`). A schema whose root has no child that is an object has an empty summary.

Vectors:

- `normalization/hash_kept_by_description`
- `normalization/hash_kept_by_enum`
- `normalization/hash_kept_by_bounds`
- `normalization/hash_kept_by_required`
- `normalization/hash_kept_by_additional_properties_false`
- `normalization/ignored_keywords`
- `normalization/empty_schema`
- `normalization/typed_object`

### 3.6 Schema hash

The **schema hash** binds a token to the summary it was compiled against:

1. sort the entries of the summary by the canonical JSON (section 2.6) of their `path`, in code point order;
   - `normalization/hash_order_code_points`
   - `normalization/sort_by_path_text`
2. serialize the sorted list as canonical JSON, in UTF-8;
3. take the SHA-256 of these bytes and keep the first 16 bytes (`SCHEMA_HASH_LENGTH`): a Biscuit byte array, which Biscuit renders `hex:` followed by 32 lower-case hexadecimal digits. The vectors write it as these 32 digits.

The hash changes when a path is added or removed, or its type set or `format` changes, and does not change when properties are reordered or a reference is replaced by its target, as long as the expansion budgets are not spent (section 3.1). Property names are written as they are, non-ASCII included. Only the names on the summary's paths are written: the name of a property the summary skips (its schema not an object) is not, even one holding a lone surrogate, which has no canonical form (section 2.6). A schema that is not an object has an empty summary, whose hash is that of `[]`.

Vectors:

- `normalization/hash_changed_by_added_argument`
- `normalization/hash_changed_by_removed_argument`
- `normalization/hash_changed_by_retyped_argument`
- `normalization/hash_changed_by_format`
- `normalization/hash_changed_by_nullable`
- `normalization/hash_changed_by_additional_properties`
- `normalization/hash_kept_by_order`
- `normalization/hash_kept_by_equivalent_ref`
- `normalization/hash_kept_by_skipped_surrogate_name`
- `normalization/non_ascii_names`
- `normalization/escaped_names`

### 3.7 What is not read

These keywords are not typing sources in this version of the profile: `prefixItems` and an array-valued `items` (tuples), `patternProperties`, `const`, `enum`, `not`, `if` / `then` / `else`, `dependentSchemas`, `$dynamicRef`, `$recursiveRef`, `$anchor`, `$id`, unions with more than one typed branch (the "one or many" `string | string[]` among them, `normalization/one_or_many`), and `allOf` with several branches. A node typed only through them is untyped. A later version of the profile may read more, with a new projection version.

Vectors:

- `rejection/untyped_tuple_items`
- `rejection/untyped_tuple_item`
- `rejection/untyped_pattern_properties`
- `rejection/untyped_const`
- `rejection/untyped_enum`
- `rejection/untyped_not`
- `rejection/untyped_if`
- `rejection/untyped_union`
- `rejection/untyped_all_of`
- `rejection/untyped_union_beside_type`
- `rejection/untyped_recursive_ref`
- `rejection/untyped_external_ref`
- `rejection/untyped_ref_with_sibling`
- `rejection/untyped_empty`
- `rejection/untyped_non_standard_type_name`

## 4. Projection of a call

The **projection** turns one `tools/call` into authorizer facts. Its inputs: the server name, the tool name, the call's `arguments` (an object; an absent `arguments` is the empty object), the tool's current `inputSchema`, the time of the call, and the canonical URI of the endpoint. A request that cannot give these inputs unambiguously is refused before any projection (section 4.6).

### 4.1 Context facts

Every call and every listing gets:

```
mcp:server(S);
mcp:tool(T);
time(D);
mcp:projection(2);
mcp:schema(S, T, H);
mcp:resource(U);
```

with `D` the time of the call in UTC, truncated to whole seconds (`authorization/expiry_fraction`), and `H` the schema hash of the tool's current `inputSchema` (`projection/no_arguments`). The `mcp:resource` fact is added by the resource server (chapter 7); the projection vectors leave it out.

### 4.2 Argument facts

The schema is normalised (chapter 3). Then each member of `arguments` is projected with its key as path and the sub-schema of its key (section 3.4) below the root as node:

1. **Type check.** When the node's type set is not empty, it MUST share a type with the value's JSON types, else the call is unprojectable (`wrong_type`). The JSON types of a value: `null`, `boolean`, `string`, `object`, `array`; a number is `integer` and `number` when integral, `number` only otherwise. Untyped nodes take any value.
   - `projection/wrong_type_string_for_integer`
   - `projection/wrong_type_boolean_for_integer`
   - `projection/wrong_type_null`
   - `projection/wrong_type_array_for_scalar`
   - `projection/wrong_type_scalar_for_array`
   - `projection/wrong_type_object_for_array`
   - `projection/wrong_type_nested_item`
   - `projection/wrong_type_nested_property`
   - `projection/integer_not_integral`
2. **Object**: `mcp:arg_container(PATH, "object")`, then each member is projected with the path extended by its key and the sub-schema of its key.
3. **Array**: `mcp:arg_container(PATH, "array")`, then each item is projected with the path extended by its index and the node's `items` as node (or no node when `items` is not an object).
4. **Scalar**: `mcp:arg(PATH, V)`, `V` as section 4.3 says.

The type check replaces validation against the schema: an authorizer MUST NOT require a validation as a precondition, and MAY run one for its own purposes (`enum`, `pattern`, messages) before authorizing.

Empty objects and arrays get their container fact and nothing else.

Vectors:

- `projection/empty_containers`
- `projection/nested_object`
- `projection/array_of_objects`
- `projection/additional_properties`
- `projection/ref_typed`

The order of the facts is not part of the profile. The projection vectors list them as the Biscuit library renders them, sorted in code point order.

**Order.** When several values are unprojectable (section 4.5), the call is refused for the first one in this order: depth first, the members of an object in code point order of their keys (section 1.1), the items of an array by index, a container's type check before its members or items. The order of the members in the request does not count. Code point order is not the default order of strings in every language: ECMAScript's `sort` compares UTF-16 code units, which puts U+1F600 before U+FF01 (`projection/order_code_points`).

- `projection/order_depth_first`
- `projection/order_container_first`

### 4.3 Values

| JSON value | Node | Projected value |
| --- | --- | --- |
| string | no `format: date-time` | the string, as it is |
| string | `format` is `"date-time"` | a date (section 4.4) |
| number | type set holds `number` | scaled (section 2.4) |
| integral number | type set without `number` | integer (section 2.4), whatever its text |
| `true`, `false` | any | the boolean |
| `null` | any | `null` |
| non-integral number | type set without `number` (untyped, after the type check) | scaled |

Vectors:

- string:
  - `projection/string`
- number:
  - `projection/number_scaled`
  - `projection/number_from_integer`
  - `projection/integer_or_number`
  - `projection/number_negative`
  - `projection/number_smallest_unit`
  - `projection/number_large`
  - `projection/number_too_precise`
  - `projection/number_out_of_range`
  - `projection/nullable_number`
- integral number:
  - `projection/integer`
  - `projection/integer_from_integral_float`
  - `projection/integer_from_exponent`
  - `projection/integer_largest_safe`
  - `projection/integer_out_of_range`
  - `projection/untyped_integer`
  - `projection/untyped_integral_float`
  - `projection/untyped_integer_out_of_range`
- `true`, `false`:
  - `projection/boolean`
- `null`:
  - `projection/null`
  - `projection/nullable_integer`
- non-integral number:
  - `projection/untyped_float`

### 4.4 Date-times

A string projected as a date is the instant it names, in UTC, its fraction of a second dropped. It MUST match this grammar ([RFC 3339](https://www.rfc-editor.org/rfc/rfc3339), section 5.6, with no other syntax of ISO 8601):

```abnf
date-time    = full-date ("T" / "t") partial-time time-offset
full-date    = 4DIGIT "-" 2DIGIT "-" 2DIGIT
partial-time = 2DIGIT ":" 2DIGIT ":" 2DIGIT ["." 1*DIGIT]
time-offset  = "Z" / "z" / (("+" / "-") 2DIGIT ":" 2DIGIT)
```

and name a valid date (years 0001 to 9999), time of day (hours 00 to 23, minutes 00 to 59, seconds 00 to 59: a leap second has no instant) and offset (hours 00 to 23, minutes 00 to 59), else the call is unprojectable (`invalid_date_time`). Dates out of range, as section 2.5 says, are unprojectable too.

Vectors:

- `projection/date_time_utc`
- `projection/date_time_offset`
- `projection/date_time_fraction`
- `projection/date_time_long_fraction`
- `projection/date_time_invalid`
- `projection/date_time_basic_format`
- `projection/date_time_space`
- `projection/date_time_comma_fraction`
- `projection/date_time_offset_without_colon`
- `projection/date_time_offset_minutes_60`
- `projection/date_time_without_offset`
- `projection/date_time_leap_second`
- `projection/date_time_lower_case`
- `projection/date_time_before_1970`
- `projection/date_time_after_year_9999`

### 4.5 Unprojectable calls

A call with an unprojectable value is denied before any check is evaluated, with one of these codes:

| Code | Cause |
| --- | --- |
| `wrong_type` | A value's JSON type is not in its node's type set. |
| `too_precise` | A scaled number has more than 6 decimals. |
| `out_of_range` | A number beyond the binary64 range, an integer beyond ±(2^53 − 1), a scaled number beyond the signed 64-bit range, or a date out of range. |
| `invalid_date_time` | A date-time string outside the grammar of section 4.4. |

Section 8.4 gives the reason told to the agent. When several values are unprojectable, section 4.2 says which one is reported.

### 4.6 Invalid requests

Some requests are refused before any projection, as invalid requests: answered with a JSON-RPC error, neither a tool result nor a token error. The JSON-RPC error code is not part of the profile.

- **Duplicate names.** A request body holding an object with two members of the same name, at any depth (the `arguments`, the tool's `name`, any other member). Names are the same when their UTF-16 code units are, lone surrogates included: `"\ud800"` and `"\udbff"` are two names, although a reader that replaces lone surrogates with U+FFFD reads them alike; a body holding them is refused for its surrogates (`audit/request_surrogate_distinct_names`). RFC 8259 leaves the result to the parser: some keep the first member, some the last, some refuse, so an authorizer and the server it protects could read different arguments or a different tool from the same bytes. The component that parses the body for the authorizer MUST refuse it. An authorizer given an already parsed value cannot see duplicate names; the tool MUST then run on that same value.
  - `projection/request_duplicate_argument`
  - `projection/request_duplicate_tool_name`
- **Surrogates.** A tool name, member name or string value of the arguments holding a UTF-16 surrogate (U+D800 to U+DFFF) that is not part of a pair. The JSON grammar allows the escape `\ud800`, and common parsers accept it, but the result is not Unicode text (section 1.1), and Biscuit strings cannot hold it. An authorizer MUST look for one explicitly, in keys as well as values; an escaped pair is one character (`projection/request_surrogate_pair`).
  - `projection/request_surrogate_value`
  - `projection/request_surrogate_key`
  - `projection/request_surrogate_tool_name`
- **Depth.** A request body nested deeper than 64 levels (`MAX_DEPTH`): an object or an array is one level more than its deepest member, a scalar is none, so `[]` is 1 level and `{"a": []}` is 2. Parsers stop at different depths, some at a few hundred levels and some not at all, so an authorizer and the server could disagree on whether a request reads, and an authorizer that runs out of stack fails in a way of its own. The component that parses the body MUST refuse a deeper one, at any depth. An authorizer given an already parsed value MUST refuse `arguments` nested deeper than 62 levels (`MAX_DEPTH − 2`), their depth in a body at the limit. Arguments of real tools stay far below.
  - `projection/request_depth_at_limit`
  - `projection/request_too_deep`
  - `projection/arguments_too_deep`
- **Arguments.** `arguments` present but not an object, an explicit `null` included. An absent `arguments` is the empty object (`projection/request_arguments_absent`).
  - `projection/request_arguments_null`
  - `projection/request_arguments_array`

These vectors give the raw text of a `tools/call` request (`input.request`), since a parsed value loses duplicate names and numbers beyond binary64. An authorizer records such a refusal as a `request_rejected` audit event (section 10.9).

## 5. Constraints

A **tool policy** names one tool of one server and lists constraints on its arguments, all of which apply. The compiler turns a list of tool policies into a grant block or a caveat block (chapter 6). This chapter gives each constraint: its parameters, the arguments it applies to, and the Datalog it compiles to. Chapter 11 gives the JSON form the parameters are written in; the names below are its keys.

### 5.1 Common parameters

- `path`: the argument's path (section 2.3), a non-empty array. `max_calls` alone has none: it limits calls, not an argument.
- `required`: a boolean, `true` when absent. A required constraint denies a call without the argument; an optional one ("if present, then") applies only when the argument is present. Constraints without `required` say how they treat an absent argument.

### 5.2 Parameter rules

Parameters are checked when a constraint is created, before any schema is read. A violation is a refusal with its code (section 5.7).

- Server and tool names are non-empty strings (`rejection/json_empty_server`).
- `path` is a non-empty array of strings and integers in [0, 2^53 − 1]; `required` is a boolean (`rejection/json_required_not_boolean`).
  - `rejection/json_missing_path`
  - `rejection/json_empty_path`
  - `rejection/json_negative_index`
  - `rejection/json_index_out_of_range`
- Values (`value`, the items of `values`) are strings, numbers or booleans, and `values` is not empty.
  - `rejection/json_missing_value`
  - `rejection/json_null_value`
  - `rejection/json_empty_values`
- Bounds (`min`, `max` of `at_least`, `at_most`, `between`, `max` of `total_at_most`) are exact decimals: a JSON number, or a decimal string matching `["-"] 1*DIGIT ["." 1*DIGIT]`, ASCII digits only, with no sign but `-`, no exponent, no spaces. A decimal string is read by its exact value, as a JSON number is by its binary64 value (section 2.4): trailing zeros are not decimals, so `"5.0000000"` is integral (`compilation/decimal_string_by_value`).
  - `rejection/json_bad_decimal`
  - `rejection/json_decimal_exponent`
  - `rejection/json_decimal_nan`
  - `rejection/json_decimal_non_ascii_digit`
  - `rejection/json_decimal_plus_sign`
  - `rejection/json_decimal_spaces`
  - `rejection/json_decimal_underscore`
- Counts (`max` of `max_length`, `max_items` and `max_calls`) are integers in [0, 2^53 − 1], the range of path indexes: `max_items` writes the index of its count (section 5.4).
- The `path` of `total_at_most` has string steps only (`budget_path`): an integer step reaches the items of an array, which would give several amounts per call (`rejection/budget_path_index`).
  - `rejection/json_negative_count`
  - `rejection/json_count_out_of_range`
  - `rejection/json_count_not_integral`
- Path indexes, counts and ports are integral JSON numbers, read by value (section 2.4): `5.0` is 5, as a parser reading numbers as binary64 sees it. Booleans are not numbers, although some languages read `true` as 1.
  - `compilation/integral_numbers_read_by_value`
  - `rejection/json_count_boolean`
- Date-time bounds (`after`, `before` of `date_range`) are strings. Whether a bound or a value is an RFC 3339 date-time is checked against the schema (section 5.3, `unprojectable_value`).
- **Parameter rule** (`parameter_rule`): no string written into a block holds `"` (U+0022), `\` (U+005C), a mandatory line break of Unicode ([UAX #14](https://www.unicode.org/reports/tr14/), classes BK, CR, LF, NL: U+000A to U+000D, U+0085, U+2028, U+2029), or a UTF-16 surrogate (U+D800 to U+DFFF), which is not Unicode text (section 4.6). It applies to server and tool names, string path steps, string values of `equals`, `one_of`, `all_items_in` and `forbid`, the `user` of a grant block, and the URI of the audience check. Other characters are written as they are: non-ASCII, `;`, tabs. The parameters of the typed string constraints are restricted further by their grammars (section 5.5).
  - `rejection/parameter_rule_server`
  - `rejection/parameter_rule_tool`
  - `rejection/parameter_rule_path_step`
  - `rejection/parameter_rule_one_of`
  - `rejection/parameter_rule_all_items_in`
  - `rejection/parameter_rule_forbid`
  - `rejection/parameter_rule_user`
  - `rejection/parameter_rule_resource`
  - `rejection/parameter_rule_value_quote`
  - `rejection/parameter_rule_value_backslash`
  - `rejection/parameter_rule_value_line_feed`
  - `rejection/parameter_rule_value_vertical_tab`
  - `rejection/parameter_rule_value_form_feed`
  - `rejection/parameter_rule_value_carriage_return`
  - `rejection/parameter_rule_value_next_line`
  - `rejection/parameter_rule_value_line_separator`
  - `rejection/parameter_rule_value_paragraph_separator`
  - `rejection/parameter_rule_value_surrogate`
  - `rejection/parameter_rule_tool_surrogate`
  - `compilation/string_characters`
  - `compilation/names_with_dot_and_slash`
- The `values` of a set (`one_of`, `all_items_in`) are of one kind: all strings, all numbers, or all booleans. Any other list is refused (`json_form`) before any schema is read: a Biscuit set holds terms of one type, so no block could be written, and some sets merge `true` with `1` and `false` with `0`. Date-time strings are strings here: on a date-time argument, they all become dates.
  - `rejection/json_values_mix_boolean_number`
  - `rejection/json_all_items_in_mix_boolean_number`
  - `rejection/json_values_mix_string_number`
  - `rejection/json_all_items_in_mix_string_boolean`

### 5.3 Typing against the schema

When a policy is compiled, its tool's schema is normalised (chapter 3), and each constraint is checked against the sub-schema at its path (section 3.4), in this order:

1. the path has a sub-schema, else `unknown_path`;
   - `rejection/unknown_path`
   - `rejection/unknown_nested_path`
2. the argument has the types the constraint needs (per constraint, section 5.4). Unless a constraint says otherwise, it needs a **scalar-typed** argument: a type set with at least one type besides `null`, and neither `object` nor `array`. An untyped argument, or one with no type besides `null`, is `untyped_argument`; one whose type set holds `object` or `array` is `not_scalar`; a scalar-typed argument of another type than the constraint needs is `wrong_type`;
   - `rejection/not_scalar_object`
   - `rejection/not_scalar_array`
   - `rejection/not_scalar_one_or_many`
3. each value and bound is converted like an argument at that node (sections 4.3 and 4.4), after a check of its JSON type: a string value needs `string` in the type set, a boolean `boolean`, a number `integer` or `number` (`wrong_type`). A bound written as a decimal string (section 5.2) is a number here, not a string, converted by its exact value: integral when its value is, scaled when it has at most 6 decimals once its trailing zeros are dropped. A value or bound the projection would refuse is `unprojectable_value`, whatever its number of digits: a bound is never rounded, to 28 digits or any other precision, before it is scaled. A date-time value or bound with a non-zero fraction of a second, a non-zero digit at any position of its fraction, is `sub_second_date_time`, never truncated; a fraction of zeros is whole seconds.
   - `rejection/wrong_type_string_value_on_integer`
   - `rejection/wrong_type_string_value_on_boolean`
   - `rejection/wrong_type_boolean_value_on_string`
   - `rejection/wrong_type_number_value_on_string`
   - `rejection/wrong_type_number_item_on_strings`
   - `rejection/unprojectable_bound`
   - `rejection/bound_beyond_28_digits`
   - `rejection/bound_long_too_precise`
   - `rejection/unprojectable_integer_bound`
   - `rejection/unprojectable_integer_value`
   - `rejection/unprojectable_integer_value_out_of_range`
   - `rejection/unprojectable_date_bound_before_1970`
   - `rejection/unprojectable_date_bound_not_rfc3339`
   - `rejection/invalid_date_value`
   - `rejection/sub_second_equals`
   - `rejection/sub_second_one_of`
   - `rejection/sub_second_forbid`
   - `rejection/sub_second_all_items_in`
   - `rejection/sub_second_date_range_bound`
   - `rejection/sub_second_beyond_microsecond`

A value converted at a node whose type set holds `number` is scaled; at another numeric node it is an integer, so a bound of `100` on an `integer` argument compiles to `100` and on a `number` argument to `100000000`.

Vectors:

- `compilation/equals_number`
- `compilation/at_most_required_integer`
- `compilation/at_least_required_number`

Values equal as JSON values (`1` and `1.0`) are one value of a set; after conversion, equal projected values are written once.

### 5.4 Catalogue

Every constraint compiles to one or more **conditions**. A condition is either an `exists` condition, written as a guarded `check if`, or a `reject` condition, written as a guarded `reject if` (section 6.5). In the table, `PATH` is the constraint's path, `VALUE` and `SET` its converted values (a set literal for `SET`), `MIN` and `MAX` its converted bounds.

**Value and bound constraints**, on a scalar-typed argument:

| Type | Parameters | Argument | Required (`exists`) | Optional (`reject`) |
| --- | --- | --- | --- | --- |
| `equals` | `value`, `required` | any scalar type | `mcp:arg(PATH, $v)`, `$v == VALUE` | `mcp:arg(PATH, $v)`, `!($v == VALUE)` |
| `one_of` | `values` (non-empty), `required` | any scalar type | `mcp:arg(PATH, $v)`, `SET.contains($v)` | `mcp:arg(PATH, $v)`, `!(SET.contains($v))` |
| `at_most` | `max`, `required` | numeric | `mcp:arg(PATH, $v)`, `$v <= MAX` | `mcp:arg(PATH, $v)`, `!($v <= MAX)` |
| `at_least` | `min`, `required` | numeric | `mcp:arg(PATH, $v)`, `$v >= MIN` | `mcp:arg(PATH, $v)`, `!($v >= MIN)` |
| `between` | `min`, `max`, `required` | numeric | `mcp:arg(PATH, $v)`, `$v >= MIN && $v <= MAX` | `mcp:arg(PATH, $v)`, `!($v >= MIN && $v <= MAX)` |
| `date_range` | `after`, `before` (at least one), `required` | date-time | as `at_least`, `at_most` or `between`, with dates | likewise |
| `forbid` | `value` | any scalar type | none | `mcp:arg(PATH, VALUE)` |

- A **numeric** argument has a type set that, `null` aside, holds `integer`, `number` or both, and nothing else. A **date-time** argument is a string argument (its type set is `{string}`, `null` aside) with `format: date-time`. On another argument these constraints are `wrong_type`: a value of another type of its type set could only deny the call, with an evaluation error (section 7.3).
  - `rejection/wrong_type_bound_on_string`
  - `rejection/wrong_type_bound_on_string_or_integer`
  - `rejection/wrong_type_date_range_on_string`
  - `rejection/wrong_type_date_range_on_integer`
- `forbid` passes an absent argument, and denies only the one value: an explicit `null` on a nullable argument passes (`authorization/forbid_nullable_null`).
- `forbid` compares a string code point by code point, without case folding, trimming or Unicode normalisation: `"É"`, `"é "` and `"é"` written with a combining accent all pass `forbid` of `"é"`. A server that normalises its input before acting on it can receive the forbidden value that way. To limit a free-text argument, allow values (`equals`, `one_of`, the typed string constraints of section 5.5) rather than forbid one; numbers, booleans and date-times compare as values, whatever their notation.
- Under the other constraints of this table, an explicit `null` on a nullable argument denies the call, in one of two ways:
  - `equals`: `null` is unequal to the value, so the condition fails like any other value, and the refusal explains the `null` (section 8.7) (`authorization/equals_nullable_null`);
  - `one_of`, `at_most`, `at_least`, `between` and `date_range`: comparing `null` is an evaluation error, and both forms fail closed on it (section 7.3) (`authorization/nullable_optional_null`).
- `between` and `date_range` with the lower bound above the upper one, compared in projected units, are `empty_range`; equal bounds compile. A `date_range` without bounds is `no_bounds` (`rejection/no_bounds`).
  - `rejection/empty_range_between`
  - `rejection/empty_range_between_number`
  - `rejection/empty_range_date_range`
  - `authorization/between_equal_bounds_equal`

Vectors:

- `compilation/equals_required_string`
- `compilation/equals_optional_integer`
- `compilation/equals_boolean`
- `compilation/equals_number`
- `compilation/equals_date_time`
- `compilation/one_of_required_strings`
- `compilation/one_of_optional_numbers`
- `compilation/set_numeric_order`
- `compilation/at_most_required_integer`
- `compilation/at_most_optional_number`
- `compilation/at_least_required_number`
- `compilation/at_least_optional_integer`
- `compilation/between_required_integer`
- `compilation/between_optional_number`
- `compilation/date_range_after`
- `compilation/date_range_before_optional`
- `compilation/date_range_both`
- `compilation/date_time_zero_long_fraction`
- `compilation/forbid_integer`
- `compilation/forbid_number`
- `compilation/forbid_string`
- `compilation/nested_path`
- `compilation/item_index_path`
- `compilation/additional_properties_path`
- `compilation/nullable_argument`
- `compilation/several_constraints_one_argument`
- `authorization/equals_required_equal`
- `authorization/equals_required_different`
- `authorization/equals_optional_equal`
- `authorization/equals_optional_different`
- `authorization/equals_optional_absent`
- `authorization/one_of_member`
- `authorization/one_of_other`
- `authorization/one_of_numbers_member`
- `authorization/one_of_numbers_integer_member`
- `authorization/one_of_numbers_other`
- `authorization/at_most_number_above`
- `authorization/at_most_number_equal`
- `authorization/at_most_number_integer`
- `authorization/at_most_optional_integer_above`
- `authorization/at_most_optional_integer_absent`
- `authorization/at_least_number_below`
- `authorization/at_least_number_equal`
- `authorization/between_integer_above`
- `authorization/between_integer_below`
- `authorization/between_integer_low`
- `authorization/between_equal_bounds_other`
- `authorization/date_range_inside`
- `authorization/date_range_before`
- `authorization/date_range_after_upper`
- `authorization/date_range_boundary`
- `authorization/date_range_upper_fraction`
- `authorization/forbid_forbidden`
- `authorization/forbid_other`
- `authorization/forbid_nullable_forbidden`
- `authorization/nullable_optional_absent`

**Array constraints**, on an argument whose type set, `null` aside, is exactly `{array}` (else `untyped_argument` or `wrong_type`):

| Type | Parameters | Items | Conditions |
| --- | --- | --- | --- |
| `all_items_in` | `values` (non-empty) | scalar-typed (else as section 5.3) | `reject`: `mcp:arg($p, $v)`, `$p.starts_with(PATH), !SET.contains($v)` |
| `max_items` | `max` (a count `N`) | any | `reject`: `mcp:arg(PATH_N, $item)`; `reject`: `mcp:arg_container(PATH_N, $item_kind)` |

- An argument whose type set, `null` aside, is not exactly `{array}` is refused as said above; so are `all_items_in` items that are not scalar-typed, as section 5.3 says.
  - `rejection/wrong_type_all_items_in_on_string`
  - `rejection/wrong_type_all_items_in_one_or_many`
  - `rejection/wrong_type_max_items_on_string`
  - `rejection/wrong_type_all_items_in_objects`
- `all_items_in` passes an absent or empty array, and checks every leaf below the array's path; the values are converted at the node of `items`.
  - `compilation/all_items_in_strings`
  - `compilation/all_items_in_numbers`
  - `authorization/all_items_in_absent`
  - `authorization/all_items_in_empty`
  - `authorization/all_items_in_members`
  - `authorization/all_items_in_other`
- `max_items`: `PATH_N` is the path followed by the index `N`. Indexes are contiguous from 0, so an item at index `N` exists only when there are more than `N` items; the container condition catches items that are objects or arrays. An absent array passes.
  - `compilation/max_items`
  - `compilation/max_items_zero`
  - `authorization/max_items_at_bound`
  - `authorization/max_items_over`
  - `authorization/max_items_objects_at_bound`
  - `authorization/max_items_objects_over`
- An explicit `null` on a nullable array is a value at the array's own path, which `$p.starts_with(PATH)` matches: under `all_items_in`, testing whether the set contains `null` is an evaluation error, and the call is denied (section 7.3). `max_items` reads only the index `N`, and passes it, like an absent array.
  - `authorization/all_items_in_nullable_null`
  - `authorization/max_items_nullable_null`

**Absence**, on any argument the schema declares (else `unknown_path`), typed or not, scalar, object or array:

| Type | Parameters | Conditions |
| --- | --- | --- |
| `absent` | none | `reject`: `mcp:arg(PATH, $absent)`, `$absent != null`; `reject`: `mcp:arg_container(PATH, $absent_kind)` |

- The argument is not sent: an absent argument passes, and so does an explicit `null` (on a nullable argument, `null` means "not set", as under `forbid`); any other value denies, and so does an object or an array, empty ones included, through its container fact. The constraint needs no type, so it has no `wrong_type` or `untyped_argument` refusal; it has no `required`. Biscuit 3.3 compares terms of different types with `!=` (section 2.1): `$absent != null` holds for any value but `null`, without an evaluation error.
  - `compilation/absent_scalar`
  - `compilation/absent_object`
  - `rejection/unknown_path_absent`
  - `rejection/json_absent_required`
  - `authorization/absent_absent`
  - `authorization/absent_null`
  - `authorization/absent_value`
  - `authorization/absent_listing`
  - `authorization/absent_object_empty`
  - `authorization/absent_object_absent`
  - `authorization/absent_nested_sibling`
  - `authorization/absent_nested_present`

**Typed string constraints**, on a **string argument**: a type set that is `{string}`, `null` aside, without `format: date-time`. Except `email_list_in_domain` and `max_length`, they also apply to an **array of strings**: a type set that is `{array}`, `null` aside, whose `items` is a string argument.

| Type | Parameters | Expression `E` on `$v` |
| --- | --- | --- |
| `email_in_domain` | `domains`, `include_subdomains` (default `false`), `required` | `$v.matches(PATTERN)` |
| `email_list_in_domain` | `domains`, `include_subdomains` (default `false`), `required` | `$v.matches(PATTERN)` |
| `url_host_in` | `hosts`, `include_subdomains` (default `false`), `schemes` (default `["https"]`), `ports` (optional), `default_scheme` (optional), `required` | `$v.matches(PATTERN)` |
| `path_beneath` | `root`, `required` | `$v.matches(PATTERN)` |
| `name_prefix` | `prefix`, `required` | `$v.matches(PATTERN) && !$v.contains("..") && !$v.contains("//") && !$v.ends_with(".lock")` |
| `max_length` | `max` (a count `N`, in UTF-8 bytes), `required` | `$v.length() <= N` |

`PATTERN` is built from the parameters as section 5.5 says. The expression always uses `.matches()` positively and is negated as a whole: Biscuit evaluates an invalid pattern to false, so an invalid pattern denies instead of allowing. The conditions:

- on a string argument: required, `exists`: `mcp:arg(PATH, $v)`, `E`; optional, `reject`: `mcp:arg(PATH, $v)`, `!(E)`;
  - `compilation/email_in_domain_required`
  - `compilation/email_in_domain_optional_subdomains`
  - `compilation/email_list_in_domain_required`
  - `compilation/email_list_in_domain_optional`
  - `compilation/url_host_in_required`
  - `compilation/url_host_in_optional_schemes_ports`
  - `compilation/url_host_in_port_without_default`
  - `compilation/url_host_in_default_scheme`
  - `compilation/path_beneath_required`
  - `compilation/path_beneath_optional`
  - `compilation/path_beneath_root`
  - `compilation/name_prefix_required`
  - `compilation/name_prefix_optional`
  - `compilation/max_length_required`
  - `compilation/max_length_optional`
  - `authorization/max_length_ascii`
  - `authorization/max_length_multibyte`
- on an array of strings: `reject`: `mcp:arg($p, $v)`, `$p.starts_with(PATH), !(E)`, which checks every item, then, when required, `exists`: `mcp:arg_container(PATH, $k)`, `$k == "array"` (the array must be present). An empty array passes. The item bound of section 5.6 follows;
  - `compilation/email_in_domain_items`
  - `compilation/email_in_domain_items_optional_bounded`
  - `compilation/url_host_in_items`
  - `compilation/path_beneath_items`
  - `compilation/name_prefix_items`
  - `authorization/email_in_domain_items_match`
  - `authorization/email_in_domain_items_one_bad`
  - `authorization/email_in_domain_items_too_many`
- on a nullable array of strings, an explicit `null` is denied as under `all_items_in`: the pattern meets `null`, an evaluation error. A required array sent as `null` therefore gets the reason of an evaluation error, since the evaluation stops before the failure of its `exists` condition is reported (section 8.4);
  - `authorization/email_in_domain_items_nullable_null`
  - `refusal/required_array_null`
- on another argument: `wrong_type`, or `untyped_argument` when it is untyped.
  - `rejection/wrong_type_string_type_on_integer`
  - `rejection/wrong_type_string_type_on_date_time`
  - `rejection/wrong_type_email_list_on_array`
  - `rejection/wrong_type_max_length_on_array`

**Budgets** limit a tool over calls instead of per call. Each compiles to a **declaration**, the fact `lw:budget(I, S, T, PATH, MAX)` of its block (section 2.2), and to conditions; no condition reads a total: the ledger decides (section 7.6). `I` is the index the block has in its token: 0 in a grant block; in a caveat block, the index it will have once appended (the token's number of blocks before it), which the compiler is given. A compiler not given it refuses a caveat block declaring a budget (`block_index`, `rejection/budget_without_block_index`); a block without budgets needs none.

| Type | Parameters | Argument | Declaration | Conditions |
| --- | --- | --- | --- | --- |
| `total_at_most` | `max` (a bound), `required` | a scalar-typed argument whose type set holds `integer` or `number` only, `null` aside (`wrong_type`, `not_scalar`) | `PATH` the path, `MAX` the bound converted as section 5.3 says: millionths on a `number` argument | required: `exists` `mcp:arg(PATH, $v)`; optional: none |
| `max_calls` | `max` (a count) | none | `PATH` the string `"calls"`, `MAX` the count | none |

- **Presence check.** The first budget of a policy also writes, at its place among the policy's conditions, the `exists` condition `lw:ledger(true)`, with no expression (section 6.5): an authorizer that keeps no budget ledger fails it at every call of the tool, so a budget is never ignored. A listing passes it (section 7.4). Later budgets of the policy write their declarations only.
  - `compilation/total_at_most_required`
  - `compilation/total_at_most_optional_integer`
  - `compilation/max_calls`
  - `compilation/budgets_with_a_bound`
  - `compilation/budgets_two_policies`
  - `authorization/budget_without_ledger`
  - `authorization/budget_with_ledger`
  - `authorization/budget_listing_without_ledger`
  - `authorization/budget_other_tool_without_ledger`
- **Required.** A required `total_at_most` denies a call without its argument by its condition; an optional one counts such a call 0 (section 7.6).
- **One entry per key.** Two budgets of one block on the same tool and path, in one policy or two, are refused (`duplicate_budget`): they would share one ledger entry (section 7.6).
  - `rejection/duplicate_budget`
  - `rejection/duplicate_budget_two_policies`
- The limit is converted as a bound is; a limit the projection would refuse is `unprojectable_value`.
  - `rejection/total_at_most_on_string`
  - `rejection/total_at_most_on_array`
  - `rejection/total_at_most_unprojectable`

### 5.5 Grammars of the typed strings

Each typed string constraint accepts a strict grammar that common parsers read one way, and compiles it to a pattern for Biscuit's `.matches()`.

**Accepted strings.**

- `email_in_domain`: one bare address, a dot-atom local part of `[A-Za-z0-9_+-]`, `@`, one of the domains in any letter case (or a subdomain of one). Display names, comments, quoted local parts, lists, IP literals and trailing line breaks are refused.
  - `authorization/email_in_domain_match`
  - `authorization/email_in_domain_subdomain`
  - `authorization/email_in_domain_suffix`
  - `authorization/email_in_domain_display_name`
  - `authorization/email_in_domain_trailing_newline`
  - `authorization/email_in_domain_subdomains_domain`
  - `authorization/email_in_domain_subdomains_subdomain`
  - `authorization/email_in_domain_subdomains_deep_subdomain`
  - `authorization/email_in_domain_subdomains_label_boundary`
- `email_list_in_domain`: such addresses separated by `,` and at most one space; empty items, other separators and a trailing comma are refused.
  - `authorization/email_list_in_domain_match`
  - `authorization/email_list_in_domain_one_outside`
  - `authorization/email_list_in_domain_semicolon`
  - `authorization/email_list_in_domain_trailing_comma`
- `url_host_in`: `scheme://host[:port]`, then the end, or `/`, `?` or `#` followed by printable ASCII without spaces; no user info, no IP literal, no `%` or `\` before the path. With `default_scheme`, also `host[:port]` followed by the same: a URL without a scheme, which the tool reads as a URL of the default scheme.
  - `authorization/url_host_in_match`
  - `authorization/url_host_in_scheme`
  - `authorization/url_host_in_user_info`
  - `authorization/url_host_in_backslash`
  - `authorization/url_host_in_ports_default_port`
  - `authorization/url_host_in_ports_listed_port`
  - `authorization/url_host_in_subdomains_host`
  - `authorization/url_host_in_subdomains_subdomain`
  - `authorization/url_host_in_subdomains_suffix`
  - `authorization/url_host_in_subdomains_label_boundary`
  - `authorization/url_host_in_default_scheme_no_scheme`
  - `authorization/url_host_in_default_scheme_no_scheme_path`
  - `authorization/url_host_in_default_scheme_scheme`
  - `authorization/url_host_in_default_scheme_other_scheme`
  - `authorization/url_host_in_default_scheme_other_host`
  - `authorization/url_host_in_default_scheme_user_info`
  - `authorization/url_host_in_default_scheme_network_path`

  A string without a scheme is a relative reference to URL parsers (RFC 3986, WHATWG): `example.com/a` resolves against a base URL, and `example.com:8080` reads as the scheme `example.com`. A constraint with `default_scheme` holds only when the tool adds the scheme before it parses the string; `default_scheme` is off unless the policy sets it.
- `path_beneath`: the root itself or an absolute path beneath it, segments of `[A-Za-z0-9._ -]`, never `.` or `..`, no empty segment, no trailing slash. A lexical check: it holds only if the executor does not follow links out of the root.
  - `authorization/path_beneath_root`
  - `authorization/path_beneath_beneath`
  - `authorization/path_beneath_sibling`
  - `authorization/path_beneath_dot_dot`
  - `authorization/path_beneath_dot_dot_name`
  - `authorization/path_beneath_dot_file`
  - `authorization/path_beneath_dot_segment`
  - `authorization/path_beneath_empty_segment`
  - `authorization/path_beneath_trailing_slash`
  - `authorization/path_beneath_filesystem_root_root`
  - `authorization/path_beneath_filesystem_root_beneath`
  - `authorization/path_beneath_filesystem_root_relative`
  - `authorization/path_beneath_filesystem_root_dot_segment`
  - `authorization/path_beneath_filesystem_root_dot_dot`
  - `authorization/path_beneath_filesystem_root_double_slash`
- `name_prefix`: the prefix, then letters, digits, `.`, `_`, `/` and `-`, with no `..` and no `//` anywhere in the name, and not ending in `.lock`.
  - `authorization/name_prefix_match`
  - `authorization/name_prefix_other`
  - `authorization/name_prefix_dot_dot`
  - `authorization/name_prefix_double_slash`
  - `authorization/name_prefix_lock`

**Parameters.** Checked when the constraint is created; a violation is `parameter_grammar`, except that in the JSON form an empty list is `json_form` (chapter 11), checked first:

- `domains` and `hosts`: a non-empty array of domains. A domain is ASCII (international domains in A-labels, `xn--...`; not decoded), at most 253 characters, made of labels of 1 to 63 letters, digits and hyphens, neither starting nor ending with a hyphen, separated by `.`, without a trailing dot, its last label starting with a letter. Domains are written in lower case, duplicates removed, in their first order.
  - `rejection/grammar_domain_unicode`
  - `rejection/grammar_domain_bad_label`
  - `rejection/grammar_domain_long_label`
  - `rejection/grammar_domain_numeric_label`
  - `rejection/grammar_domain_trailing_dot`
- `schemes`: a non-empty array of schemes (`rejection/json_empty_schemes`), each matching `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".")` once in lower case; written in lower case, duplicates removed (`rejection/grammar_scheme`).
- `ports`: absent, `null`, or a non-empty array of integers from 1 to 65535; duplicates removed.
- `default_scheme`: absent, `null`, or one of `schemes` in any letter case (`rejection/grammar_default_scheme`); written in lower case, and the schemes are then written with it first, the others in their order: a pattern cannot say which scheme is the default, so the first one is (section 8.3).
  - `rejection/json_empty_ports`
  - `rejection/grammar_port`
  - `rejection/json_default_scheme_not_string`
- `root`: an absolute POSIX path: `/` alone, or `/` followed by segments separated by `/`, each made of letters, digits, `.`, `_`, space and `-` and neither `.` nor `..`, with an optional trailing `/` which is removed.
  - `rejection/grammar_root_relative`
  - `rejection/grammar_root_dot_dot`
- `prefix`: one or more letters, digits, `.`, `_`, `/` and `-`, without `..` or `//` (`rejection/grammar_prefix`).

**Patterns.** Built from fixed fragments and the normalised parameters. With `ci(x)` the text `x` where each ASCII letter `c` is written `[Cc]` (upper case first) and each `.` and `+` is escaped with `\`, and `lit(x)` the text `x` with each `.` and `+` escaped:

| Fragment | Text |
| --- | --- |
| `LABEL` | `[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?` |
| `SUBDOMAINS` | `(?:LABEL\.)*` with `include_subdomains`, else empty |
| `LOCAL` | `[A-Za-z0-9_+-]+(?:\.[A-Za-z0-9_+-]+)*` |
| `DOMAINS` | `(?:ci(d1)\|ci(d2)\|...)`, the domains in order |
| `ADDRESS` | `LOCAL`, `@`, `SUBDOMAINS` and `DOMAINS`, concatenated |
| `SEGMENT` | `(?:[A-Za-z0-9_ -][A-Za-z0-9._ -]*\|\.[A-Za-z0-9_ -][A-Za-z0-9._ -]*\|\.\.[A-Za-z0-9._ -]+)` |

| Constraint | Pattern |
| --- | --- |
| `email_in_domain` | `^ADDRESS$` |
| `email_list_in_domain` | `^ADDRESS(?:, ?ADDRESS)*$` |
| `url_host_in` | `^START(?:ci(h1)\|ci(h2)\|...)PORTREST$`, `REST` = `(?:[/?#][!-~]*)?` |
| `path_beneath`, root `/` | `^/(?:SEGMENT(?:/SEGMENT)*)?$` |
| `path_beneath`, other roots | `^lit(root)(?:/SEGMENT)*$` |
| `name_prefix` | `^lit(prefix)[A-Za-z0-9._/-]*$` |

The `START` part of `url_host_in` is `(?:ci(s1)|ci(s2)|...)://SUBDOMAINS`, the schemes in order; with `default_scheme`, the scheme and `://` are optional: `(?:(?:ci(s1)|ci(s2)|...)://)?SUBDOMAINS`. The `PORT` part of `url_host_in`: without `ports`, `(?::[1-9][0-9]*)?`; with `ports` listing the default port of every scheme (80 for `http` and `ws`, 443 for `https` and `wss`; other schemes have none), `(?::(?:p1|p2|...))?`; otherwise `:(?:p1|p2|...)`, the port required. Ports are written in their order.

Biscuit's `.matches()` evaluates a pattern with Rust's `regex` crate and searches the whole string. The patterns use only constructs that Rust's `regex`, ECMAScript and Python's `re` read alike: ASCII character classes, non-capturing groups, alternation, `*`, `+`, `?`, and the anchor `^`, without a multi-line flag. They end with the anchor `$`, which is the end of the text in Rust's `regex` and ECMAScript; in some engines (Python's `re`, PCRE) it also matches before a final line feed. A reader that decides with such an engine whether a constraint accepts a string (section 8.7) MUST match the whole string (`re.fullmatch` in Python), or use the end-of-text anchor (`\Z` in Python, `\z` in PCRE) in place of `$`: `alice@example.com\n` is refused (`authorization/email_in_domain_trailing_newline`). Letters are matched in either case by classes (`[Ee]`), never by a case-insensitive flag, which would fold non-ASCII characters (the Kelvin sign) onto ASCII letters. A compiler SHOULD test each pattern it builds against a sample the pattern must accept, in Biscuit, before writing it: Biscuit gives no error for an invalid pattern.

### 5.6 Cost model

Biscuit compiles a pattern each time `.matches()` evaluates it, so the compiler bounds the worst case of the patterns of one block. Costs are integers, in hundredths of a microsecond:

| Parameter | Value | Meaning |
| --- | --- | --- |
| `PATTERN_BASE_COST` | 2800 | Cost of one evaluation of a pattern, besides its length. |
| `PATTERN_CHARACTER_COST` | 36 | Cost per character of the pattern. |
| `MAX_PATTERN_COST` | 1 000 000 | Most the patterns of one block may cost per call. |
| `DEFAULT_MAX_ITEMS` | 20 | Item bound added to an array of strings without `max_items`. |

1. In each policy, every array of strings checked by a typed string constraint with a pattern needs an item bound: the smallest `max` of the policy's `max_items` on that path, or, when the policy has none, `DEFAULT_MAX_ITEMS`, in which case the conditions of `max_items(PATH, 20)` are added after the policy's other conditions, once per path, in the order of the paths' first item condition.
   - `rejection/cost_default_item_bound`
   - `compilation/email_in_domain_items`
   - `compilation/cost_within_budget`
2. The cost of a condition holding `.matches(PATTERN)` is `PATTERN_BASE_COST + PATTERN_CHARACTER_COST × L`, `L` the number of characters of the pattern, times the item bound for an item condition. Conditions without a pattern (`max_length`, the extra conditions of `name_prefix`) cost nothing.
3. The costs of all conditions of all policies of the block are summed, as integers; a sum above `MAX_PATTERN_COST` refuses the block (`cost_limit`); a sum equal to it compiles.
   - `rejection/cost_over_budget`
   - `rejection/cost_summed_over_policies`
   - `compilation/cost_at_budget`

The estimate is deterministic: a policy always compiles or always fails, whatever the load of the host. Several blocks add up at the authorizer, which prices each call with the same model and the values the call sends (section 7.5).

### 5.7 Refusals

A policy the compiler refuses has one code. The rejection vectors give, for each case, the stage that refuses (`policy`: reading the JSON form and creating the constraints; `resource`: creating the audience check; `compile`: compiling against the schemas) and the code:

| Code | Stage | Cause |
| --- | --- | --- |
| `json_form` | policy | Malformed JSON form: a missing or unknown key, a value of the wrong JSON type, an empty path or list, an index out of range (chapter 11). |
| `invalid_parameter` | policy | A parameter of the wrong type, as an API of the implementation may receive it (no JSON form vector). |
| `parameter_rule` | policy, resource | A string breaks the parameter rule (section 5.2). |
| `parameter_grammar` | policy | A parameter of a typed string constraint is outside its grammar (section 5.5). |
| `no_schema` | compile | A policy names a tool without an `inputSchema`. |
| `unknown_path` | compile | The path has no sub-schema (section 5.3). |
| `untyped_argument` | compile | The argument is untyped, or typed `null` only. |
| `not_scalar` | compile | A scalar constraint on an argument that may be an object or an array. |
| `wrong_type` | compile | A constraint, value or bound of another type than the argument. |
| `no_bounds` | compile | A `date_range` without bounds. |
| `empty_range` | compile | A lower bound above the upper bound. |
| `sub_second_date_time` | compile | A date-time value or bound with a fraction of a second. |
| `unprojectable_value` | compile | A value or bound the projection would refuse. |
| `budget_path` | policy | A `total_at_most` path with an integer step (section 5.2). |
| `duplicate_budget` | compile | Two budgets of one block on the same tool and path (section 5.4). |
| `cost_limit` | compile | The patterns of the block exceed the cost budget (section 5.6). |
| `empty_block` | compile | A grant or caveat block without policies. |
| `bad_expiry` | compile | An expiry without a UTC offset. |
| `block_index` | compile | A caveat block declaring a budget, compiled without the index it will have (section 5.4). |

Vectors:

- `json_form`:
  - `rejection/json_unknown_policy_key`
  - `rejection/json_unknown_constraint_key`
  - `rejection/json_unknown_type`
- `no_schema`:
  - `rejection/no_schema`
- `empty_block`:
  - `rejection/empty_grant_block`
  - `rejection/empty_caveat_block`
- `bad_expiry`:
  - `rejection/naive_expiry`
- `block_index`:
  - `rejection/budget_without_block_index`

Policies are compiled in order, constraints in order within a policy; the first refusal is reported. `no_schema` is checked for a policy before its constraints; `no_bounds` before the other checks of its constraint; `cost_limit` after all policies; then `bad_expiry`; `block_index` last.

## 6. Blocks

### 6.1 Grant block

A **grant block** is the authority block of a token: it grants the tools of its policies and restricts them. Its statements, in this order:

1. `lw:compiler(3);`
2. `user(U);`, when the token has a user (a non-empty string, under the parameter rule);
3. `right(S, T);` per policy, in policy order;
4. per policy, in order, the declarations of its budgets in order (section 5.4);
5. the projection check (section 6.4);
6. the binding check (section 6.4) of its policies;
7. per policy, in order: the conditions of its constraints in order, then its added item bounds (section 5.6);
8. the expiry check (section 6.4), when the token expires;
9. the audience check (section 6.4), when the issuer binds the token to an endpoint (chapter 9).

Vectors:

- `compilation/grant_minimal`
- `compilation/grant_full`
- `compilation/budget_grant`

### 6.2 Caveat block

A **caveat block** restricts a token; any holder can append one, without a private key. A resource server accepts only blocks a compiler writes (section 7.1, step 5): holders attenuate with a compiler, not by hand. Its statements, in this order:

1. per policy, in order, the declarations of its budgets in order;
2. the projection check;
3. the binding check of its policies;
4. per policy, as in a grant block;
5. the expiry check, when the block expires.

Vectors:

- `compilation/two_policies`
- `compilation/policy_without_constraints`
- `compilation/caveat_with_expiry`

### 6.3 Policies in a block

- Every condition of a policy is guarded by its tool, so a block's policies do not constrain one another.
  - `authorization/other_tool_not_bound`
  - `authorization/same_tool_other_server`
- A policy without constraints allows its tool with any arguments; it still gets its alternative in the binding check.
  - `compilation/policy_without_constraints`
  - `authorization/no_constraints_any_arguments`
- Each policy compiles on its own: a policy given twice writes its rights, binding alternatives and checks twice, nothing merged (`compilation/duplicate_policy`). Its budgets are the exception: two budgets of a block on one tool and path are refused (section 5.4).
- A block without policies is refused (`empty_block`): a caveat block would allow no tool, a grant block would grant none.

### 6.4 Fixed shapes

The checks the compiler writes once per block:

| Shape | Text |
| --- | --- |
| Projection check | `check if mcp:projection($v), $v >= 2` |
| Binding check | `check if mcp:schema(S1, T1, H1) or mcp:schema(S2, T2, H2) or ...` |
| Expiry | `check if time($t), $t <= D` |
| Audience | `check if mcp:resource(U)` |

- The projection check names the oldest projection version that emits every fact the block's checks read: 2 for every block of this version, whose binding check compares the schema hash as a byte array. An authorizer older than the token fails it and denies, instead of ignoring a fact it does not emit, which would make a `reject if` pass (`authorization/newer_projection`).
- The binding check has one alternative per policy, in policy order, `S` and `T` the server and tool of the policy and `H` the schema hash (section 3.6) of the schema it was compiled against, a byte array. The authorizer states `mcp:schema` for the called tool only (section 4.1), so the check passes exactly when the called tool is one of the block's tools with the schema it was compiled against. It has no tool guard and no listing alternative:
  - after the schema of a tool changes, calls and listings of the tool deny until the token is reissued;
    - `authorization/schema_drift`
    - `authorization/schema_drift_listing`
    - `authorization/schema_edit_kept`
  - tools without a policy are denied by the block, calls and listings alike: a caveat block removes the tools it does not name. In a grant block such a tool also has no right, which the authorizer's allow policy requires (section 7.3).
    - `authorization/caveat_removes_tool`
    - `authorization/caveat_removes_tool_listing`
    - `authorization/no_right`
- `D` in the expiry check is the expiry in UTC, truncated to whole seconds. A token or block is valid up to and including that second.
  - `authorization/at_expiry`
  - `authorization/expired`
  - `authorization/caveat_expired`

### 6.5 Guarded conditions

A condition of a constraint (section 5.4) with predicates `P` and expressions `E` is written:

- `exists`: `check if mcp:server($s), mcp:tool($t), ($s != S || $t != T) or P, E or mcp:listing(true)`, or `check if mcp:server($s), mcp:tool($t), ($s != S || $t != T) or P or mcp:listing(true)` when `E` is empty (the conditions of budgets, section 5.4).

  It passes for other tools, when the constraint holds, and for a listing (section 7.4).
- `reject`: `reject if mcp:server(S), mcp:tool(T), P, E`, or `reject if mcp:server(S), mcp:tool(T), P` when `E` is empty.

  Only calls of the tool can match it. It reads `mcp:arg` or `mcp:arg_container` facts, which a listing does not have, so it never fires for a listing.

  - `authorization/listing_ignores_optional`
  - `authorization/equals_required_listing`

`check all` is not used: in Biscuit it fails when nothing matches.

### 6.6 Rendering

The text of a block is what the Biscuit library renders for it (`block_source` in biscuit-python, `getBlockSource` in biscuit-wasm, `print_block_source` in biscuit-rust). The vectors were first generated with biscuit-python 0.4.0, on biscuit-rust 6.0.0, then with the Rust core on the same biscuit-rust, and now on biscuit-rust 7.0.0, each rendering the same text; they compare that text byte for byte; a different rendering in a later Biscuit release is a change of the profile, not of an implementation.

- Facts come first, then checks, each in the order written; each statement is on its own line, ends with `;`, and the text ends with a line feed.
- Strings are rendered `"` + the string + `"`, with nothing escaped. The parameter rule (section 5.2) is what keeps the text of a compiled block unambiguous.
- Integers in decimal, `-` for negatives; dates as `YYYY-MM-DDThh:mm:ssZ`; `true`, `false`, `null`; arrays as `[a, b]`; sets as `{a, b}`.
- The items of a set are rendered in the library's order, which is not the order of the values: integers in numeric order (`compilation/set_numeric_order`), strings in the order their symbols entered the token's symbol table (Biscuit's default symbols first, then the strings already in the token, then the others in code point order). The text of a caveat block therefore depends on the token it is appended to. Readers MUST accept the items of a set in any order.

### 6.7 Compressed tokens

This section is for every role that writes or reads a token's text: issuers and harnesses write it, authorizers and harnesses read it.

A token travels as text (an `Authorization: Bearer` header, an OAuth token response, a harness's configuration) in one of two forms:

- **plain**: the URL-safe base64 ([RFC 4648](https://www.rfc-editor.org/rfc/rfc4648), section 5) of the serialized Biscuit token, as the Biscuit library writes it;
- **compressed**: `leastward-deflate-2.` followed by the URL-safe base64, without padding, of a raw DEFLATE stream ([RFC 1951](https://www.rfc-editor.org/rfc/rfc1951): no zlib or gzip header) of the serialized token, compressed with the dictionary of version 2.

Both forms carry the same bytes: blocks, signatures and revocation ids do not change, nor does verification (section 7.1, step 1, after decoding). The compressed form is a text form only, the same in every authority mode (chapter 9).

**The prefix.** `leastward-deflate-`, a version in decimal digits, then `.`. A text that starts with a prefix is in compressed form; any other text is plain. `.` is not a base64url character, so no plain token starts with a prefix; it is allowed in a Bearer token ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) `b64token`).

**The dictionary.** The version names the preset dictionary of the stream. Version 2's is the file `compression/dictionary_2.bin` of the profile (next to this document), 13 445 bytes, SHA-256 `22701214938ddef6b930e295c007aa098b642be5c2f3fa9de8d229978cd92cbd`; its bytes are normative. A dictionary is never changed once published: another dictionary is another version of the compressed form, with its own file (`dictionary_3.bin`) and prefix (`leastward-deflate-3.`). Version 1, whose dictionary held the blocks of compiler 2, is no longer defined: its tokens are of a compiler this version refuses.

Note: the dictionary holds the serialized blocks (without signatures and keys) of a grant block and a caveat block of this version's compiler, for one tool with an argument of every type and a constraint of every type of section 5.4 in version 0.5 (budgets came later), required and optional, an expiry, an audience check and a user; the caveat block first, the grant block last, since DEFLATE codes nearer matches shorter. It was built by `python/leastward/scripts/generate_dictionary.py` in the source repository. A later compiler may write other blocks: version 2 then compresses less, but stays correct.

**Reading.** A reader MUST read both forms. It decodes a compressed form in this order; any failure is a token error of class `malformed_or_untrusted` (the token does not decode, section 10.8):

1. the version is one this profile defines (`2`, without leading zeros);
2. the rest of the text is URL-safe base64 without padding;
3. it inflates the stream with the version's dictionary: the stream ends (its last block is final), no data follows it, and the output is at most `MAX_TOKEN_BYTES`, 131 072 bytes, the cap of every token (section 7.1). A reader stops inflating past that size: raw DEFLATE expands up to about 1032 times, so a header line of 8 KB could otherwise expand to 8 MB.

The output is the serialized token, verified as section 7.1 says.

- `verification/compressed_grant`
- `verification/compressed_appended_block`
- `verification/compressed_unknown_version`
- `verification/compressed_corrupt`
- `verification/compressed_truncated`
- `verification/compressed_past_cap`

The dictionary is not authenticated: a stream compressed with another dictionary decompresses to other bytes, or not at all, which fail verification; it never yields a token that verifies falsely (`verification/compressed_other_dictionary`). A stream that refers to no byte of the dictionary decompresses the same with or without it, and is read as any other (`verification/compressed_without_dictionary`).

**Writing.** Issuers and harnesses SHOULD hand tokens out in compressed form, of the latest version this profile defines. The compressor, its level and its strategy are not normative: every level writes the same stream format, two compressors may write different streams for the same token, and a reader reads them all. Audit events identify a token by its revocation ids (section 10.2), never by its text.

## 7. Authorization

This chapter is for **authorizers**: resource servers (a gateway, or an MCP server that authorizes its own calls) that decide on calls and listings.

### 7.1 Verification

Before any method, the resource server verifies the token:

1. It decodes the token's text, in either form (section 6.7), and verifies its signature with the root key the deployment trusts for the token's root key id, and checks that this issuer may grant tools of the called server. The signature and the trust are the deployment's (Biscuit's and its configuration's), not the profile's; a failure, or a text that does not decode, is a token error.
2. **Size and shape**, read with the token, before any authorizer is built on it (section 7.5):
   - a serialized token of more than `MAX_TOKEN_BYTES` (131 072) bytes, in either form, is a token error of class `malformed_or_untrusted`, as a compressed form that inflates past it (section 6.7) (`verification/plain_past_cap`);
   - a token of more blocks than the deployment's limit (section 7.5) is a token error with the text below (class `too_costly`), read before step 1 verifies its signature: nothing about such a token is verified, whoever signed it.
     - `verification/blocks_at_limit`
     - `verification/blocks_past_limit`
     - `verification/blocks_past_limit_unknown_key`
   - a token holding a rule in any block, an expression of any block holding more than `MAX_EXPRESSION_OPS` operations, or more than `MAX_TOKEN_SYMBOLS` (4096) symbols summed over its blocks, is a token error with the text `the token's checks are too costly to evaluate; the token cannot be used` (class `too_costly`, section 10.8), before any check of the token is evaluated. The compiler writes no rule.
     - `verification/rule_appended`
     - `verification/expired_and_rule_appended`
     - `verification/ledger_rule_in_grant`
     - `verification/listing_rule_in_grant`
     - `verification/expression_at_cap`
     - `verification/expression_past_cap`
     - `verification/expired_and_expression_past_cap`
     - `verification/symbols_at_cap`
     - `verification/symbols_past_cap`
3. **Expiry and audience.** It runs an authorizer with only `time(now)`, `mcp:resource(U)` (`U` the canonical URI of the called endpoint, section 4.1) and the policy `allow if true`. Then, in this order:
   - when a failed check has the expiry shape (section 6.4) exactly, in any block, the token is expired: a token error with the text `token expired`. A time check of any other shape is not an expiry; the token is then refused at step 5 (`verification/expiry_other_shape`);
     - `verification/expired`
     - `verification/caveat_expired`
     - `verification/at_expiry`
   - when a failed check has the audience shape (section 6.4) exactly, in any block, the token is for another endpoint: a token error with the text `token is for another server`, as MCP authorization answers a token issued for another audience. A check on `mcp:resource` of any other shape is not an audience check; the token is then refused at step 5 (`verification/audience_other_shape`). Expiry is checked first (`verification/expired_and_other_audience`).
     - `verification/same_audience`
     - `verification/other_audience`
     - `verification/appended_other_audience`

   A holder can forge an expiry or audience failure in their own block; it only gets their own token refused.
4. **Compiler version.** When the authority block holds `lw:compiler` facts and none of them is an integer at least `MIN_COMPILER_VERSION` (3 in this version), it is a token error with the text `token compiled by an outdated issuer; get a new token`. A token without `lw:compiler` passes verification and is denied at listings and calls by the compiler check (section 7.3). Facts of appended blocks do not count. Expiry and audience are checked first.
   - `verification/expired_and_outdated`
   - `verification/other_audience_and_outdated`
   - `verification/outdated_compiler`
   - `verification/recent_among_versions`
   - `verification/without_compiler`
   - `verification/compiled_grant`
   - `verification/appended_compiler_does_not_renew`
   - `verification/appended_outdated_compiler`
5. **Recognized blocks.** Every statement of every block (section 8.1) MUST read back as compiler output, or it is a token error with the text `token block N was not written by a Leastward compiler; get a new token`, `N` the index of the first block that does not (class `unrecognized_lw_block`, section 10.8). A statement reads back when it is:
   - a check or a budget declaration that section 8.3 recognises in that block, read without the tools' schemas (no round trip): its shape, the parameter rules of its constraint type, and patterns that a grammar of section 5.5 writes;
   - in the authority block, a fact an issuer writes: `lw:compiler(N)`, `user(U)`, `right(S, T)`, `catalog(S)` or `catalog_index(true)`, `N` an integer and `U`, `S`, `T` strings.

   Biscuit renders strings unescaped, so a block whose symbols (section 7.5) hold `"` or a line break (a character of the parameter rule, section 5.2, other than `\`) does not read back, whatever its text: without them, each string of the rendered text is one string of the block and each statement one statement. The compiler writes neither.

   What a block that is not compiler output costs to evaluate has no bound this profile can state (one pattern of seven bytes takes about 100 ms to compile), and an authority block of recognised statements states no fact that only the authorizer states (the first table of section 2.2), which would pass the checks holders append. Holders attenuate a token with a compiler (section 6.2). Authorization stays defined on any token (sections 7.2 to 7.4): it does not rely on this step.
   - `verification/hand_written_check_appended`
   - `verification/pattern_outside_grammars`
   - `verification/pattern_bomb_appended`
   - `verification/join_bomb_appended`
   - `verification/quote_in_grant_string`
   - `verification/line_break_in_grant_string`
   - `verification/ledger_fact_in_grant`
   - `verification/ledger_fact_appended`
   - `verification/server_fact_in_grant`
   - `verification/tool_fact_in_grant`
   - `verification/time_fact_in_grant`
   - `verification/projection_fact_in_grant`
   - `verification/schema_fact_in_grant`
   - `verification/resource_fact_in_grant`
   - `verification/arg_fact_in_grant`
   - `verification/arg_container_fact_in_grant`
   - `verification/listing_fact_in_grant`
   - `verification/budgeted_grant`

A token error answers the request as unauthenticated (HTTP 401 at an HTTP endpoint), so the client gets a new token.

### 7.2 Reading the authority block

The resource server reads the authority block with authorizer queries, which see the authority block and the authorizer's own facts, never the facts of appended blocks:

- **granted tools** of a server: the `T` of every `right(S, T)` fact for that server whose `T` is a string (`authorization/appended_right_does_not_grant`);
- **user**: the value of the `user` facts, when there is exactly one distinct value and it is a string; otherwise none;
  - `verification/user_compiled`
  - `verification/user_absent`
  - `verification/user_two`
  - `verification/user_not_string`
  - `verification/user_appended_ignored`
  - `verification/user_appended_only`
- **catalog access** to a server: a `catalog(S)` fact for it, counted only for issuers the deployment trusts with catalog access;
  - `verification/catalog_granted`
  - `verification/catalog_other_server`
  - `verification/catalog_absent`
  - `verification/catalog_appended`
- **server list access**: a `catalog_index(true)` fact, likewise.
  - `verification/catalog_index_granted`
  - `verification/catalog_index_false`
  - `verification/catalog_index_string`
  - `verification/catalog_index_appended`

Catalog access lists every tool of a server and grants no call.

### 7.3 Authorizing a call

An authorizer authorizes a `tools/call` with:

- the facts of the projection (chapter 4), `mcp:resource` included, and `lw:ledger(true)` when it keeps a budget ledger (section 7.6);
- the authorizer check `check if lw:compiler($v), $v >= 3`, the minimum compiler version;
  - `authorization/outdated_compiler`
  - `authorization/without_compiler`
- the policies, in this order: `allow if mcp:server($s), mcp:tool($t), right($s, $t)`, then `deny if true` (`authorization/no_right`).

The deployment MAY add facts and rules of predicates that are not reserved (section 2.2), for example server-side state that its own checks read, and checks of its own; they see the authority block and the authorizer only.

The call is allowed when every check of the authorizer and of every block passes and the allow policy matches: a caveat block narrows what the grant block allows, and a required constraint denies a call without its argument.

Vectors:

- `authorization/caveat_allows_within`
- `authorization/caveat_narrows`
- `authorization/nested_below`
- `authorization/nested_missing_parent`
- `authorization/equals_required_missing`

It is denied otherwise, and also when the evaluation stops on an error: an expression that meets a value of a type it cannot compare (a `null` against a bound, a pattern applied to `null`) aborts the authorization, and so does a limit (section 7.5). An authorizer MUST treat any error of the authorization as a denial. A call with an unprojectable argument (section 4.5) is denied before any authorizer is built, and so is a call past the cost bound (section 7.5).

Facts written in an appended block are visible to that block's own checks only: they cannot pass a check of an earlier block, nor be read by the authorizer's policies.

Vectors:

- `authorization/appended_arg_fact_ignored`
- `authorization/appended_schema_fact_ignored`
- `authorization/appended_projection_fact_ignored`
- `authorization/appended_listing_fact_does_not_pass`
- `authorization/appended_listing_fact_after_caveat`
- `authorization/appended_right_does_not_grant`
- `authorization/appended_ledger_fact`
- `authorization/appended_ledger_fact_own_check`

When a failed check has the expiry shape, the call is answered as a token error (`token expired`), not as a refusal; otherwise, when a failed check has the audience shape, likewise (`token is for another server`). This repeats the checks of verification (section 7.1) at every call and listing: a token may expire after it was verified. Section 8.4 gives the reason of a refusal.

Vectors:

- `refusal/expired`
- `refusal/caveat_expired`
- `refusal/other_audience`
- `authorization/other_audience`

### 7.4 Listing

To list tools, the authorizer asks, per tool, whether it is allowed for some arguments, leaving the argument checks aside: the context facts of section 4.1 for that tool (no `mcp:arg`, no `mcp:arg_container`) and `mcp:listing(true)`, with the same check and policies as a call.

- The **listed tools** of a server are its granted tools (section 7.2) that pass this question. Tools removed by a caveat block, and tools whose schema changed since the token was compiled, are not listed.
  - `listing/hidden_by_caveat`
  - `listing/hidden_by_drift`
- **Unknown tools.** Before it authorizes a call, an authorizer SHOULD ask the listing question for the called tool, and answer a call of a tool the token does not list as a call of an unknown tool, so that a caveat block's removal of a tool does not tell the holder the tool exists. One case is answered as a refusal instead: when the tool is granted and the only failed checks of the listing question are binding checks that name that tool (with another hash: its schema changed), the reason is the schema change (section 8.4), so that the holder gets a new token. A failed binding check that does not name the tool is a block that removed it: the tool stays unknown. An authorizer that does not ask the question refuses such calls with the reasons of section 8.4.
  - `refusal/removed_tool_unknown`
  - `refusal/schema_drift_and_caveat`
  - `refusal/schema_drift_before_call`
  - `refusal/listed`
- An authorizer that forwards other methods than `tools/call` and `tools/list` to a server SHOULD require the token to list at least one tool of that server: its rights and its caveat blocks then still decide whether the token reaches the server, its audience having been checked at verification (section 7.1).

### 7.5 Limits

The number of Datalog steps an authorization may take is a deployment setting, not a conformance matter: one step per fact examined in a join and per operation or closure of an expression evaluated, counted over every run and query of one authorizer. The reference stops at 100,000 (`AUTHORIZER_MAX_STEPS`), about 2.4 times the steps of a block at the pattern cost bound of section 5.6, the costliest compiled shape measured, because Biscuit's default of 1,000 (biscuit-rust 7) is exceeded by a call on a grant of 64 tools. So is the time an authorization may take: the reference uses 200 ms (`AUTHORIZER_MAX_TIME`), about ten times `MAX_AUTHORIZATION_COST` on the reference machine, so that a host whose CPU quota pauses the process (down to about a tenth of a core) still authorizes calls within the cost bound; Biscuit's default of 1 ms is exceeded by a few pattern checks on a loaded host. The other limits of the Biscuit library (facts, iterations) keep their defaults.

Steps, unlike time, stop the same authorizations on every host. An authorization stopped at the step limit, or at another limit of the Biscuit library that does not depend on the host, is answered by where it stops: in the listing question (section 7.4) or a query of the authority block (section 7.2), the token is too costly (a token error of class `too_costly`, with its text of section 7.1); in the authorization of a call only, the call is denied, cause `cost`, with the text of the cost bound (section 8.4). An authorization stopped at the time limit is no decision on the token or the call, which may pass on a less busy host: the authorizer answers a transient server error with the text `the server is too busy to authorize this call; try again later` (the reference gateway: HTTP 503 and JSON-RPC error -32603) and records a call stopped there with cause `limit` (section 10.8). What bounds the work is deterministic: the compiler bounds the patterns of each block (section 5.6), the reader the cost of each call (below) and the steps; the time limit is a safety net.

**Blocks.** An authorizer MUST limit the number of blocks of a token, the authority block included, and read it before it verifies any signature (section 7.1). Biscuit verifies one signature per block, and anyone holding a token can append blocks signed with keys of their own choice: on the reference machine an ECDSA P-384 signature takes about 0.8 ms to verify, so a token at `MAX_TOKEN_BYTES` padded with 771 empty blocks took 0.6 s to verify, from any token a trusted issuer ever signed, an expired one too. The limit is a deployment setting: the reference uses `DEFAULT_MAX_TOKEN_BLOCKS` = 32, at most about 25 ms of signatures. The reference issuer hands out tokens of 2 blocks, the grant and the user's choices (section 9.1), and each attenuation adds one. A token past the limit is a token error of class `too_costly`, with the text of section 7.1.

The size and shape of a token are a conformance matter, read before any authorizer is built on it (section 7.1). A token holds at most `MAX_TOKEN_BYTES` = 131 072 serialized bytes, and every authorization loads it whole; a grant of 256 tools takes about 100 KB. It holds no rule: Biscuit runs a token's rules at every query, verification included, and the compiler writes none. It holds at most `MAX_TOKEN_SYMBOLS` = 4096 symbols, summed over its blocks (Biscuit's symbol table of each block, the strings and names it does not predefine): biscuit-rust interns them in time quadratic in their number when it builds an authorizer (55,000 distinct strings take seconds), and a grant of 2048 tools holds about 2,100.

**Cost of a call.** After the projection and before any authorizer is built, a call is priced with the cost model of section 5.6 and the values it sends. Each pattern check of the token for the called server and tool, in any block, costs, for each string value the projection gives at its path (at the path itself; beneath it for a check on the items of an array), `PATTERN_BASE_COST + PATTERN_CHARACTER_COST × L + INPUT_BYTE_COST × B`, `L` the characters of the pattern, `B` the UTF-8 bytes of the value, and `INPUT_BYTE_COST` = 2. A pattern check is a statement read back (section 8.3) as a typed string constraint whose condition holds `.matches(PATTERN)`: `email_in_domain`, `email_list_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`. A sum above `MAX_AUTHORIZATION_COST` = 2 100 000, twice `MAX_PATTERN_COST` and a tenth more (a grant and a caveat block at their item bounds, and the bytes of the values they read), denies the call (cause `cost`, section 8.4); a sum equal to it is authorized. Checks of other tools are not counted, their guard passing before their pattern is evaluated; a listing sends no values and is not priced. Like the compiler's estimate, the price is the same on every host. Biscuit compiles a pattern at each evaluation and runs it over the whole value: on the reference machine a pattern near `MAX_PATTERN_COST` takes about 15 ns per byte of its input, most patterns 1.5 to 3 ns. The compiler's item bound does not bound a call: a check runs on every item the call sends before `max_items` refuses it, so a call within the cost bound and past the item bound is denied by its checks.
- `refusal/call_past_cost_bound`
- `refusal/call_past_item_bound`
- `refusal/call_within_item_bound`
- `audit/call_past_cost_bound`

An expression of a token, in a check of any block, holds at most `MAX_EXPRESSION_OPS` = 128 operations, or the token is refused at verification (section 7.1). Operations are counted on Biscuit's form of the expression, its list of operations: a value, a unary operation (parentheses included) and a binary operation count one each; a closure, in which Biscuit puts the right side of a lazy `&&` or `||` and the body of `.all()` and `.any()`, counts one, plus the operations of its body. `$v >= 1 && $v <= 9` holds 8 operations, `$a == 0 || $a == 1 || ... || $a == 25` (26 comparisons) 128. The compiler writes at most 23 (`name_prefix` on the items of an array). The cap is read before the blocks are recognised (section 7.1), so that recognising a block never reads a long expression.

### 7.6 Budgets

An authorizer that keeps a **budget ledger** counts what the calls of a token spend, across calls. Its ledger holds one **total** per key, an integer; it is the authorizer's store (memory, a database, a service), not the token's: a token carries the limits, never what is left. An authorizer without a ledger refuses budgeted calls by their presence check (section 5.4) and skips this section.

**Declarations.** The declarations of a token are its `lw:budget` facts, wherever they come from: written in any block, a third-party block included (a rule cannot derive one: tokens hold no rule, section 7.1). For a call of the tool `T` of the server `S`, after the authorization allowed it (section 7.3), the authorizer reads every `lw:budget` fact among the facts of that authorization once it ran (in biscuit-rust, `Authorizer::dump()`; the authorizer states none, section 2.2), never from a block's rendered text, where a string of a holder's block could forge one:

- a fact of five terms, `lw:budget(I, S, T, PATH, MAX)`, whose `S` and `T` are those strings is a declaration of the call; one naming another server or tool is none (`budget/other_server_declaration`, `budget/holder_budget_other_tool`);
- a fact of any other number of terms denies every call of the token, cause `budget`, with the reason `token: a budget of the tool Q this server cannot read`, `Q` the quoted name of the called tool: which tool it limits cannot be read, and a budget is never ignored (`budget/four_terms`, `budget/six_terms`);
- in a declaration of the call, `I` MUST be an integer from 0 to the token's number of blocks less one, or the call is denied with the same reason (`budget/index_past_block_count`, `budget/string_index`); `PATH` MUST be the string `"calls"` or an array of strings and non-negative integers, and `MAX` an integer at least 0, or the call is denied, cause `budget`, with the reason `B: a budget of the tool Q this server cannot read`, `B` where block `I` comes from (section 8.4) (`budget/unreadable_path`, `budget/unreadable_limit`, `budget/negative_limit`). Declarations are read before any amount: a reason of `token` first, then the one of the smallest `I`;
- declarations naming one block `I` and one `PATH` are one entry, with the smallest `MAX` (`budget/hand_written_duplicate`).

A declaration counts against the block `I` names, whichever block wrote it. Naming another block can only tighten: every declaration holds, the smallest limit per key wins, a declaration binds only the tokens that carry its block, and facts are monotonic, so no block hides another's declaration (`budget/looser_limit_for_earlier_block`, `budget/tighter_limit_for_earlier_block`). A declaration counts with or without a presence check (`budget/declaration_without_presence_check`); without a ledger, no entry is read (`budget/declaration_without_presence_check_no_ledger`). The number of declarations is bounded by Biscuit's limit on facts.

**Entries.** Each declaration gives one **entry** of the call, ordered by `I`, then by key in the order of the code points of its text (the chain order; `"calls"` before an argument's path of the same block, `budget/one_block_order`):

- **key**: the canonical JSON (section 2.6) of the array `[R, S, T, PATH]`, `R` the revocation id of block `I` in lower-case hexadecimal (Biscuit's, the signature of the block), in its low-s form when the block is signed with an ECDSA key (P-256 or P-384): the signature's `s` replaced by `n − s` when it is greater than `n / 2`, `n` the order of the curve, encoded again in DER as Biscuit writes signatures. An ECDSA signature `(r, s)` also verifies as `(r, n − s)`, so whoever holds a token can write the other form of its last block's signature without any key, a copy with another revocation id; both forms give one key, and the copy spends against the original's totals (`budget/ecdsa_signed_block`, `budget/ecdsa_signature_flipped`). An Ed25519 signature has one valid form and is taken as is. Copies of a token share every key; two blocks never share one, and the key is never written in a block;
- **amount**: `1` for `"calls"`; else the projected value at `PATH` (chapter 4): an integer, in millionths on a `number` argument; `0` when the call has no argument at `PATH` (`budget/optional_absent`). A negative amount is denied before the ledger, cause `budget`, with the reason ``argument rejected: `P` is negative, and a budget of this token adds it up; send 0 or more``, `P` the path (section 8.6): it would lower the total (`budget/negative_amount`). A `null` amount is denied as an evaluation error, cause `evaluation_error`, with the reason of section 8.4 (`budget/null_amount`); a value of another type, as an unreadable declaration;
- **limit**: `MAX`;
- **expiry**: the authority block's: the latest date of the lines of its rendered text (section 6.6) that have the expiry shape (section 6.4) exactly, leading and trailing spaces and the final `;` left aside; none without such a line. Every token that can spend against the entry holds the authority block, and later blocks only shorten a token's life, so no token spends against the entry after it: the ledger MAY delete the entry then. A line forged by a string holding a line break can only be later than the block's real expiry, the earliest of its expiry checks, so an entry is kept longer, never deleted while a token can spend against it. The expiry of later blocks is not read (`budget/chain`, `budget/holder_without_expiry`, `budget/later_expiry_not_counted`, `budget/grant_without_expiry_holder_expiry`). An entry without expiry is kept, or deleted after a retention the deployment sets, counted from the entry's creation; a deployment that sets one accepts that the budgets of tokens without expiry start again after it (`budget/no_expiry`).

Vectors:

- `budget/total_number`
- `budget/total_integer`
- `budget/max_calls`
- `budget/no_expiry`
- `budget/chain`
- `budget/holder_without_expiry`
- `budget/later_expiry_not_counted`
- `budget/required_absent`
- `budget/without_ledger`

**Spending.** The authorizer then spends the entries, all or none: when every entry's total plus its amount is at most its limit, it adds every amount to its total; otherwise it changes nothing and denies the call, cause `budget`, with the reason of the first entry in chain order whose limit would be passed (section 8.4). The call is allowed when the spend succeeds. A total reaching its limit exactly is allowed (`budget/at_limit`).

- `budget/exhausted`
- `budget/calls_exhausted`
- `budget/holder_exhausted`
- `budget/holder_limit_above_grant`
- `budget/first_exhausted_in_chain_order`

An authorizer whose ledger cannot be reached denies the call, cause `ledger_unavailable`, with the reason `this server cannot count the token's budgets right now; try the call again later`: it never allows a budgeted call without spending it.

The amounts are spent when the call is allowed, before it runs, and never given back, even when the call fails: a call retried after a timeout spends twice.

**What follows.** A call spends against every budget of its chain, so:

- the budgets of the authority block are shared by every token narrowed from it: what they all spend never passes the grant's limits;
- a holder can read its budgets and tighten them, in a block it appends, offline: what is spent is known only from the refusals;
- a holder's budget never extends an inherited one: both hold (`budget/holder_limit_above_grant`);
- a budget counts from its block on: a holder's limit of 300 means 300 more, which the inherited totals may cut shorter;
- whether sub-agents share a budget depends on where its block is: tokens narrowed from one block holding a budget share its count; tokens with a budget block each have a count each.

A budget holds across the authorizers that share a ledger: authorizers with separate ledgers allow up to the limit each. Authorizers that accept the same token (replicas behind one endpoint, the workers of one server) MUST share one ledger. A token bound to an endpoint (its audience check, chapter 9) is accepted at that endpoint only; two authorizers in series (a gateway in front of a server that authorizes its own calls) each enforce the whole limit, and nothing is overspent.

## 8. Reading a block back

This chapter is for **readers**: implementations that describe a token to its holder, in the reason of a refusal (section 8.4) or in a listing (section 8.5). A reader reads blocks from their rendered text (section 6.6), by the grammar of this chapter. Nothing read back is used to allow a call: decisions are the authorizer's (chapter 7).

What a reader guarantees:

- it never fails, whatever the text of a block: what it cannot read is unrecognised (section 8.3);
- a reading changes no decision; it changes the class of a token error only for the token whose holder wrote the check (section 7.1);
- for the checks a compiler writes, the reading is exact: the compilation vectors give every statement's reading;
- for checks a holder writes, the reading is best effort: a check is read as a constraint only when the compiler writes that check for that constraint on the tool's schema (the round trip, section 8.3), and the values of a check are always quoted (section 8.6), so a block cannot write free text into a refusal or a listing.

### 8.1 Statements

The statements of a block are its text split at every `;` followed by a line feed (U+000A), each piece with leading and trailing white space removed, empty pieces dropped.

For a block written by a conforming compiler, the split is exact: every statement is one line, and no string in it holds `;` and a line break (section 5.2). For other blocks it is not: Biscuit does not escape strings, so a string holding `;` and a line break splits its statement, and a crafted string can read as other statements. Readers use the statements only to describe a token.

Vectors:

- `decompilation/statements_compiled_blocks`
- `decompilation/statements_split_inside_string`

### 8.2 Literals

The literals of a compiled statement:

```abnf
literal     = scalar / array / set
scalar      = string / date / integer / "true" / "false" / "null"
string      = DQUOTE *string-char DQUOTE
string-char = %x00-21 / %x23-D7FF / %xE000-10FFFF   ; anything but DQUOTE
date        = 4DIGIT "-" 2DIGIT "-" 2DIGIT "T" 2DIGIT ":" 2DIGIT ":" 2DIGIT "Z"
integer     = ["-"] 1*DIGIT
array       = "[" [scalar *(", " scalar)] "]"
set         = "{" [scalar *(", " scalar)] "}"
bytes       = "hex:" *(2LCHEX)                     ; in the binding check only
LCHEX       = DIGIT / %x61-66                      ; 0-9 a-f
```

A string literal is `"` followed by any characters but `"` up to the next `"`: the parameter rule makes this exact for compiled blocks. Its value is the text between the quotes, with nothing unescaped. A hand-written string holding `"` does not read as one literal. A date is the instant it names, in UTC; a date naming no instant (month 13, the 31st of a 30-day month, hour 24, second 60, year 0000), or an instant out of the range of section 2.5 (before 1970-01-01T00:00:00Z, or in a UTC year after 9999), is no literal, and a check holding one is unrecognised. The items of an array or a set are separated by `, ` exactly; the items of a set may come in any order (section 6.6). Biscuit renders an empty set `{,}`, which is not a literal, and an empty map `{}`, which reads as a set without items; neither is read as a constraint (section 8.3).

Vectors:

- `decompilation/quote_in_string`
- `decompilation/quote_in_set`
- `decompilation/invalid_date_literal`
- `decompilation/date_literal_before_1970`
- `decompilation/date_literal_after_year_9999`
- `decompilation/invalid_date_in_set`
- `listing/invalid_date_literal`

### 8.3 Recognised shapes

A **check** is a statement starting with `check if `, `check all ` or `reject if `. A reader recognises a check when its whole text matches one of the shapes below, tried in this order, each placeholder matching one literal; a placeholder written twice in a shape MUST match the same text twice (`decompilation/swapped_guard`).

| Kind | Shape | Reads as |
| --- | --- | --- |
| `expiry` | `check if time($t), $t <= DATE` | the expiry check |
| `compiler` | `check if lw:compiler($v), $v >= INTEGER` | the authorizer's compiler check |
| `projection` | `check if mcp:projection($v), $v >= INTEGER` | the projection check |
| `resource` | `check if mcp:resource(STRING)` | the audience check |
| `schema_binding` | `check if ` and one or more `mcp:schema(STRING, STRING, BYTES)` joined by ` or ` | the binding check: its (server, tool, hash) alternatives, in order; `BYTES` a byte array of 16 bytes (32 lower-case hexadecimal digits) |
| `constraint`, `required_array`, `required_argument`, `ledger` | a guarded condition (section 6.5) of the table below | below |

Vectors:

- `expiry`:
  - `decompilation/expiry_check`
  - `decompilation/strict_expiry`
- `compiler`:
  - `decompilation/compiler_check`
- `projection`:
  - `decompilation/projection_check`
  - `decompilation/projection_strict`
- `resource`:
  - `decompilation/resource_check`
- `schema_binding`:
  - `decompilation/schema_binding`
  - `decompilation/schema_binding_two_tools`
  - `decompilation/foreign_schema_hash`
  - `decompilation/schema_hash_as_string`
  - `decompilation/guarded_schema_binding`
  - `decompilation/schema_of_another_tool`

The guarded conditions, each in its `exists` form (written `exists`) or its `reject` form (`reject`); `E` is the expression of a typed string constraint (section 5.4):

| Condition | Reads as |
| --- | --- |
| `exists` `mcp:arg(PATH, $v)`, `$v == VALUE`; `reject` `mcp:arg(PATH, $v)`, `!($v == VALUE)` | `equals` |
| `exists` `mcp:arg(PATH, $v)`, `SET.contains($v)`; `reject` with `!(SET.contains($v))` | `one_of` |
| `exists` `mcp:arg(PATH, $v)`, `$v >= MIN`; `reject` with `!($v >= MIN)` | `at_least`, or `date_range` with `after` when `MIN` is a date |
| `exists` `mcp:arg(PATH, $v)`, `$v <= MAX`; `reject` with `!($v <= MAX)` | `at_most`, or `date_range` with `before` |
| `exists` `mcp:arg(PATH, $v)`, `$v >= MIN && $v <= MAX`; `reject` with `!($v >= MIN && $v <= MAX)` | `between` when both bounds are integers, `date_range` with both when both are dates; one date and one integer is unrecognised |
| `exists` `mcp:arg(PATH, $v)`, `E`; `reject` `mcp:arg(PATH, $v)`, `!(E)`; `reject` `mcp:arg($p, $v)`, `$p.starts_with(PATH), !(E)` | the typed string constraint of `E`; the last form on the items of an array |
| `reject` `mcp:arg($p, $v)`, `$p.starts_with(PATH), !SET.contains($v)` | `all_items_in` |
| `reject` `mcp:arg(PATH, VALUE)` | `forbid` |
| `reject` `mcp:arg(PATH, $absent)`, `$absent != null`; `reject` `mcp:arg_container(PATH, $absent_kind)` | `absent` |
| `reject` `mcp:arg(PATH_N, $item)`; `reject` `mcp:arg_container(PATH_N, $item_kind)` | `max_items` on `PATH_N` without its last step, with `max` that step, which MUST be an integer, `PATH_N` having at least two steps |
| `exists` `mcp:arg_container(PATH, $k)`, `$k == "array"` | `required_array`: the array at `PATH` is required |
| `exists` `mcp:arg(PATH, $v)`, without expression | `required_argument`: the argument at `PATH` is required (a required `total_at_most`) |
| `exists` `lw:ledger(true)`, without expression | `ledger`: the presence check of a budget of the guarded tool (section 5.4) |

Vectors:

- `reject` `mcp:arg(PATH_N, $item)`; `reject` `mcp:arg_container(PATH_N, $item_kind)`:
  - `decompilation/max_items_string_step`
- `reject` `mcp:arg(PATH, $absent)`, `$absent != null`:
  - `decompilation/absent_without_null_exclusion`

The guard's `S` and `T` MUST be strings and `PATH` a non-empty array whose steps follow the path rules of a constraint (section 5.2): string steps under the parameter rule, integer steps from 0 to 2^53 − 1. This holds for the `PATH` of `required_array` and `required_argument` too; a path with any other step cannot name an argument, and the check is unrecognised (`decompilation/required_array_boolean_step`, `decompilation/required_array_negative_index`). Then:

- **Required.** The `exists` form reads as required, the `reject` forms as optional; the items form of a typed string constraint reads as optional, since whether its array is required is the separate `required_array` check.
- **Patterns.** `E` is `$v.matches(PATTERN)`, the `name_prefix` expression with its pattern, or `$v.length() <= N` (`max_length`). A `PATTERN` reads as the typed string constraint whose normalised parameters build exactly that text (section 5.5): `email_in_domain`, `email_list_in_domain` (not in the items form), `url_host_in` or `path_beneath` for `.matches`, `name_prefix` for its own expression. There is at most one; when there is none, the check is unrecognised. So only patterns a compiler writes are recognised. A `url_host_in` pattern whose scheme part is optional reads with `default_scheme` its first scheme.
- **Units.** With the tool's schema, a value or bound read as an integer at a path whose node (section 3.4, in the normalised schema; for `all_items_in`, the node of `items`) has `number` in its type set is divided by 10^6, exactly: the value in real units. Without the schema, values stay in projected units (`decompilation/projected_units_without_schema`). In the JSON form, a bound read back is written as an integer when integral, else as its shortest decimal string (`compilation/at_most_number_canonical_readback`); a value (`VALUE`, the items of `SET`) that is not integral is the binary64 nearest to it (section 11.3). The round trip below compiles that binary64 value: a value binary64 cannot hold, such as 9223372036854.775807, compiles to another statement, and the check is unrecognised (`decompilation/number_value_beyond_binary64`, `decompilation/number_value_beyond_binary64_without_schema`).
- **Parameters.** The constraint read back MUST satisfy the parameter rules of its type (sections 5.2 and 5.5), else the check is unrecognised: a hand-written string holding `\` or a line break matches a shape but is not read as a constraint (`decompilation/backslash_in_string`). A value read back (`VALUE`, the items of `SET`) is a string, an integer, a boolean or a date, and a set is not empty and of one kind: strings and dates, integers, or booleans (`decompilation/mixed_kind_set`); a date among strings keeps its kind, written after them (section 11.3); a bound (`MIN`, `MAX`) is an integer or a date, both bounds of one kind. Any other literal (`null`, an array, a string or boolean bound such as `$v >= "5"`) makes the check unrecognised.
  - `decompilation/string_bound`
  - `decompilation/boolean_bound`
  - `decompilation/date_and_integer_bounds`
  - `decompilation/null_value`
  - `decompilation/array_value`
  - `decompilation/forbid_null`
  - `decompilation/empty_set`
  - `decompilation/empty_map`
- **Round trip.** With the tool's schema, a check is read as a constraint only when compiling that constraint for that tool and schema (sections 5 and 6.5) writes the same statement among its statements, sets compared as sets; otherwise the check is unrecognised. So a holder's check that matches a shape at a node of another type, or that no compiler writes there, is not described as a constraint it does not enforce. The checks of a block whose binding check names the tool with another hash (its schema changed, section 7.4) are read without the round trip: they were compiled against another schema, and section 8.4 leaves their messages out. Without the schema, a check is read as written.
  - `decompilation/shape_on_another_type`
  - `decompilation/shape_on_another_type_without_schema`
  - `refusal/one_of_date_and_string`
  - `refusal/all_items_in_object_item`

**Declarations.** A statement `lw:budget(I, S, T, PATH, MAX)` (section 5.4) read in the block of index `I`, `S` and `T` strings and `MAX` an integer, is of kind `budget` (`decompilation/budget_of_its_block`): `max_calls` with `max` `MAX` when `PATH` is the string `"calls"`, else `total_at_most` on `PATH` with `max` `MAX` (in real units as a bound, above) and `required` false: whether its argument is required is the separate `required_argument` check. The constraint read back follows the rules above, its parameters and the round trip included (the compiler writes the same declaration); otherwise the statement is unrecognised. A declaration stating another block than the one read, or of another number of terms, is unrecognised, among the block's other statements, though the authorizer counts it (`decompilation/budget_of_another_block`, `decompilation/budget_four_terms`). Other facts are not read.

- `decompilation/budget_without_schema`
- `decompilation/budget_index_path`
- `decompilation/budget_other_string_path`
- `decompilation/budget_negative_calls`
- `decompilation/budget_on_string_argument`
- `decompilation/budget_on_string_argument_without_schema`

A check that matches no shape, or whose values fail these rules, is **unrecognised**: it is never read as a constraint.

Vectors:

- `decompilation/unguarded_check`
- `decompilation/without_listing_alternative`
- `decompilation/binding_with_condition`
- `decompilation/foreign_pattern`
- `decompilation/backslash_in_string`

A recognised check says what the check does, not who wrote it: any holder can append a block with the same text. The compilation vectors give, for every statement of every compiled block, what it reads back as (`expected.recognized`: `kind`, then `server` and `tool`, `path`, `constraint` in its JSON form, `bindings` (per alternative: server, tool, hash in lower-case hexadecimal), as they apply), and the decompilation vectors do the same for checks no compiler writes.

### 8.4 Refusal reasons

An authorizer that refuses a `tools/call` tells the agent why, in the text of the tool error, in plain words: what is wrong, the value sent, how to fix the call, and which block refused it, so that the model knows what it may change. Parameters and values are quoted (section 8.6), so a block written by another holder cannot turn the reason into instructions. The texts of this section are normative as the vectors pin them, byte for byte. An allowed call has no reason (`refusal/allowed`).

**Failed checks.** A denied call gets one message per failed check, in the order Biscuit reports them: the authorizer's checks, then the checks of block 0, block 1, and so on, each block in its order (`refusal/several_reasons_capped`). Biscuit renders string literals unescaped, so a literal in a check can read as more failed checks in a text that lists them; those are not failed checks, and the check that holds the literal is one (`refusal/forged_failed_check`). A check of a block whose binding check names the called tool and failed is left out when it reads as `constraint`, `required_array` or `required_argument`: it was compiled against another schema, and its values would be read in the wrong units (`refusal/schema_drift`). Repeated messages are written once.

Each message starts with where the check comes from: `server` for the authorizer, `issuer grant` for block 0, `attenuation block N` for block `N` (`refusal/from_attenuation_block`), then `: ` and:

| Check | Message |
| --- | --- |
| unrecognised | `this check failed: Q`, `Q` the quoted check |
| `constraint` | the constraint's explanation (section 8.7), with the argument's value at its path in the call |
| `compiler` | `the token was compiled by an outdated issuer; get a new token` |
| `projection` | `the token needs a newer version of this server's authorizer` |
| `schema_binding` naming the called tool (server and tool) | `the schema of the tool Q changed since the token was issued; get a new token`, `Q` the quoted tool name |
| `schema_binding` not naming it, the tool granted | `only the tools Q are allowed`, `Q` the quoted list of the tool names of all its alternatives, in order, those of other servers included |
| `schema_binding` not naming it, the tool not granted | none |
| `required_array`, `required_argument` | `` `P` is missing; this token requires it `` |
| `ledger` | `the token budgets the tool Q, and this server keeps no budget ledger to count it`, `Q` the quoted tool name of its guard (`budget/without_ledger`) |

A failed `expiry` or `resource` check gets no message: the call is a token error (section 7.3). The tool is **granted** when the allow policy matched: Biscuit reports whether it did with the failed checks. A tool without a right fails the binding check of the grant block, and of any block that does not name it, but its reason is that the token does not grant it (below). The `compiler` and `projection` checks, and a binding check that does not name the called tool, pass for every tool the token lists, and the allow policy matches for it, so these messages and `the token does not grant the tool` are given at a call only by an authorizer that does not ask the listing question first (section 7.4).

Vectors:

- unrecognised:
  - `refusal/unrecognized_check`
- `compiler`:
  - `refusal/outdated_compiler`
- `projection`:
  - `refusal/newer_projection`
- `schema_binding`:
  - `refusal/schema_drift`
  - `refusal/schema_drift_before_call`
  - `refusal/removed_tool`
  - `refusal/no_right`

The messages are joined by line feeds into at most `REASON_LENGTH` = 300 characters:

1. the first message is cut to `L` characters when longer: its first `L − 3` characters, then `...`; `L` is `300 − len("\n(and M−1 more)")` when there are `M` > 1 messages, and 300 for a single message;
2. each next message, the `k`-th of `M` (from 2), is appended after a line feed when the text, the line feed, the message and, if messages remain after it, `\n(and R more)` (`R` the number remaining after it) fit in 300 characters; otherwise the text ends with `\n(and R' more)`, `R'` the number of messages not written, and no further message is tried.

**Other denials.** Four denials get a fixed text instead of messages, tried in this order:

1. stopped at the time limit (section 7.5), a transient error rather than a refusal: `the server is too busy to authorize this call; try again later`;
2. stopped at the step limit or another limit that does not depend on the host (section 7.5): `the call is too large for the token's checks; send fewer items per call`, as a call past the cost bound;
3. stopped on an evaluation error (a value a check cannot compare): `an argument has a value the token's checks cannot compare (a null, or another type than the check's); send a value of the type the check expects` (`refusal/null_numeric_bound`);
4. denied without a message, the allow policy not matching (the token has no right for the tool): `the token does not grant the tool Q`, `Q` the quoted tool name (`refusal/no_right`).

What stopped the evaluation is the kind of the error the Biscuit implementation reports, never a text found in its message: a message listing failed checks quotes their sources, whose string literals a holder writes. A failed check holding the text of a limit or of an evaluation error is a failed check like any other (`refusal/limit_text_in_check`, `refusal/type_error_text_in_check`).

**Calls past the cost bound** (section 7.5) are refused before any check, after the projection, with `the call is too large for the token's checks; send fewer items per call`.

**Unprojectable arguments** (section 4.5) are refused before any check, with one text per code, `P` the argument's path (section 8.6) and `TYPES` its node's type set in code point order joined by ` or `:

| Code | Reason |
| --- | --- |
| `wrong_type` | ``argument rejected: `P` must be of type TYPES, as the tool's schema says`` |
| `too_precise` | ``argument rejected: `P` has more than 6 decimals`` |
| `out_of_range` | ``argument rejected: `P` is out of the range the token's checks can compare`` |
| `invalid_date_time` | ``argument rejected: `P` must be an RFC 3339 date-time with an offset, e.g. 2026-01-01T12:00:00Z`` |

Vectors:

- `wrong_type`, whatever the constraint on the argument:
  - `refusal/null_value`
  - `refusal/container`
  - `refusal/non_integral_for_integer`
  - `refusal/forbid_string_for_integer`
  - `refusal/forbid_null`
  - `refusal/max_items_scalar`
  - `refusal/max_items_object`
  - `refusal/max_items_null`
  - `refusal/all_items_in_nested`
  - `refusal/email_in_domain_items_scalar`
- `too_precise`:
  - `refusal/too_precise`
- `out_of_range`:
  - `refusal/out_of_range`
  - `refusal/date_before_1970`
- `invalid_date_time`:
  - `refusal/invalid_date_time`

**Budgets** (section 7.6). A call the ledger refuses gets one message, of the first entry whose limit would be passed, after where the block its declaration names comes from (`B`, as for a failed check, block `I`):

- `max_calls`: `B: budget exhausted: at most LIMIT calls of this tool, SPENT made`;
- `total_at_most`: ``B: budget exhausted: `P` at most LIMIT in total over calls, SPENT spent, this call AMOUNT``;

`LIMIT`, `SPENT` (the entry's total before the call) and `AMOUNT` written as bounds are (section 8.6): divided by 10^6 on a `number` argument, in real units. The reasons of a negative amount, an unreadable declaration and an unavailable ledger are those of section 7.6.

A token error (an expired token, or one for another endpoint, section 7.3) is not a refusal: its text is that of section 7.1.

### 8.5 Listings

A server MAY show the token's constraints in `tools/list`, so that the model's first call already satisfies them. The listing stays informational: calls are still authorized against the token. It has two parts, each on by default, which the operator can switch off: a suffix to each tool's description, and JSON Schema keywords added to a copy of each tool's `inputSchema`. Its inputs: the token, the server, the tools the token lists (section 7.4), in the server's order, and a maximum length for the suffix, `DESCRIPTION_MAX_LENGTH` = 600 characters by default.

Vectors:

- `listing/description_off`
- `listing/keywords_off`
- `listing/description_capped`

**Reading the token.** For each block, its checks (section 8.3) are read with the schemas of the listed tools:

- a recognised check counts when it is guarded to a listed tool of this server: `constraint` checks give the tool's constraints, in order, and `required_array` and `required_argument` checks its required arguments; other kinds, and checks of other tools, are ignored (`listing/other_tool_constraints`);
- a declaration (section 8.3) of a listed tool of this server gives a budget among the tool's constraints, in order after the checks of its block;
- an unrecognised check cannot be tied to a tool: the token then **has other checks**;
  - `listing/unrecognized_check`
  - `listing/unrecognized_check_hides_tools`
- block 0, and appended blocks made of checks and declarations only, are read; the checks of an appended block holding another fact, or a rule, are not, and count as unrecognised. A block's own facts and rules can make its checks pass on every call, so their checks would be listed without being enforced (`listing/block_with_facts_not_read`); no check reads a declaration (`listing/budget_in_caveat`).

A typed string constraint on the items of an array (`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`), read as optional, is required when its array is (`listing/array_constraints`); a `total_at_most`, when its argument is. `max_calls` limits the tool, not an argument: it is listed as a path of its own, the empty path, in order of first appearance with the arguments' paths. A budget shows its limit, not what is left: an exhausted tool is listed as any other (`listing/budgets`). A tool with no constraint, no required array, and a token without other checks, is listed as the server lists it (`listing/unconstrained`).

**Limits.** Per argument path, in order of first appearance, the constraints' keywords are intersected:

| Constraint | Keyword |
| --- | --- |
| `equals` | `const`, the value; none for a date-time value |
| `one_of` | `enum`, the values in the order of section 8.6; none when one is a date-time |
| `at_most`, `at_least`, `between` | `maximum`, `minimum`, or both |
| `all_items_in` | `items.enum`, the values in the order of section 8.6; none when one is a date-time |
| `max_items` | `maxItems` |
| `total_at_most` | `minimum` 0 and `maximum`: no call passes them, whatever was spent |
| others | none: a `pattern` may be read differently by a validator's engine, `maxLength` counts characters where the check counts bytes, a string comparison of date-times would be stricter than the instants, and `absent` passes `null`, which a keyword forbidding the member would refuse |

Numbers are written as JSON numbers: integral values as integers, others as the nearest binary64. Intersections: the smallest `maximum` and `maxItems`, the largest `minimum`, the values of `const` and `enum` in common, kept in the order of the first list (equality of JSON values: `1` equals `1.0`, not `true`). The argument is required when one of its constraints is.

Vectors:

- `listing/bounds_intersected`
- `listing/enum_intersected`
- `listing/const`
- `listing/enum_value_order`

**Keywords.** When keywords are on and the tool's `inputSchema` is an object, a copy gets:

- for each required array and each required argument, its name added to `required` at every step of its path (a `required` array created when absent, left alone when not an array);
- for each argument, its limits next to its own keywords: `maximum` and `maxItems` the smaller of both, `minimum` the larger; values intersected with the argument's own `const` or `enum`, written as `const` when one is left, `enum` when several, nothing when none; item values likewise in `items` (created when absent).

Keywords are written only where every step of the path is a string and goes through `properties` of a **plain object schema** (`type` exactly `"object"`, none of `$ref`, `anyOf`, `oneOf`, `allOf`), the step's value being an object; the argument itself may be anything, a nullable `anyOf` included. Keywords are never stricter than the token.

Vectors:

- `listing/nested_required`
- `listing/nullable_argument`
- `listing/ref_path_described_only`
- `listing/server_keyword_kept`
- `listing/numeric_bounds`

**Description.** The lines, in order:

- per argument path in order of first appearance, the description of each of its constraints (section 8.7), repeated lines written once; a typed string constraint gets ` (every item)` when the argument's node in the normalised schema has the type set `{array}`, `null` aside;
- after a path's lines, when its values or item values have nothing in common: `` `P`: no value passes every limit of this token `` (`listing/no_common_value`);
- last, when the token has other checks: `this token has other checks that may refuse some calls`.

When there is at least one line, the suffix is `Limits of this token (calls outside them are refused):` followed by each line as `\n- ` and the line, within the maximum length: before adding a line, when the text with it, plus `\n- (and R more)` if `R` > 0 lines remain after it, would be longer than the maximum, the suffix ends with `\n- (and R' more)`, `R'` the lines not written. The suffix follows the tool's description after a blank line (`\n\n`), or is the whole description when the tool has none or an empty one.

Vectors:

- `listing/tool_without_description`
- `listing/singular_counts`
- `listing/string_grammars`
- `listing/forbid_and_email_list`
- `listing/absent_and_default_scheme`

### 8.6 Quoting

- A **path** in a text is written from its steps: a string step as it is, after a `.` unless it is the first; an integer step as `[` the index `]`. `["filter", "limit"]` is `filter.limit`, `["to", 1]` is `to[1]`.
- A **quoted value** `Q` is the value's text, cut to `QUOTE_LENGTH` = 80 characters by keeping its first 77 and appending `...` when longer. The text of the value is:
  - a string: JSON, with `"`, `\`, the characters below U+0020 and U+007F (DEL) escaped (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, others as `\u00xx`), and every character above U+007F escaped as `\uxxxx` in lower-case hexadecimal (characters beyond U+FFFF as their UTF-16 surrogate pair);
    - `refusal/wrong_value`
    - `refusal/wrong_value_long`
    - `refusal/value_with_del`
  - a number: written by its value, not its JSON text, positionally (no exponent), integral values without a fraction or a point, others with the shortest digits that give the value (section 2.4);
    - `refusal/number_written_by_value`
    - `refusal/number_without_exponent`
    - `refusal/number_units`
  - `true`, `false`, `null`;
  - a date-time read back from a block: `YYYY-MM-DDThh:mm:ssZ`, unquoted (`refusal/date_range`);
  - a list or a set: `[`, the texts of its items joined by `, `, `]`, the whole text then cut as one value (items are not cut on their own); the items of a set ordered: booleans (`false` first), numbers in numeric order, strings in code point order, date-times in time order.
    - `refusal/one_of`
    - `refusal/one_of_numeric_order`
    - `refusal/one_of_string_order`
- A **count** is `1 byte`, `N bytes`, `1 item`, `N items`, `1 call`, `N calls`.

An object or an array of the call is never quoted: the texts of section 8.7 ask for a single value instead.

### 8.7 Descriptions and explanations

Each constraint has a **requirement** `R`, a **description** for listings, and an **explanation** of a violation for refusals. `P` is its path (section 8.6), `Q(x)` the quoted `x`.

| Type | Requirement `R` | Hint |
| --- | --- | --- |
| `equals` | `equal to Q(value)` | |
| `one_of` | `one of Q(values)` | |
| `at_most` | `at most Q(max)` | |
| `at_least` | `at least Q(min)` | |
| `between` | `between Q(min) and Q(max)` | |
| `date_range` | `a date-time at or after Q(after)`, `a date-time at or before Q(before)`, or `a date-time between Q(after) and Q(before)` | |
| `all_items_in` | `one of Q(values)` | |
| `email_in_domain` | `one bare email address in DOMAINS` | `send one bare address per item or argument, e.g. name@D` |
| `email_list_in_domain` | `bare email addresses in DOMAINS, separated by commas` | `e.g. name@D, other@D` |
| `url_host_in` | `a URL (SCHEMES[, or without a scheme for DEFAULT]) on DOMAINS[, port PORTS], without user info` | `e.g. URL` |
| `path_beneath` | `` Q(root) or an absolute path beneath it, without `.` or `..` segments, `//`, `\` or a trailing slash `` | `e.g. Q(example)`, the example `/name` for the root `/`, else the root followed by `/name` |
| `name_prefix` | `` a name starting with Q(prefix), made of letters, digits, `.`, `_`, `/` and `-`, without `..`, `//` or a `.lock` suffix `` | `e.g. Q(prefix + "name")` |
| `max_length` | `at most COUNT long (UTF-8)`, `COUNT` in bytes | `shorten it` |
| `total_at_most` | `at most Q(max) in total over calls` | |
| `max_calls` | `at most COUNT`, `COUNT` in calls | |

`DOMAINS` is the domains (or hosts) joined by ` or `, followed by ` (or a subdomain)` with `include_subdomains`; `D` the first domain; `SCHEMES` the schemes joined by ` or `; `DEFAULT` the default scheme, the part in brackets only with `default_scheme`; `PORTS` the ports joined by ` or `, the part in brackets only when the constraint lists ports; `URL` is the first scheme, `://`, the first host, `:` and the first port only when the pattern refuses the URL without one, then `/`.

**Description.** `` `P`: R ``, then ` (every item)` where section 8.5 says, then ` (required)` or ` (when present)`; for `path_beneath`, followed by `; holds only if the server does not follow symlinks out of Q(root)`. Five types have their own: `all_items_in`: `` `P`: every item one of Q(values) ``; `forbid`: `` `P`: anything but Q(value) ``; `max_items`: `` `P`: at most COUNT ``, `COUNT` in items; `absent`: `` `P`: must be left out ``; `max_calls`: `R of this tool`.

**Explanation** of a violation, `V` the argument's value: `` `P` = Q(V) is not R; HINT ``, `; HINT` only where the table gives a hint. These cases take precedence, in this order:

- missing (a step of the path absent from the call's arguments): required, `` `P` is missing; this token requires it: R ``; optional, and `all_items_in`, which has no required form, `` `P` must be R `` (`refusal/missing_required`);
- `null`: `` `P` is null; it must be R ``;
- an array, for a constraint on items (`all_items_in` and the typed string constraints but `email_list_in_domain` and `max_length`): the first item that is not accepted, as `` `P[i]` = Q(item) is not R; HINT ``, or that is an object or an array, as `` `P[i]` must be a single value: R ``, unquoted; when every item is accepted, `` `P`: every item must be R ``;
  - `refusal/all_items_in`
  - `refusal/all_items_in_date_times`
  - `refusal/email_in_domain_items`
- another object or array: `` `P` must be a single value: R ``;
- for a typed string constraint, a string it accepts (the denial came from another check): `` `P` must be R ``. The value and bound constraints have no such case: a value they would accept still gets the common case.

Vectors of the common case:

- `refusal/at_least`
- `refusal/between`
- `refusal/email_in_domain`
- `refusal/email_in_domain_subdomains`
- `refusal/email_list_in_domain`
- `refusal/url_host_in`
- `refusal/url_host_in_default_scheme`
- `refusal/path_beneath`
- `refusal/name_prefix`
- `refusal/max_length`
- `refusal/optional_violation`

A typed string constraint **accepts** a string its grammar accepts (section 5.5; `max_length`: at most `N` UTF-8 bytes). For the items of an array, `all_items_in` accepts an item equal to one of its values as a JSON value (numbers by value, booleans only as booleans), a date-time string when it names the same instant, in whole seconds, as a value.

Budgets are never a failed check: their refusals are those of sections 7.6 and 8.4. Three types explain differently: `forbid`: an object or array, `` `P` must be a single value ``; otherwise `` `P` = Q(V) is forbidden `` (`refusal/forbid`). `max_items`: an array of `K` items, `` `P` has COUNT_K, more than N; send at most N, in several calls if needed ``; otherwise `` `P` must have at most COUNT_N `` (`refusal/max_items`). `absent`, whatever the value: `` `P` must be left out; this token does not allow it `` (`refusal/absent`, `refusal/absent_object`).

## 9. Authority modes

An authority mode says where a token's rights come from: who signs the authority block, what it may hold, and what the authorizer adds. Everything else (the projection, the caveat blocks, authorization, refusals, listings) is the same in every mode. This version has one mode, the issuer mode; the JWT-bound mode (section 9.2) is specified at the level of its design and not yet part of conformance.

### 9.1 Issuer mode

The authority block is a grant block (section 6.1), signed by an **issuer** with a key the resource server trusts, under the key's root key id. The issuer is the root of authority: it decides which tools of which server a user may call, compiles them against the tools' schemas, and hands the token to the user's client. A token's rights are the `right` facts of its authority block (section 7.2); appended blocks only narrow them.

- An issuer SHOULD bind each token to one endpoint with the audience check (section 6.4), `check if mcp:resource(U)`, `U` the canonical URI of the server the token is for, as MCP authorization requires. Without the check, a token is accepted by every resource server that trusts the issuer for its tools' server. A token bound to another endpoint is a token error (section 7.1).
- An issuer MAY append caveat blocks of its own before it hands the token out (the user's choices on a consent page, for example). When it does, it hands out only the token that ends with those blocks: the token as it was before them MUST NOT leave the issuer, since any holder of it could drop the restrictions. Its `token_issued` event records them (section 10.3).
- Which issuers a resource server trusts, for which servers, is the deployment's (section 7.1, step 1).

**Catalog tokens.** An issuer compiles policies against the tools' current schemas, so it reads them from the resource servers, with tokens of its own that grant no call:

- a **catalog token** for a server `S` has an authority block holding `catalog(S)` and an expiry check (section 6.4), and nothing else. A resource server that trusts the issuer with catalog access lists every tool of `S` for it (section 7.2) and allows no call, since the token has no `right` fact;
- a **server list token** has `catalog_index(true)` instead. It lets the issuer ask a deployment that fronts several servers (a gateway) which of them trust the issuer; how the deployment answers (the reference gateway's `GET /servers`) is not specified here, only how the fact is read (section 7.2).

An issuer SHOULD give them a short lifetime (the reference: minutes), and never hands them out. Resource servers count catalog facts only for issuers trusted with catalog access, and only in the authority block (section 7.2).

Vectors:

- `verification/catalog_granted`
- `verification/catalog_other_server`
- `verification/catalog_index_granted`
- `audit/issued_catalog`
- `audit/issued_catalog_index`

### 9.2 JWT-bound mode

Status: specified, not yet implemented. This section has no vectors and is not part of conformance to this version; its details (the header carrying the Biscuit, the forms of `cnf` accepted, the scope map) come with its implementation, in a later profile version.

In this mode, the operator's own authorization server is the root of authority, and no Leastward issuer runs. A client presents two tokens:

- a **JWT access token** ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) issued by the operator's authorization server, whose scopes grant tools, and which is key-bound: its `cnf` claim ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)) holds the agent's public key (`jwk`, an Ed25519 OKP key) or its thumbprint (`jkt`, [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638), as DPoP uses it);
- a **Biscuit** whose authority block is signed by that key, and which can only subtract.

**Binding.** The Biscuit's authority block holds `lw:bound_jwt(J)`, `J` the JWT's `jti`, and is verified with the key of the JWT's `cnf`, not with a configured issuer key. The resource server verifies the JWT as its deployment says (signature, issuer, audience, expiry), then the Biscuit with that key, and accepts the pair only when the authority block holds exactly one `lw:bound_jwt` fact, equal to the JWT's `jti`.

**Rights.** The authority block grants nothing: besides `lw:bound_jwt` and `lw:compiler`, it holds checks only, written as a caveat block's (section 6.2). The resource server MUST refuse a Biscuit whose authority block holds any other fact of a reserved predicate (section 2.2), or a rule: the agent signs that block, and the authorizer's allow policy reads `right` facts of the authority block. Instead, the authorizer adds, as its own facts:

- `right(S, T)` for each tool the JWT's scopes grant, through a map from scopes to tools that the operator configures (or per-tool scopes, once MCP defines them);
- `user(U)`, `U` the JWT's `sub`.

The projection, the checks of every block, the policies of section 7.3, listings and refusals are those of the issuer mode.

**Lifecycle.** Expiry, refresh and revocation are the JWT's: an expired JWT is a token error. The Biscuit may carry its own, shorter expiry (section 6.4).

**Theft.** A stolen pair grants no more than the pair: its blocks still apply. A stolen JWT alone is refused, since no Biscuit bound to it can be signed without the key. The agent's private key stays with the agent that holds the JWT: a sub-agent receives the pair with blocks appended for it, never the key, with which it could sign a new Biscuit without those blocks.

**Without `cnf`.** A resource server MAY accept a JWT that is not key-bound, with an optional Biscuit that restricts it, where theft resistance is not needed. This is a weaker variant: whoever holds the JWT can drop the Biscuit.

Audit events of this mode have `token.mode` `jwt_bound` and `token.jti`, the JWT's `jti` (section 10.2).

## 10. Audit events

This chapter is for **emitters**: issuers, authorizers and harnesses (programs that append caveat blocks for agents) that record what they do with tokens. Each event is one JSON object, built the same way by every emitter, so that the delegation chain of a token and every decision on it can be read back from the events alone, whatever wrote them. How events are stored or sent is the deployment's (section 10.9).

### 10.1 Kinds

| Kind | Emitted by | When |
| --- | --- | --- |
| `token_issued` | an issuer | it signs a token |
| `block_appended` | a harness | it appends a caveat block to a token |
| `listing_served` | an authorizer | it answers `tools/list` |
| `call_decided` | an authorizer | it decides on a `tools/call` (section 10.6) |
| `token_rejected` | an authorizer | a request carries a token it rejects (section 10.8) |
| `request_rejected` | an authorizer | it refuses a request with a verified token before any decision, because the request cannot be read safely (section 10.9) |

An event has exactly the members this chapter gives it; their order is free. The `audit` vectors give, for each case, the event an emitter builds from the case's input, and compare it as a JSON value.

### 10.2 Common members

Every event has:

- `event`: its kind;
- `at`: the time of the event, RFC 3339 in UTC: `YYYY-MM-DDThh:mm:ss.sssZ`, milliseconds truncated, not rounded (`audit/call_allowed`, whose time is `2026-06-01T00:00:00.123456Z`);
- `emitter`: an object with `kind` (`issuer`, `gateway`, `server` for an MCP server that authorizes its own calls, or `harness`), `name` and `profile` (`"0.4"`). The `name` identifies the emitter among the deployment's: the issuer's identifier (its OAuth `issuer` URL), the gateway's public base URL, the server's canonical URI, or a name the harness is given;
- `token`, when the token is verified (every event but a `token_rejected` of class `malformed_or_untrusted`, or of class `too_costly` for a token of more blocks than the deployment's limit, read before its signature (section 7.1); always in a `request_rejected`):
  - `revocation_ids`: the token's revocation identifiers, one per block, in block order, in lower-case hexadecimal, as Biscuit gives them. Appending a block keeps the ids of the earlier blocks and adds one, so the ids of a token start with those of the token it was attenuated from: this is how events of one chain are joined. biscuit-rust 7 lists, after the ids of the blocks, the other valid form of each ECDSA block signature (section 7.6); those are left out (`audit/call_ecdsa_signed_block`);
  - `user`: the user of the authority block, read as section 7.2 says, or `null`;
  - `issuer_key_id`: the root key id the token was signed or verified with, an integer, or `null` when it has none;
  - `mode`: the authority mode (chapter 9), `issuer` in this version; `jwt_bound` for the mode of section 9.2, whose events also have `jti`, the JWT's `jti`.

Vectors:

- `audit/appended`
- `audit/appended_with_expiry`
- `audit/listing_catalog`
- `audit/rejected_malformed`

### 10.3 `token_issued`

The issuer emits it once the token is signed, before handing it out:

- `client`: the OAuth client the token is issued to;
- `server` and `resource`: the server the token is for and the canonical URI of its endpoint;
- `tools`: the tools the grant block grants, in its order;
- `policies`: the policies of the caveat block the issuer appends for the user's choices, in the JSON form of chapter 11, every key written (defaults included). The issuer's own caveat block is part of the issuance: it emits no `block_appended`;
- `expires_at`: the token's expiry in UTC, `YYYY-MM-DDThh:mm:ssZ`, in whole seconds as compiled (section 6.4).

A token that grants no call but reads a server's tools (a catalog token, chapter 9) has `client`, `resource` `null`, `tools` and `policies` empty, and `catalog`: `true` with its server, or `catalog_index`: `true` with `server` `null` for a token that lists the issuer's servers.

Vectors:

- `audit/issued`
- `audit/issued_catalog`
- `audit/issued_catalog_index`

### 10.4 `block_appended`

A harness emits it once it has appended a caveat block, before it hands the token to the agent:

- `token`: the token after the append, the new block last;
- `block`: the index of the new block. The token it was appended to is the one whose revocation ids are the first `block` of `token.revocation_ids`;
- `policies`: the policies of the block, in the JSON form of chapter 11;
- `agent`: who the block is for (a sub-agent's name), a string the harness chooses, or `null`;
- `expires_at`, only when the block expires, as in `token_issued`.

Vectors:

- `audit/appended`
- `audit/appended_with_expiry`

### 10.5 `listing_served`

An authorizer emits it for each `tools/list` it answers:

- `server` and `resource`: the listed server and the canonical URI of the endpoint;
- `tools`: the names of the listed tools (section 7.4), in the server's order, empty when none is;
- `catalog`: `true` when the token's catalog access listed every tool of the server (section 7.2), else `false`.

Vectors:

- `audit/listing_served`
- `audit/listing_empty`
- `audit/listing_catalog`

### 10.6 `call_decided`

An authorizer emits it for each `tools/call` it decides, before the call is forwarded or run, and after it spent the call's budgets (section 7.6): the decision is the final one. A request refused as invalid (section 4.6) is not decided: it emits `request_rejected` (section 10.9); a token error emits `token_rejected`.

- `call`: an object with `server`, `tool`, `resource` (the canonical URI of the endpoint) and `arguments_hash` (section 10.7);
- `decision`: `allow` or `deny`.

A denied call adds:

- `cause`, one of:

  | Cause | The call |
  | --- | --- |
  | `unknown_tool` | names a tool the token does not list (section 7.4), or one the server does not have |
  | `schema_changed` | names a tool the token lists but for binding checks that name it with another hash (section 7.4) |
  | `validation` | fails the deployment's own validation (e.g. against the tool's schema), which the profile does not specify (section 4.2) |
  | `unprojectable` | has an unprojectable argument (section 4.5) |
  | `checks` | fails checks of the token or the authorizer |
  | `evaluation_error` | stops the authorization on an evaluation error (section 7.3) |
  | `limit` | stops the authorization at the time limit, a busy host (section 7.5); answered as a transient error |
  | `cost` | makes the token's pattern checks cost more than `MAX_AUTHORIZATION_COST`, or stops its authorization at the step limit (section 7.5) |
  | `no_right` | is denied without a message, the token not granting the tool (section 8.4) |
  | `budget` | is refused by the budget ledger, has a negative budgeted amount, or a declaration the authorizer cannot read (section 7.6) |
  | `ledger_unavailable` | has budgets, and the authorizer's ledger cannot be reached (section 7.6) |

- `reason`: the text the agent is told (section 8.4), without what a deployment puts before it; absent for `unknown_tool`, which is answered as a call of an unknown tool. For `validation`, the deployment's own text;
- `failed_checks`: the failed checks, in the order Biscuit reports them (section 8.4), empty when there are none. For `unknown_tool`, those of the listing question of the called tool: the agent is not told, the operator is. Each is an object with:
  - `origin`: the index of its block, or `"authorizer"`;
  - `type`: what it reads as (section 8.3): the constraint type of a `constraint` (`at_most`, `email_in_domain`, ...), the kind of another recognised check (`required_array`, `required_argument`, `ledger`, `schema_binding`, `compiler`, `projection`), or `other` for an unrecognised one;
  - `path`: the argument's path, for a constraint, a required array and a required argument only;
  - `reason`: its message (section 8.4) without where it comes from, never cut. A constraint or required array of a block whose binding check names the called tool and failed has none (section 8.4: its values would be read in the wrong units), nor has a binding check that does not name a tool the token does not grant;
- for `unprojectable`, `code` and `path`: the code and the path of the value reported (section 4.5).

Vectors:

- `audit/call_allowed`
- `audit/call_denied_by_caveat`
- `audit/call_denied_by_two_blocks`
- `audit/call_unrecognized_check`
- `audit/forged_failed_check`
- `audit/limit_text_in_check`
- `audit/call_required_array`
- `audit/call_schema_changed`
- `audit/call_unknown_tool_not_granted`
- `audit/call_unknown_tool_removed`
- `audit/call_unknown_tool_not_on_server`
- `audit/call_unprojectable`
- `audit/call_evaluation_error`
- `audit/call_budget_without_ledger`
- `audit/call_budget_allowed`
- `audit/call_budget_exhausted`
- `audit/call_budget_negative`

### 10.7 Arguments

`arguments_hash` is the SHA-256 of the call's arguments (an absent `arguments` is the empty object) serialized as canonical JSON (section 2.6), in lower-case hexadecimal: 64 characters. Members are sorted by the UTF-16 code units of their names, and numbers are written from their binary64 value, as ECMAScript writes it: `1.0` as `1`, `1e2` as `100`, `-0` as `0`, an integer beyond 2^53 as the binary64 nearest to it. A number beyond binary64 (`1e400`) cannot be serialized: `arguments_hash` is then `null`, and the call is denied as `out_of_range` (section 2.4).

Vectors:

- `audit/hash_empty_arguments`
- `audit/hash_member_order`
- `audit/hash_member_order_utf16`
- `audit/hash_strings`
- `audit/hash_numbers`
- `audit/hash_nested`
- `audit/hash_integer_beyond_binary64`
- `audit/hash_number_beyond_binary64`

The arguments themselves are not in the event. An operator MAY opt in, per server, to copy them: `call` then also has `arguments`, the arguments as the authorizer read them (`audit/call_arguments_copied`).

Note: the hash is plain, not keyed. It shows that two calls had the same arguments, and that a call had arguments someone already knows; an argument with few possible values (a yes or no, a small identifier) can be found by hashing every candidate.

### 10.8 `token_rejected`

An authorizer emits it for each request whose token it rejects (section 7.1), with:

- `class`, one of:

  | Class | The token |
  | --- | --- |
  | `malformed_or_untrusted` | does not decode (in either form, section 6.7), or its signature does not verify with a key the deployment trusts; the request's `Authorization` header is not one `Bearer` token |
  | `untrusted_issuer` | is signed by an issuer the deployment does not trust for the called server |
  | `expired` | is expired (section 7.1) |
  | `other_audience` | is bound to another endpoint (section 7.1) |
  | `outdated_compiler` | was compiled by an outdated compiler (section 7.1) |
  | `too_costly` | holds more blocks than the deployment's limit, a rule, an expression longer than `MAX_EXPRESSION_OPS`, or more than `MAX_TOKEN_SYMBOLS` symbols (sections 7.1 and 7.5), or stops the listing question or a query of its authority block at the step limit (section 7.5) |
  | `unrecognized_lw_block` | holds a block that is not compiler output (section 7.1) |

- `server` and `resource`: the called server and the canonical URI of its endpoint, or `null` for a request not aimed at one.

A token that expires between its verification and the decision on a call is rejected then, with this event. A request without an `Authorization` header emits nothing: it is how an MCP client starts the authorization flow.

Vectors:

- `audit/rejected_malformed`
- `audit/rejected_untrusted_issuer`
- `audit/rejected_expired`
- `audit/rejected_other_audience`
- `audit/rejected_outdated_compiler`
- `audit/rejected_too_many_blocks`
- `audit/verified_no_event`

### 10.9 `request_rejected`

An authorizer emits it when it refuses, before any decision, a request whose token it has verified, because the request cannot be read safely. Such a request is more often a probe than a mistake: duplicate member names and lone surrogates are how two parsers are made to read different values (section 4.6). The event has:

- `class`, one of:

  | Class | The request |
  | --- | --- |
  | `duplicate_name` | has two members of the same name in an object (section 4.6) |
  | `surrogate` | has a lone surrogate in a tool name, member name or string (section 4.6) |
  | `too_deep` | is nested deeper than `MAX_DEPTH`, or has `arguments` nested deeper than `MAX_DEPTH − 2` (section 4.6) |
  | `invalid_params` | has `tools/call` params of the wrong shape: `arguments` present but not an object, a `name` that is not a string (section 4.6), or params the deployment's protocol checks refuse |
  | `parse_error` | has a body that is not JSON |
  | `invalid_request` | has a JSON body that is not a request the authorizer accepts (not a JSON-RPC request object, a notification where a request is expected) |
  | `header_mismatch` | has HTTP headers that disagree with its body (MCP's routing headers, `Mcp-Param-*` headers) |

  The first four are the profile's (section 4.6); how a deployment parses a body and checks its headers is its own, so the last three have no vectors. When several apply, the first the authorizer finds is reported;
- `server` and `resource`: the called server and the canonical URI of its endpoint;
- `method`: the request's method, or `null` when the body could not be read (a duplicate name, a surrogate or a nesting beyond `MAX_DEPTH` anywhere in the body, a body that is not JSON).

Nothing of the body is copied. A request on a protocol revision the authorizer does not speak is not malformed, and emits nothing; neither does a request without a token (section 10.8), whose sender is unknown. An authorizer handed an already parsed request (section 4.6) reports only what it can see.

Vectors:

- `audit/request_duplicate_argument`
- `audit/request_duplicate_tool_name`
- `audit/request_surrogate_value`
- `audit/request_surrogate_tool_name`
- `audit/request_surrogate_distinct_names`
- `audit/request_too_deep`
- `audit/request_arguments_null`
- `audit/request_arguments_array`
- `audit/request_name_not_string`
- `audit/request_valid`

### 10.10 Delivery

An emitter hands each event to a function the deployment chooses (a log, a queue, a collector); writing one JSON line per event to a log is a sensible default. Events are emitted before the call they record is forwarded or run, and before the token they record is handed out, so that a deployment can refuse a request whose event cannot be delivered. Whether it does is a deployment setting, not a conformance matter: the reference logs the failure and serves the request by default.

## 11. JSON form of policies and the argument list

This chapter is for compilers, which read policies in a JSON form, and for readers and emitters, which write policies back in it (section 8.3, chapter 10). Section 11.4, on the arguments a planner may constrain, is informative.

### 11.1 Tool policies

A list of tool policies is a JSON array of objects. A tool policy has the members:

- `server`, `tool`: the server and tool names, non-empty strings (`rejection/json_empty_server`);
- `constraints`: an array of constraints (section 11.2), all of which apply; an absent `constraints` is the empty array, a policy that allows its tool with any arguments (section 6.3).

Any other member is refused, as in every object of the form (`rejection/json_unknown_policy_key`): a misspelt member would otherwise drop a restriction without a word.

### 11.2 Constraints

A constraint is an object with a `type`, a `path` (but `max_calls`) and the members of its type, and no other member (`rejection/json_unknown_constraint_key`). An unknown `type` is refused (`rejection/json_unknown_type`).

| `type` | Members besides `type` and `path` |
| --- | --- |
| `equals` | `value`, `required` |
| `one_of` | `values`, `required` |
| `at_most` | `max` (a bound), `required` |
| `at_least` | `min` (a bound), `required` |
| `between` | `min`, `max` (bounds), `required` |
| `date_range` | `after`, `before`, `required` |
| `all_items_in` | `values` |
| `forbid` | `value` |
| `email_in_domain` | `domains`, `include_subdomains`, `required` |
| `email_list_in_domain` | `domains`, `include_subdomains`, `required` |
| `url_host_in` | `hosts`, `include_subdomains`, `schemes`, `ports`, `default_scheme`, `required` |
| `path_beneath` | `root`, `required` |
| `name_prefix` | `prefix`, `required` |
| `max_length` | `max` (a count, in UTF-8 bytes), `required` |
| `max_items` | `max` (a count) |
| `absent` | none |
| `total_at_most` | `max` (a bound), `required` |
| `max_calls` | `max` (a count); no `path` |

The members, with the JSON values they take (section 5.2 gives their rules):

| Member | Value | When absent |
| --- | --- | --- |
| `path` | a non-empty array of strings and integral numbers in [0, 2^53 − 1]; strings only for `total_at_most` | refused; for `max_calls`, a `path` is refused |
| `required` | a boolean | `true` |
| `value` | a string, a number or a boolean | refused |
| `values` | a non-empty array of strings, numbers or booleans, of one kind | refused |
| `min`, `max` (bounds) | a number, or a decimal string (section 5.2) | refused |
| `max` (counts) | an integral number in [0, 2^53 − 1] | refused |
| `after`, `before` | an RFC 3339 date-time string, or `null` | `null`; at least one is set (`no_bounds`) |
| `domains`, `hosts` | a non-empty array of non-empty strings | refused |
| `schemes` | a non-empty array of non-empty strings | `["https"]` |
| `include_subdomains` | a boolean | `false` |
| `ports` | a non-empty array of integral numbers, or `null` | `null`: any port (section 5.5) |
| `default_scheme` | a non-empty string, or `null` | `null`: a scheme is required (section 5.5) |
| `root`, `prefix` | a non-empty string | refused |

Vectors:

- `rejection/json_missing_path`
- `rejection/json_empty_path`
- `rejection/json_required_not_boolean`
- `rejection/json_missing_value`
- `rejection/json_null_value`
- `rejection/json_empty_values`
- `rejection/json_bad_decimal`
- `rejection/json_count_boolean`
- `rejection/json_empty_ports`
- `rejection/json_empty_schemes`
- `rejection/json_max_calls_path`
- `rejection/json_max_calls_negative`
- `rejection/json_total_at_most_missing_max`

A malformed form is refused with the code `json_form`; a well-formed parameter that its constraint refuses has that constraint's code (`parameter_rule`, `parameter_grammar`; section 5.7). Each rejection vector has one fault; when a policy has several, which one is reported is not specified. The schema is not read here: whether a value fits its argument is checked when the policy is compiled (section 5.3).

### 11.3 Written form

An implementation that writes policies in the JSON form (an emitter in `policies`, chapter 10; a reader describing a constraint read back, section 8.3) writes them so that reading them again gives the same policies, and two implementations write the same JSON value:

- a tool policy has its three members, `constraints` included when empty;
- a constraint has every member of its type, defaults included, except `after`, `before`, `ports` and `default_scheme`, which are written only when set;
- `values` are in the order of section 8.6: booleans (`false` first), numbers in numeric order, strings in code point order, date-times in time order. A value is written once.
  - `compilation/set_numeric_order`
  - `compilation/set_string_order`
  - `decompilation/date_and_string_set`
- bounds (`min`, `max` of `at_most`, `at_least`, `between`, `total_at_most`) are written as integers when integral, otherwise as decimal strings in their shortest exact form: no exponent, no `+`, no leading zero but the one before the point of a value below 1, no trailing zero in the fraction (`"7.5"` for `"007.50"`, `"0.25"`);
  - `compilation/at_most_number_canonical_readback`
  - `compilation/decimal_string_by_value`
- `value` and `values` are JSON numbers, not decimal strings, which would read back as strings (section 5.3); a number read back from a block in real units (section 8.3) is written as the binary64 nearest to it;
- a date-time read back from a block is written `YYYY-MM-DDThh:mm:ssZ`; a date-time given as a string is written as given;
  - `compilation/date_range_both`
- counts, ports and path indexes are integers.

Vectors:

- `audit/issued`
- `audit/appended`

### 11.4 The argument list (informative)

A program that helps a person or a model write policies (a consent page, a planner that asks for a narrower token) needs to know, for each tool, which arguments a constraint can target and which constraints make sense there. The reference offers such a list, derived from the argument summary (section 3.5), so that it names exactly the paths the schema hash binds; this section describes it. It is not part of conformance: an implementation may offer another, or none.

An argument is offered when its path is made of property names only, every node before it is typed `object`, and its **kind** is one of these, read from its type set without `null`:

| Kind | Type set | Constraint types offered |
| --- | --- | --- |
| `string` | `{string}`, without `format: date-time` | `equals`, `one_of`, `email_in_domain`, `email_list_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`, `max_length` |
| `date-time` | `{string}`, with `format: date-time` | `date_range` |
| `integer` | `{integer}` | `equals`, `one_of`, `at_most`, `at_least`, `between`, `forbid`, `total_at_most` |
| `number` | `{number}` or `{integer, number}` | as `integer` |
| `boolean` | `{boolean}` | `equals` |
| `array` | `{array}`, whose items are of kind `string`, `integer`, `number` or `boolean` (the item kind) | `all_items_in`, `max_items`; for items of kind `string`, also `email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix` |

Objects are not offered (their properties are), nor untyped arguments, paths through `additionalProperties`, or arrays of objects or arrays. The reference offers no argument at all for a schema whose argument summary holds more than 4,000 path steps in all (the lengths of its paths, summed): finding each argument's parents takes time that grows with the square of the summary, and no schema a person can narrow by hand comes near this size. `forbid` is not offered on strings, where a variant of the value (letter case, spaces) passes it; `absent` is not offered on any kind. A policy may still use both. `max_calls` limits the tool, not an argument: it is offered on none, and a consent page offers it with the tool.

Each argument has its `path`, `kind`, `item_kind` for arrays, `format` (or `item_format`) when the schema gives one, its `description`, the offered `constraint_types`, and `suggested_types`: constraint types to propose first, each with the reason for it, in this order and each type once:

- `format`: `email` and `idn-email` suggest `email_in_domain` and `email_list_in_domain`; `uri`, `iri` and `url` suggest `url_host_in`;
- `name`: the argument's last path step, split into words (`snake_case`, `camelCase`). `to`, `cc`, `bcc`, words starting with `recipient`, `email` suggest the email constraints; `url`, `uri`, `link`, `endpoint`, `href`, words starting with `webhook` suggest `url_host_in`; `path`, `dir`, `directory`, `folder`, words starting with `file` suggest `path_beneath`; `branch`, `ref`, `head`, `base` suggest `name_prefix`;
- `kind`: `one_of` for strings, `at_most` for numbers, `equals` for booleans, `date_range` for date-times, `all_items_in` and `max_items` for arrays.

For an array, only the suggestions among its offered types are kept. A suggestion never applies a constraint by itself. The same list lets a program warn, before a token is issued, about arguments with a `format` or `name` suggestion that no constraint but a size bound (`max_items`, `max_length`) restricts: "`cc` looks like a recipient and is not limited".
