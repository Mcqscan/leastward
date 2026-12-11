# Leastward overhead

What Leastward costs in time and token size, measured on the core library ([python/leastward](../../python/leastward), the Python binding of the Rust core) alone: no model, no network, no running gateway or server. The inputs are fixed (schemas, policies, calls, root key, time), so reruns on one machine are comparable; results are published with the machine and the versions they were measured on.

## What is measured

- **Verification**: `Biscuit.from_base64` with the root public key, and `rs.verify_token` (verification plus the expiry, audience, compiler-version and reserved-predicate checks), against the number of blocks.
- **Authorization**, each point as six timings: the projection of the call alone (`ts.get_fact_list`); `ts.authorize_call` on an allowed and on a denied call; `rs.authorize_call` on the denied call (with the refusal reason); `rs.decide_call` on both (the gateway's and the embedded server's path: the listing question, then the authorization). Against:
  - the number of constraints of one type in one block, one argument each: the value and bound types (`equals`, `one_of`, `at_most`, `between`, `date_range`, `forbid`, `absent`, `max_length`, `max_items`, `all_items_in`) at 1 to 64, the pattern types on strings (`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`) at 1 to 64, then the largest count the compiler's cost model accepts and the first it refuses;
  - arrays of strings under a pattern type (default item bound, 20) and the comma-separated `email_list_in_domain`: 1 to 8 arrays, 1 to 20 items, up to the compiler's limit;
  - the number of tools in the grant (1 to 256, two constraints each, the called tool last);
  - the number of blocks (1 to 32: the authority block and caveat blocks narrowing the same tool).

  The allowed call passes every constraint; the denied call fails only the last one, so every check is evaluated either way. Authorizations run with a 1 s time limit, so the curves continue past the default of 20 ms; a point over 20 ms is marked.
- **Writing**: `compile_grant_block`, `compile_caveat_block`, signing (`.build(private_key)`) and attenuation (`token.append`), against tools (1 to 64) and constraints per tool (1 to 16, cycling through the value and bound types).
- **Size**: token bytes and the `Authorization: Bearer` header line of every token above, plain and compressed (`leastward.compression`: bytes of the DEFLATE stream, header line of `leastward-deflate-2.…`), against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Compression**: on the tokens of the blocks and tools grids (about 1 KB to 120 KB), and on grants of real tool schemas: the first 1 to 74 tools of AgentDojo's four suites, up to two constraints per tool chosen from each argument's type and name, with values that differ by argument (schemas in [data/agentdojo_tools.json](data/agentdojo_tools.json), exported by `scripts/export_agentdojo_schemas.py`; AgentDojo is MIT-licensed, notice in [data/agentdojo_LICENSE](data/agentdojo_LICENSE)). The grids repeat one shape (same schema, constraints and values on every tool or block), which DEFLATE compresses far better than a real grant: their sizes are a best case. Measured: `compress_token`, `decompress_token` with `Biscuit.from_bytes`, the plain `Biscuit.from_base64`, and `rs.verify_token` on both forms; and the size a dictionary generated now from the current compiler would give on the same tokens, against the frozen dictionary of the current version (2) (a gap of more than 10%, on the mean of the tokens or on any small token of one or two tools or blocks, is the signal to cut a new version of the compressed form: the mean alone, dominated by the grids, once hid an 18% loss on one-tool tokens).
- **Authority block's text at verification**: `block_source(0)`, the rendered text of the authority block that `rs.verify_token` prints to find facts only the authorizer states (section 7.1 of the profile), on the largest grants: 256 tools of the tools grid and all 74 AgentDojo tools; against `rs.verify_token` on the same token.
- **Budgets**: `rs.authorize_call` with a ledger (`has_ledger=True`) on a call whose tool has two budgets (a total of an argument and a number of calls) in every block, against the same call without budgets: 1 to 16 blocks, and grants of 1 to 256 tools with the budgets in the authority block. The difference is what budgets add to the authorization: their declarations evaluated, read back from the authorization's facts (`Authorizer::dump()`), the authority block's text printed for the entries' expiry, the entries built. The ledger's spend is not timed.
- **Refusal**: building the refusal reason (`rs.get_denial_reason`: failed checks read back from the token) for 1 to 16 failed constraints.
- **Listing**: `listing.annotate_tool_list` against tools and constraints per tool.
- **Cost model**: the measured cost of pattern constraints against the profile's estimate (section 5.6: `PATTERN_BASE_COST` 2800 plus `PATTERN_CHARACTER_COST` 36 per character, in hundredths of a µs, summed per block up to `MAX_PATTERN_COST`, 10 ms; an array counts its item bound, 20 by default). Biscuit compiles a pattern at each evaluation, which the model assumes.

## How to run

```bash
cd benchmarks/overhead
uv run python -m leastward_overhead.run --machine <name>        # all measures, about 30 min
uv run python -m leastward_overhead.run --machine <name> --only blocks --only tools  # merged into the results
uv run --group plots python -m leastward_overhead.report --machine <name> --plots
uv run pytest                                                    # smoke run and case checks
```

`run` writes `results/<name>/overhead.json`: per measure and point, the median, quartiles, min and max of 11 runs (each at least 50 ms long, after a warm-up), and the machine, OS, Python, biscuit-rust and leastward versions and commit. `report` writes the tables below from it, and with `--plots` three PNGs next to it. `--only` reruns some measures and merges them into the machine's existing results, which then name the rerun (commit, date). `--quick` runs the first two values of each grid with few repeats, for tests.

Close other programs and keep the laptop on mains power: frequency scaling makes the spread larger.

## Findings

On one laptop core (Intel Core i7-10750H, Python 3.11), the library on the Rust core (biscuit-rust 6.0.0 through the Python binding), from the tables below:

- **The Rust core made the library's own work faster and left Biscuit's unchanged.** Against the same measures on the Python implementation (biscuit-python 0.4.0 on the same biscuit-rust, 2026-11-19): the projection of a call is about 10 times faster (a one-argument tool: about 65 µs to 8 µs; 64 constraints: 1.76 ms to 0.17 ms); `ts.authorize_call` is 1.5 to 2.5 times faster on the constraints grid (medians 0.40 to 0.69 of before) and on the blocks grid; compiling a grant or caveat block is 3 times faster (64 tools of 16 constraints: 65 ms to 22 ms). Signing, appending, `Biscuit.from_base64` and the tools grid's authorizations (Datalog evaluation over many rules) are the same within the precision. Refusal reasons and listings got slower, from reading checks back (next bullet), and so did compressing large repetitive tokens (below).
- **Refusal reasons and listings got 2 to 3 times slower:** a block's checks are now read back as constraints only when compiling the constraint again on the tool's schema writes the same check (section 8.3 of the profile, version 0.6). The refusal reason costs about 110 µs per failed check (40 µs before), the annotated tool list about 130 µs per constraint shown (50 µs before); reading one check back costs about 190 µs with the schema against 40 µs without, the schema crossing the binding at each call included. A refusal stays under 2 ms (its text is capped at 300 characters, so at most a few checks are described); a listing of 64 tools of 16 constraints takes 133 ms, paid on `tools/list`. Compiling each tool's policy once per listing, instead of once per check, would remove most of it.
- **A typical token costs well under a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`) takes 0.2 to 0.4 ms, authorizing a call 0.1 to 0.2 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.2 to 0.5 ms.
- **Costs grow linearly, with no cliff:** about 11 µs per value or bound constraint (`all_items_in` more, its checks growing with its values), 40 to 70 µs per pattern constraint on a string, 25 to 50 µs per item of an array under a pattern, 30 µs per tool in the grant, 25 µs per block in the authorization and 95 µs per block in the verification.
- **Compressed, tokens fit the header line about five times longer.** A plain token passes the 8190-byte `Authorization` line of common servers beyond about 14 tools of two constraints, 35 constraints in one block, or 11 blocks of two constraints (about 400 B per such tool, 160 B per constraint, 530 B per block); a grant of AgentDojo's real tools near 28 tools (about 210 B per tool). In compressed form, the form the issuer hands out, the AgentDojo grants shrink 2.2 to 4.3 times: all 74 tools (81 constraints) take a 4902-byte line, and the limit comes near 130 such tools, about 44 compressed bytes per added tool. Small tokens shrink about 3 times either way (855 B to 279 B, a 414-character line). The grids, which repeat one tool or block, shrink up to 20 times and reach the line only near 300 tools or 57 blocks: a best case, not what a real grant gets. The core's own DEFLATE writer (fixed Huffman codes) gives streams within 1% of zlib's level 6 on small tokens and up to 3% larger on the largest AgentDojo grant (3528 B to 3645 B).
- **One binding check per block made tokens smaller** (measured on the Python implementation, 2026-11-19). Each block binds its tools to their schemas in one check, with the hashes as byte arrays, and caveat blocks have no tool allow-list. Against the previous compiler and dictionary, on the same inputs: 11 to 15% smaller plain on the grids, 26 to 31% on the AgentDojo grants of 4 tools or more; compressed, 2 to 19% smaller on the grids and 13 to 18% on those AgentDojo grants. Authorization got 7 to 11% faster on the tools and blocks grids.
- **Compression adds little time.** Reading the compressed form (`decompress_token`, then `Biscuit.from_bytes`) costs 20 to 100 µs more than `Biscuit.from_base64` on the plain one (on the 74-tool AgentDojo grant 80 µs, about 4% of its `rs.verify_token`), and `rs.verify_token` takes the same time on both forms within the precision. Compressing costs 50 to 70 µs for a small token (half of zlib's time before) and 0.9 ms for the 74-tool AgentDojo grant, but 7.7 ms at 256 identical tools (1.4 ms with zlib): the writer's match search slows on long repetitive input. It is paid once per issuance or attenuation. A dictionary generated now gives 0.98 of the sizes of dictionary 2 on the mean and the same on small tokens: no new version needed.
- **Reading the authority block's text adds a seventh to the largest verifications.** Verification prints the authority block to find facts only the authorizer states (profile 0.7.6): on all 74 AgentDojo tools, `block_source(0)` takes 0.43 ms against 2.6 ms for `rs.verify_token` (16%); on 256 tools of the grid, 2.3 ms against 18 ms (13%). It grows with the grant's text (about 18 to 23 ns per byte); a grant of a few tools prints in a few µs. Measured on 2026-12-11, after the rest of the results.
- **A budgeted call costs 0.1 to 0.8 ms more on small grants, and up to 2 ms on the largest.** Two budgets per block add about 50 µs per block over the 60 µs of the first (16 blocks, 32 entries: 0.80 ms). On the grant size the cost now grows: 0.29 ms at 16 tools, 0.83 ms at 64, 2.1 ms at 256 (8.4 ms without budgets). Most of it is printing the authority block for the entries' expiry (profile 0.7.7: 2.3 ms at 256 tools, see "Authority block's text at verification"). Before 0.7.7, when declarations and expiries were decoded from the token's bytes, the same calls cost 64 µs to 0.75 ms more on the blocks grid and 64 to 167 µs on the tools grid (same machine, `main` at `7f6f1eb`, measured just before). Caching the expiry per authority block would remove the growth. Measured on 2026-12-11, after the rest of the results.
- **No single authorization reached the default 20 ms limit.** The largest blocks the compiler accepts take 8 to 11 ms in all (`name_prefix` at 267 constraints: 10.7 ms; 18.5 ms before), so the cost cap now keeps one block well under the limit on this machine. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes about 21 ms, each evaluation under the limit.
- **The cost model is conservative.** Measured, a pattern costs 0.66 to 0.86 of the model's estimate on a string and 0.65 to 0.77 per array item; the 10 ms of `MAX_PATTERN_COST` is 6.6 to 8.6 ms of pattern time here. The patterns' share is unchanged from the Python implementation (Biscuit evaluates them); what the Rust core removed is overhead around them. No change of `MAX_PATTERN_COST`, `PATTERN_BASE_COST` or `DEFAULT_MAX_ITEMS` is suggested by these numbers. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The projection no longer needs a schema cache.** `ts.get_fact_list` still normalises the tool's schema and hashes its summary on each call, but in 8 to 60 µs for the tools here (65 µs and more before), a tenth of an authorization or less.
- **Writing is cheap for one grant:** compiling takes about 20 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 22 ms.

**Precision.** Within one run the interquartile range is about 1% of the median, but runs on this laptop differ by a median of about 12% per timing (frequency scaling with turbo under the `powersave` governor), and single points by more under a passing load. Read the numbers to about 20%; the comparisons with the Python implementation above are medians of the ratios over each grid, the same machine and settings.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-149-generic-x86_64-with-glibc2.39; CPython 3.11.13; leastward 0.1.0 at `ec457aa`, biscuit-rust 6.0.0; 2026-11-25T08:52:29+00:00. Rerun at `5542682`, 2026-12-11T12:11:24+00:00: grant_text. Rerun at `453107b` (uncommitted changes), 2026-12-11T13:34:41+00:00: budgets.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (20 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | header line | compressed | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 279 B | 414 | 75 µs | 205 µs |
| 2 | 1382 B | 1866 | 407 B | 585 | 128 µs | 362 µs |
| 4 | 2436 B | 3270 | 623 B | 873 | 242 µs | 566 µs |
| 8 | 4544 B | 6082 | 1062 B | 1458 | 468 µs | 1.30 ms |
| 16 | 8760 B | 11702 ! | 1925 B | 2609 | 894 µs | 1.93 ms |
| 32 | 17192 B | 22946 ! | 3668 B | 4933 | 1.76 ms | 3.10 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest compiled; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 76 µs | 90 µs | 138 µs | 200 µs | 245 µs | 431 µs | 792 µs |  |
| `one_of` | 66 µs | 79 µs | 109 µs | 160 µs | 273 µs | 478 µs | 892 µs |  |
| `at_most` | 64 µs | 77 µs | 104 µs | 154 µs | 256 µs | 450 µs | 936 µs |  |
| `between` | 68 µs | 92 µs | 113 µs | 171 µs | 291 µs | 518 µs | 968 µs |  |
| `date_range` | 65 µs | 80 µs | 112 µs | 168 µs | 290 µs | 512 µs | 961 µs |  |
| `forbid` | 56 µs | 63 µs | 78 µs | 106 µs | 171 µs | 291 µs | 537 µs |  |
| `absent` | 59 µs | 70 µs | 88 µs | 129 µs | 210 µs | 423 µs | 702 µs |  |
| `max_length` | 86 µs | 101 µs | 107 µs | 158 µs | 262 µs | 575 µs | 855 µs |  |
| `max_items` | 74 µs | 91 µs | 131 µs | 203 µs | 363 µs | 668 µs | 1.36 ms |  |
| `all_items_in` | 75 µs | 95 µs | 145 µs | 274 µs | 651 µs | 1.86 ms | 6.17 ms |  |
| `email_in_domain` | 128 µs | 188 µs | 305 µs | 528 µs | 989 µs | 1.87 ms | 3.68 ms | 169: 9.60 ms; 170: `cost_limit` |
| `url_host_in` | 141 µs | 215 µs | 357 µs | 625 µs | 1.17 ms | 2.26 ms | 4.45 ms | 149: 10.31 ms; 150: `cost_limit` |
| `path_beneath` | 129 µs | 190 µs | 306 µs | 528 µs | 970 µs | 1.82 ms | 3.53 ms | 151: 8.34 ms; 152: `cost_limit` |
| `name_prefix` | 109 µs | 154 µs | 239 µs | 395 µs | 706 µs | 1.59 ms | 2.55 ms | 267: 10.72 ms; 268: `cost_limit` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 29 µs | 200 µs | 225 µs | 300 µs | 532 µs | 558 µs |
| `one_of` | 20 µs | 160 µs | 175 µs | 299 µs | 382 µs | 528 µs |
| `at_most` | 27 µs | 154 µs | 166 µs | 274 µs | 346 µs | 482 µs |
| `between` | 27 µs | 171 µs | 184 µs | 311 µs | 393 µs | 545 µs |
| `date_range` | 26 µs | 168 µs | 183 µs | 317 µs | 394 µs | 555 µs |
| `forbid` | 21 µs | 106 µs | 115 µs | 184 µs | 239 µs | 332 µs |
| `absent` | 17 µs | 129 µs | 142 µs | 226 µs | 322 µs | 433 µs |
| `max_length` | 21 µs | 158 µs | 171 µs | 290 µs | 367 µs | 513 µs |
| `max_items` | 60 µs | 203 µs | 218 µs | 317 µs | 413 µs | 542 µs |
| `all_items_in` | 48 µs | 274 µs | 280 µs | 420 µs | 485 µs | 633 µs |
| `email_in_domain` | 22 µs | 528 µs | 541 µs | 858 µs | 758 µs | 1.09 ms |
| `url_host_in` | 22 µs | 625 µs | 638 µs | 1.17 ms | 853 µs | 1.41 ms |
| `path_beneath` | 22 µs | 528 µs | 544 µs | 842 µs | 759 µs | 1.12 ms |
| `name_prefix` | 22 µs | 395 µs | 409 µs | 690 µs | 665 µs | 979 µs |

### Authorization against arrays of strings and items (`ts.authorize_call`, allowed)

| type | arrays | 1 item | 5 items | 10 items | 20 items |
| --- | --- | --- | --- | --- | --- |
| `email_in_domain[]` | 1 | 156 µs | 340 µs | 548 µs | 963 µs |
| `email_in_domain[]` | 2 | 281 µs | 658 µs | 1.12 ms | 2.06 ms |
| `email_in_domain[]` | 4 | 455 µs | 1.24 ms | 2.17 ms | 4.04 ms |
| `email_in_domain[]` | 8 | 807 µs | 2.47 ms | 4.42 ms | 8.45 ms |
| `url_host_in[]` | 1 | 163 µs | 378 µs | 637 µs | 1.15 ms |
| `url_host_in[]` | 2 | 262 µs | 678 µs | 1.20 ms | 2.23 ms |
| `url_host_in[]` | 4 | 438 µs | 1.30 ms | 2.84 ms | 5.21 ms |
| `url_host_in[]` | 8 | `cost_limit` |  |  |  |
| `path_beneath[]` | 1 | 170 µs | 370 µs | 596 µs | 1.06 ms |
| `path_beneath[]` | 2 | 275 µs | 650 µs | 1.12 ms | 2.12 ms |
| `path_beneath[]` | 4 | 425 µs | 1.17 ms | 2.07 ms | 3.84 ms |
| `path_beneath[]` | 8 | `cost_limit` |  |  |  |
| `name_prefix[]` | 1 | 140 µs | 248 µs | 373 µs | 614 µs |
| `name_prefix[]` | 2 | 231 µs | 431 µs | 636 µs | 1.12 ms |
| `name_prefix[]` | 4 | 420 µs | 876 µs | 2.05 ms | 3.12 ms |
| `name_prefix[]` | 8 | 731 µs | 1.80 ms | 4.44 ms | 6.58 ms |
| `email_list_in_domain` | 1 | 223 µs | 210 µs | 207 µs | 189 µs |
| `email_list_in_domain` | 2 | 317 µs | 296 µs | 302 µs | 290 µs |
| `email_list_in_domain` | 4 | 482 µs | 562 µs | 563 µs | 429 µs |
| `email_list_in_domain` | 8 | 782 µs | 820 µs | 950 µs | 949 µs |

### Authorization against tools per grant

| tools | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 13 µs | 123 µs | 147 µs | 270 µs | 267 µs | 477 µs |
| 4 | 2044 B | 2750 | 410 B | 589 | 12 µs | 187 µs | 200 µs | 359 µs | 434 µs | 599 µs |
| 16 | 6802 B | 9094 ! | 620 B | 869 | 13 µs | 451 µs | 488 µs | 609 µs | 1.23 ms | 1.39 ms |
| 64 | 25860 B | 34502 ! | 1502 B | 2045 | 12 µs | 1.54 ms | 1.60 ms | 1.69 ms | 4.35 ms | 4.64 ms |
| 256 | 102240 B | 136342 ! | 5026 B | 6744 | 12 µs | 7.60 ms | 7.66 ms | 7.76 ms | 21.00 ms | 21.28 ms |

### Authorization against blocks

| blocks | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 12 µs | 98 µs | 93 µs | 208 µs | 194 µs | 337 µs |
| 2 | 1382 B | 1866 | 405 B | 582 | 10 µs | 112 µs | 124 µs | 299 µs | 325 µs | 511 µs |
| 4 | 2436 B | 3270 | 626 B | 877 | 11 µs | 184 µs | 222 µs | 327 µs | 473 µs | 581 µs |
| 8 | 4544 B | 6082 | 1057 B | 1452 | 10 µs | 264 µs | 280 µs | 397 µs | 670 µs | 821 µs |
| 16 | 8760 B | 11702 ! | 1928 B | 2613 | 10 µs | 461 µs | 475 µs | 593 µs | 1.22 ms | 1.40 ms |
| 32 | 17192 B | 22946 ! | 3666 B | 4930 | 10 µs | 849 µs | 869 µs | 1.01 ms | 2.29 ms | 2.86 ms |

### Writing

| tools | constraints per tool | `compile_grant_block` | `compile_caveat_block` | sign | append | token | compressed | with the caveat block | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 49 µs | 40 µs | 93 µs | 97 µs | 666 B | 238 B | 1011 B | 359 B |
| 1 | 4 | 117 µs | 97 µs | 132 µs | 123 µs | 1205 B | 333 B | 2048 B | 459 B |
| 1 | 16 | 365 µs | 353 µs | 285 µs | 287 µs | 2986 B | 529 B | 5436 B | 673 B |
| 16 | 1 | 502 µs | 462 µs | 337 µs | 344 µs | 3883 B | 506 B | 7079 B | 660 B |
| 16 | 4 | 1.39 ms | 1.38 ms | 914 µs | 953 µs | 11892 B | 830 B | 23056 B | 1082 B |
| 16 | 16 | 4.86 ms | 4.75 ms | 2.83 ms | 2.90 ms | 37780 B | 2027 B | 74658 B | 3525 B |
| 64 | 1 | 2.32 ms | 2.31 ms | 1.05 ms | 1.01 ms | 14203 B | 1177 B | 26519 B | 1446 B |
| 64 | 4 | 5.84 ms | 5.81 ms | 3.35 ms | 3.46 ms | 46118 B | 2157 B | 90308 B | 3670 B |
| 64 | 16 | 21.74 ms | 21.67 ms | 11.97 ms | 19.04 ms | 149140 B | 6405 B | 296178 B | 11966 B |

### Token size against constraints

| constraints | `equals` token | header line | compressed | header line | `email_in_domain` token | header line | compressed | header line |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 666 B | 910 | 239 B | 361 | 747 B | 1018 | 240 B | 362 |
| 2 | 822 B | 1118 | 248 B | 373 | 903 B | 1226 | 246 B | 370 |
| 4 | 1134 B | 1534 | 260 B | 389 | 1215 B | 1642 | 260 B | 389 |
| 8 | 1758 B | 2366 | 289 B | 428 | 1839 B | 2474 | 288 B | 426 |
| 16 | 3012 B | 4038 | 347 B | 505 | 3093 B | 4146 | 345 B | 502 |
| 32 | 5524 B | 7390 | 459 B | 654 | 5605 B | 7498 | 459 B | 654 |
| 64 | 10548 B | 14086 ! | 693 B | 966 | 10629 B | 14194 ! | 692 B | 965 |
| 169 |  |  |  |  | 27185 B | 36270 ! | 1456 B | 1984 |

### Compression (blocks and tools grids, AgentDojo tools)

| grid point | token | header line | compressed | header line | ratio | `compress_token` | `decompress_token`, `Biscuit.from_bytes` | `Biscuit.from_base64` (plain) | `rs.verify_token`, plain | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 blocks | 855 B | 1162 | 279 B | 414 | 3.1 | 53 µs | 104 µs | 83 µs | 218 µs | 312 µs |
| 2 blocks | 1382 B | 1866 | 406 B | 584 | 3.4 | 68 µs | 168 µs | 135 µs | 337 µs | 385 µs |
| 4 blocks | 2436 B | 3270 | 625 B | 876 | 3.9 | 82 µs | 332 µs | 240 µs | 595 µs | 627 µs |
| 8 blocks | 4544 B | 6082 | 1057 B | 1452 | 4.3 | 121 µs | 525 µs | 481 µs | 1.08 ms | 1.12 ms |
| 16 blocks | 8760 B | 11702 ! | 1933 B | 2620 | 4.5 | 199 µs | 983 µs | 935 µs | 2.05 ms | 2.04 ms |
| 32 blocks | 17192 B | 22946 ! | 3671 B | 4937 | 4.7 | 412 µs | 1.89 ms | 1.92 ms | 3.79 ms | 3.78 ms |
| 1 tools | 855 B | 1162 | 277 B | 412 | 3.1 | 63 µs | 108 µs | 82 µs | 216 µs | 241 µs |
| 4 tools | 2044 B | 2750 | 408 B | 586 | 5.0 | 115 µs | 131 µs | 92 µs | 398 µs | 413 µs |
| 16 tools | 6802 B | 9094 ! | 619 B | 868 | 11.0 | 222 µs | 208 µs | 212 µs | 1.03 ms | 1.04 ms |
| 64 tools | 25860 B | 34502 ! | 1502 B | 2045 | 17.2 | 1.23 ms | 485 µs | 434 µs | 3.31 ms | 3.32 ms |
| 256 tools | 102240 B | 136342 ! | 5026 B | 6744 | 20.3 | 7.69 ms | 1.51 ms | 1.44 ms | 17.40 ms | 18.06 ms |
| 1 AgentDojo tools | 779 B | 1062 | 328 B | 480 | 2.4 | 67 µs | 110 µs | 83 µs | 210 µs | 243 µs |
| 4 AgentDojo tools | 1021 B | 1386 | 471 B | 670 | 2.2 | 99 µs | 123 µs | 90 µs | 243 µs | 276 µs |
| 16 AgentDojo tools | 3377 B | 4526 | 1164 B | 1594 | 2.9 | 249 µs | 175 µs | 135 µs | 561 µs | 613 µs |
| 64 AgentDojo tools | 13363 B | 17842 ! | 3210 B | 4322 | 4.2 | 722 µs | 403 µs | 313 µs | 1.78 ms | 1.82 ms |
| 74 AgentDojo tools | 15808 B | 21102 ! | 3645 B | 4902 | 4.3 | 876 µs | 437 µs | 357 µs | 2.28 ms | 2.31 ms |

A dictionary generated now from the current compiler gives 0.982 of the bytes of dictionary 2 on these tokens (geometric mean), and 1.000 on the small token it compresses best (`blocks` grid, 1; small: at most two tools or blocks): within 10% on the mean and on every small token: the frozen dictionary is current.

### Authority block's text at verification

| grant | token | authority block's text | `block_source(0)` | `rs.verify_token` | share |
| --- | --- | --- | --- | --- | --- |
| 256 tools | 102240 | 101125 | 2.28 ms | 17.88 ms | 12.7% |
| 74 AgentDojo tools | 15808 | 23850 | 427 µs | 2.63 ms | 16.2% |

### Budgets (`rs.authorize_call` with a ledger, allowed)

| blocks | tools | budget entries | without budgets | with budgets | difference |
| --- | --- | --- | --- | --- | --- |
| 1 | 1 | 2 | 106 µs | 220 µs | 114 µs |
| 2 | 1 | 4 | 147 µs | 309 µs | 162 µs |
| 4 | 1 | 8 | 222 µs | 482 µs | 260 µs |
| 8 | 1 | 16 | 358 µs | 781 µs | 423 µs |
| 16 | 1 | 32 | 619 µs | 1.42 ms | 803 µs |
| 1 | 16 | 2 | 518 µs | 807 µs | 288 µs |
| 1 | 64 | 2 | 1.78 ms | 2.60 ms | 828 µs |
| 1 | 256 | 2 | 8.38 ms | 10.52 ms | 2134 µs |

### Refusal reason

| failed constraints (of 16) | reason characters | `rs.get_denial_reason` |
| --- | --- | --- |
| 1 | 55 | 128 µs |
| 4 | 223 | 532 µs |
| 16 | 288 | 1.80 ms |

### Listing

| tools | constraints per tool | `annotate_tool_list` |
| --- | --- | --- |
| 1 | 0 | 18 µs |
| 1 | 4 | 435 µs |
| 1 | 16 | 2.21 ms |
| 16 | 0 | 116 µs |
| 16 | 4 | 6.77 ms |
| 16 | 16 | 38.79 ms |
| 64 | 0 | 402 µs |
| 64 | 4 | 29.35 ms |
| 64 | 16 | 132.91 ms |

### Cost model

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 11.1 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 59.0 | 45.3 | 0.77 | 169 | 9.96 ms | 7.65 ms | 9.60 ms | 0.77 |
| `url_host_in` | 108 | 66.9 | 57.6 | 0.86 | 149 | 9.97 ms | 8.58 ms | 10.31 ms | 0.86 |
| `path_beneath` | 105 | 65.8 | 43.5 | 0.66 | 151 | 9.94 ms | 6.59 ms | 8.34 ms | 0.66 |
| `name_prefix` | 26 | 37.4 | 28.7 | 0.77 | 267 | 9.98 ms | 7.68 ms | 10.72 ms | 0.77 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 59.0 | 41.6 | 0.71 |
| `url_host_in[]` | 108 | 66.9 | 51.4 | 0.77 |
| `path_beneath[]` | 105 | 65.8 | 45.7 | 0.69 |
| `name_prefix[]` | 26 | 37.4 | 24.1 | 0.65 |
| `email_list_in_domain` | 178 |  | -1.6 |  |

<!-- results:end -->
