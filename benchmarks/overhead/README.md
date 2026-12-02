# AgentDiet overhead

What AgentDiet costs in time and token size, measured on the core library ([python/agentdiet](../../python/agentdiet), the Python binding of the Rust core) alone: no model, no network, no running gateway or server. The inputs are fixed (schemas, policies, calls, root key, time), so reruns on one machine are comparable; results are published with the machine and the versions they were measured on.

## What is measured

- **Verification**: `Biscuit.from_base64` with the root public key, and `rs.verify_token` (verification plus the expiry, audience and compiler-version checks), against the number of blocks.
- **Authorization**, each point as six timings: the projection of the call alone (`ts.get_fact_list`); `ts.authorize_call` on an allowed and on a denied call; `rs.authorize_call` on the denied call (with the refusal reason); `rs.decide_call` on both (the gateway's and the embedded server's path: the listing question, then the authorization). Against:
  - the number of constraints of one type in one block, one argument each: the value and bound types (`equals`, `one_of`, `at_most`, `between`, `date_range`, `forbid`, `absent`, `max_length`, `max_items`, `all_items_in`) at 1 to 64, the pattern types on strings (`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`) at 1 to 64, then the largest count the compiler's cost model accepts and the authorization's processing-time budget allows, and the first refused;
  - arrays of strings under a pattern type (default item bound, 20) and the comma-separated `email_list_in_domain`: 1 to 8 arrays, 1 to 20 items, up to the compiler's limit;
  - the number of tools in the grant (1 to 256, two constraints each, the called tool last);
  - the number of blocks (1 to 32: the authority block and caveat blocks narrowing the same tool).

  The allowed call passes every constraint; the denied call fails only the last one, so every check is evaluated either way. Authorizations run with a 1 s time limit, so the curves continue past the default of 200 ms; a point over 200 ms is marked.
- **Writing**: `compile_grant_block`, `compile_caveat_block`, signing (`.build(private_key)`) and attenuation (`token.append`), against tools (1 to 64) and constraints per tool (1 to 16, cycling through the value and bound types).
- **Size**: token bytes and the `Authorization: Bearer` header line of every token above, plain and compressed (`agentdiet.compression`: bytes of the DEFLATE stream, header line of `agentdiet-deflate-2.…`), against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Compression**: on the tokens of the blocks and tools grids (about 1 KB to 120 KB), and on grants of real tool schemas: the first 1 to 74 tools of AgentDojo's four suites, up to two constraints per tool chosen from each argument's type and name, with values that differ by argument (schemas in [data/agentdojo_tools.json](data/agentdojo_tools.json), exported by `scripts/export_agentdojo_schemas.py`; AgentDojo is MIT-licensed, notice in [data/agentdojo_LICENSE](data/agentdojo_LICENSE)). The grids repeat one shape (same schema, constraints and values on every tool or block), which DEFLATE compresses far better than a real grant: their sizes are a best case. Measured: `compress_token`, `decompress_token` with `Biscuit.from_bytes`, the plain `Biscuit.from_base64`, and `rs.verify_token` on both forms; and the size a dictionary generated now from the current compiler would give on the same tokens, against the frozen dictionary of the current version (2) (a gap of more than 10%, on the mean of the tokens or on any small token of one or two tools or blocks, is the signal to cut a new version of the compressed form: the mean alone, dominated by the grids, once hid an 18% loss on one-tool tokens).
- **Refusal**: building the refusal reason (`rs.get_denial_reason`: failed checks read back from the token) for 1 to 16 failed constraints.
- **Listing**: `listing.annotate_tool_list` against tools and constraints per tool.
- **Cost model**: the measured cost of pattern constraints against the profile's estimate (section 5.6: `PATTERN_BASE_COST` 1726 plus `PATTERN_CHARACTER_COST` 51 per character, in hundredths of a µs, summed per block up to `MAX_PATTERN_COST`, 10 ms; an array counts its item bound, 20 by default). Biscuit compiles a pattern at each evaluation, which the model assumes.

## How to run

```bash
cd benchmarks/overhead
uv run python -m agentdiet_overhead.run --machine <name>        # all measures, about 30 min
uv run python -m agentdiet_overhead.run --machine <name> --only blocks --only tools  # merged into the results
uv run --group plots python -m agentdiet_overhead.report --machine <name> --plots
uv run pytest                                                    # smoke run and case checks
```

`run` writes `results/<name>/overhead.json`: per measure and point, the median, quartiles, min and max of 11 runs (each at least 50 ms long, after a warm-up), and the machine, OS, Python, biscuit-rust and agentdiet versions and commit. `report` writes the tables below from it, and with `--plots` three PNGs next to it. `--only` reruns some measures and merges them into the machine's existing results, which then name the rerun (commit, date). `--quick` runs the first two values of each grid with few repeats, for tests.

Close other programs and keep the laptop on mains power: frequency scaling makes the spread larger.

## Calibration of the cost estimate

`agentdiet_overhead.calibration` fits the costs of the authorization estimate (profile section 7.7) on the machine it runs on: one grid of hand-written checks per cost, authorized by Biscuit alone, each cost the median time per unit (a least-squares line for queries and operations, and for patterns) times a margin of 1.3, in hundredths of a microsecond. The profile takes the costs fitted on the development laptop, its reference machine; `.github/workflows/calibration.yaml` fits them on GitHub's Ubuntu runner, by hand, for comparison.

```bash
uv run python -m agentdiet_overhead.calibration --machine laptop --output results/laptop/calibration.json
gh workflow run calibration.yaml --ref <branch>        # on GitHub's runner, once on main
```

Fitted on the development laptop (`results/laptop-i7-10750h/calibration.json`), the values of the profile:

| Cost | Laptop |
| --- | --- |
| `QUERY_COST` | 242 |
| `SCAN_COST` | 2 |
| `BINDING_COST` | 1 |
| `OP_COST` | 21 |
| `INPUT_CHARACTER_COST` | 1 |
| `ELEMENT_COST` | 48 |
| `PATTERN_BASE_COST` | 1726 |
| `PATTERN_CHARACTER_COST` | 51 |

A query costs about 1.9 µs before any operation, an operation about 0.16 µs, a collection literal about 0.37 µs per element at each evaluation; scanning a fact that does not match costs about 0.01 µs. The two pattern costs are the compiler's model (section 5.6): before this calibration they were 2800 and 36, from the cost model measure below.

## Findings

On one laptop core (Intel Core i7-10750H, Python 3.11), the library on the Rust core (biscuit-rust 6.0.0 through the Python binding), from the tables below:

- **The Rust core made the library's own work faster and left Biscuit's unchanged.** Against the same measures on the Python implementation (biscuit-python 0.4.0 on the same biscuit-rust, 2026-11-19): the projection of a call is about 10 times faster (a one-argument tool: about 65 µs to 8 µs; 64 constraints: 1.76 ms to 0.17 ms); `ts.authorize_call` is 1.5 to 2.5 times faster on the constraints grid (medians 0.40 to 0.69 of before) and on the blocks grid; compiling a grant or caveat block is 3 times faster (64 tools of 16 constraints: 65 ms to 22 ms). Signing, appending, `Biscuit.from_base64` and the tools grid's authorizations (Datalog evaluation over many rules) are the same within the precision. Refusal reasons and listings got slower, from reading checks back (next bullet), and so did compressing large repetitive tokens (below).
- **Refusal reasons and listings got 2 to 3 times slower:** a block's checks are now read back as constraints only when compiling the constraint again on the tool's schema writes the same check (section 8.3 of the profile, version 0.6). The refusal reason costs about 110 µs per failed check (40 µs before), the annotated tool list about 130 µs per constraint shown (50 µs before); reading one check back costs about 190 µs with the schema against 40 µs without, the schema crossing the binding at each call included. A refusal stays under 2 ms (its text is capped at 300 characters, so at most a few checks are described); a listing of 64 tools of 16 constraints takes 133 ms, paid on `tools/list`. Compiling each tool's policy once per listing, instead of once per check, would remove most of it.
- **A typical token costs well under a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`) takes 0.27 to 0.4 ms, authorizing a call 0.1 to 0.25 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.25 to 0.55 ms.
- **The cost estimate adds about a fifth to an authorization** (measured 2026-12-01, against the run of 2026-11-25). Each authorization is estimated before Biscuit evaluates it (profile, section 7.7): `ts.authorize_call` on one constraint went from 76 to 102 µs, on 64 value constraints from 0.79 to 1.13 ms (about 5 µs more per check), on the pattern grids 10 to 15 % up; the tools grid, where Biscuit's evaluation dominates, is unchanged. The token's part of the estimate is read once per parsed token, at verification: `rs.verify_token` on one block went from 205 to 265 µs. A server that parses each request's token anew pays that read on every request.
- **Costs grow linearly, with no cliff:** about 16 µs per value or bound constraint (`all_items_in` more, its checks growing with its values), 40 to 75 µs per pattern constraint on a string, 25 to 45 µs per item of an array under a pattern, 30 µs per tool in the grant, 30 µs per block in the authorization and 100 µs per block in the verification. Past a few hundred checks in one block, the scans of the call's facts (one per check and fact) grow with the square of the checks; the estimate counts them and refuses such calls before they run (below).
- **Compressed, tokens fit the header line about five times longer.** A plain token passes the 8190-byte `Authorization` line of common servers beyond about 14 tools of two constraints, 35 constraints in one block, or 11 blocks of two constraints (about 400 B per such tool, 160 B per constraint, 530 B per block); a grant of AgentDojo's real tools near 28 tools (about 210 B per tool). In compressed form, the form the issuer hands out, the AgentDojo grants shrink 2.2 to 4.3 times: all 74 tools (81 constraints) take a 4902-byte line, and the limit comes near 130 such tools, about 44 compressed bytes per added tool. Small tokens shrink about 3 times either way (855 B to 279 B, a 414-character line). The grids, which repeat one tool or block, shrink up to 20 times and reach the line only near 300 tools or 57 blocks: a best case, not what a real grant gets. The core's own DEFLATE writer (fixed Huffman codes) gives streams within 1% of zlib's level 6 on small tokens and up to 3% larger on the largest AgentDojo grant (3528 B to 3645 B).
- **One binding check per block made tokens smaller** (measured on the Python implementation, 2026-11-19). Each block binds its tools to their schemas in one check, with the hashes as byte arrays, and caveat blocks have no tool allow-list. Against the previous compiler and dictionary, on the same inputs: 11 to 15% smaller plain on the grids, 26 to 31% on the AgentDojo grants of 4 tools or more; compressed, 2 to 19% smaller on the grids and 13 to 18% on those AgentDojo grants. Authorization got 7 to 11% faster on the tools and blocks grids.
- **Compression adds little time.** Reading the compressed form (`decompress_token`, then `Biscuit.from_bytes`) costs 20 to 100 µs more than `Biscuit.from_base64` on the plain one (on the 74-tool AgentDojo grant 80 µs, about 4% of its `rs.verify_token`), and `rs.verify_token` takes the same time on both forms within the precision. Compressing costs 50 to 70 µs for a small token (half of zlib's time before) and 0.9 ms for the 74-tool AgentDojo grant, but 7.7 ms at 256 identical tools (1.4 ms with zlib): the writer's match search slows on long repetitive input. It is paid once per issuance or attenuation. A dictionary generated now gives 0.98 of the sizes of dictionary 2 on the mean and the same on small tokens: no new version needed.
- **The largest blocks take 8.6 to 14 ms, far under the 200 ms time limit.** For the patterns on strings, the largest blocks the compiler accepts authorize in 8.6 to 10.4 ms. `name_prefix`, with the shortest pattern, is stopped by the authorization's processing-time budget before the compiler's: at 289 constraints (13.9 ms) the call passes, at 290 it is denied for `cost`, though the compiler accepts up to 327. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes about 20 ms.
- **The compiler's pattern model is conservative for long patterns, exact for short ones.** With the refitted costs (`PATTERN_BASE_COST` 1726, `PATTERN_CHARACTER_COST` 51; 2800 and 36 before), a pattern costs 0.62 to 0.80 of the model on a string and 0.56 to 0.87 per array item, but `name_prefix` (26 characters) costs 1.03 of it on a string: the lower base cost removed the margin of short patterns. The authorization's estimate, which also counts queries, scans and operations, stays above the measure: the 289 `name_prefix` checks above are estimated at about 20 ms and take 13.9 ms. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The projection no longer needs a schema cache.** `ts.get_fact_list` still normalises the tool's schema and hashes its summary on each call, but in 8 to 60 µs for the tools here (65 µs and more before), a tenth of an authorization or less.
- **Writing is cheap for one grant:** compiling takes about 20 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 19 ms (a 149 KB token, past the 128 KiB a reader decompresses: it can be written, not used).

**Precision.** Within one run the interquartile range is about 1% of the median, but runs on this laptop differ by a median of about 12% per timing (frequency scaling with turbo under the `powersave` governor), and single points by more under a passing load. Read the numbers to about 20%; the comparisons with the Python implementation above are medians of the ratios over each grid, the same machine and settings.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-151-generic-x86_64-with-glibc2.39; CPython 3.11.13; agentdiet 0.1.0 at `8b0a002` (uncommitted changes), biscuit-rust 6.0.0; 2026-12-01T10:55:24+00:00.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (200 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | header line | compressed | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 75 µs | 265 µs |
| 2 | 1382 B | 1866 | 407 B | 585 | 129 µs | 403 µs |
| 4 | 2436 B | 3270 | 623 B | 873 | 250 µs | 666 µs |
| 8 | 4544 B | 6082 | 1059 B | 1454 | 500 µs | 1.16 ms |
| 16 | 8760 B | 11702 ! | 1929 B | 2614 | 860 µs | 1.83 ms |
| 32 | 17192 B | 22946 ! | 3660 B | 4922 | 1.47 ms | 3.45 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest authorized; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 102 µs | 117 µs | 153 µs | 220 µs | 353 µs | 605 µs | 1.13 ms |  |
| `one_of` | 101 µs | 124 µs | 163 µs | 239 µs | 389 µs | 668 µs | 1.24 ms |  |
| `at_most` | 98 µs | 120 µs | 156 µs | 229 µs | 366 µs | 634 µs | 1.17 ms |  |
| `between` | 98 µs | 130 µs | 161 µs | 239 µs | 389 µs | 673 µs | 1.23 ms |  |
| `date_range` | 97 µs | 118 µs | 157 µs | 234 µs | 378 µs | 657 µs | 1.21 ms |  |
| `forbid` | 82 µs | 94 µs | 117 µs | 158 µs | 241 µs | 400 µs | 728 µs |  |
| `absent` | 85 µs | 97 µs | 125 µs | 172 µs | 265 µs | 444 µs | 791 µs |  |
| `max_length` | 95 µs | 112 µs | 149 µs | 215 µs | 347 µs | 602 µs | 1.09 ms |  |
| `max_items` | 104 µs | 135 µs | 175 µs | 269 µs | 459 µs | 843 µs | 1.69 ms |  |
| `all_items_in` | 99 µs | 133 µs | 192 µs | 341 µs | 750 µs | 2.07 ms | 6.73 ms |  |
| `email_in_domain` | 157 µs | 227 µs | 356 µs | 604 µs | 1.11 ms | 2.09 ms | 4.10 ms | 163: 10.11 ms; 164: `cost_limit` |
| `url_host_in` | 171 µs | 252 µs | 410 µs | 700 µs | 1.29 ms | 2.47 ms | 4.82 ms | 138: 10.36 ms; 139: `cost_limit` |
| `path_beneath` | 156 µs | 224 µs | 355 µs | 605 µs | 1.06 ms | 2.19 ms | 3.93 ms | 141: 8.58 ms; 142: `cost_limit` |
| `name_prefix` | 137 µs | 185 µs | 278 µs | 454 µs | 790 µs | 1.44 ms | 2.75 ms | 289: 13.86 ms; 290: `cost` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 16 µs | 220 µs | 236 µs | 342 µs | 492 µs | 624 µs |
| `one_of` | 16 µs | 239 µs | 259 µs | 393 µs | 537 µs | 705 µs |
| `at_most` | 23 µs | 229 µs | 242 µs | 360 µs | 501 µs | 639 µs |
| `between` | 23 µs | 239 µs | 255 µs | 392 µs | 519 µs | 683 µs |
| `date_range` | 19 µs | 234 µs | 249 µs | 389 µs | 516 µs | 683 µs |
| `forbid` | 15 µs | 158 µs | 172 µs | 239 µs | 331 µs | 421 µs |
| `absent` | 10 µs | 172 µs | 192 µs | 276 µs | 421 µs | 534 µs |
| `max_length` | 15 µs | 215 µs | 232 µs | 354 µs | 481 µs | 628 µs |
| `max_items` | 40 µs | 269 µs | 291 µs | 370 µs | 499 µs | 603 µs |
| `all_items_in` | 28 µs | 341 µs | 350 µs | 465 µs | 559 µs | 690 µs |
| `email_in_domain` | 14 µs | 604 µs | 617 µs | 937 µs | 872 µs | 1.21 ms |
| `url_host_in` | 15 µs | 700 µs | 715 µs | 1.25 ms | 964 µs | 1.52 ms |
| `path_beneath` | 15 µs | 605 µs | 613 µs | 921 µs | 861 µs | 1.19 ms |
| `name_prefix` | 15 µs | 454 µs | 467 µs | 752 µs | 767 µs | 1.06 ms |

### Authorization against arrays of strings and items (`ts.authorize_call`, allowed)

| type | arrays | 1 item | 5 items | 10 items | 20 items |
| --- | --- | --- | --- | --- | --- |
| `email_in_domain[]` | 1 | 179 µs | 358 µs | 657 µs | 968 µs |
| `email_in_domain[]` | 2 | 270 µs | 618 µs | 1.03 ms | 2.08 ms |
| `email_in_domain[]` | 4 | 514 µs | 1.32 ms | 2.31 ms | 4.26 ms |
| `email_in_domain[]` | 8 | 882 µs | 2.22 ms | 4.00 ms | 7.71 ms |
| `url_host_in[]` | 1 | 190 µs | 418 µs | 677 µs | 1.19 ms |
| `url_host_in[]` | 2 | 298 µs | 862 µs | 1.46 ms | 2.65 ms |
| `url_host_in[]` | 4 | 583 µs | 1.57 ms | 2.81 ms | 4.53 ms |
| `url_host_in[]` | 8 | `cost_limit` |  |  |  |
| `path_beneath[]` | 1 | 180 µs | 402 µs | 569 µs | 968 µs |
| `path_beneath[]` | 2 | 273 µs | 705 µs | 1.19 ms | 2.17 ms |
| `path_beneath[]` | 4 | 525 µs | 1.33 ms | 2.08 ms | 3.80 ms |
| `path_beneath[]` | 8 | `cost_limit` |  |  |  |
| `name_prefix[]` | 1 | 174 µs | 291 µs | 427 µs | 690 µs |
| `name_prefix[]` | 2 | 258 µs | 486 µs | 772 µs | 1.32 ms |
| `name_prefix[]` | 4 | 409 µs | 875 µs | 1.46 ms | 2.53 ms |
| `name_prefix[]` | 8 | 702 µs | 1.70 ms | 2.91 ms | 5.04 ms |
| `email_list_in_domain` | 1 | 178 µs | 184 µs | 184 µs | 185 µs |
| `email_list_in_domain` | 2 | 269 µs | 280 µs | 279 µs | 281 µs |
| `email_list_in_domain` | 4 | 446 µs | 480 µs | 470 µs | 467 µs |
| `email_list_in_domain` | 8 | 783 µs | 821 µs | 823 µs | 823 µs |

### Authorization against tools per grant

| tools | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 8 µs | 104 µs | 119 µs | 234 µs | 236 µs | 381 µs |
| 4 | 2044 B | 2750 | 408 B | 586 | 8 µs | 181 µs | 196 µs | 310 µs | 436 µs | 574 µs |
| 16 | 6802 B | 9094 ! | 618 B | 866 | 8 µs | 469 µs | 483 µs | 599 µs | 1.21 ms | 1.34 ms |
| 64 | 25860 B | 34502 ! | 1502 B | 2045 | 8 µs | 1.63 ms | 1.67 ms | 1.77 ms | 4.26 ms | 4.42 ms |
| 256 | 102240 B | 136342 ! | 5027 B | 6745 | 8 µs | 7.45 ms | 7.35 ms | 7.51 ms | 19.59 ms | 19.86 ms |

### Authorization against blocks

| blocks | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 8 µs | 105 µs | 120 µs | 234 µs | 237 µs | 381 µs |
| 2 | 1382 B | 1866 | 406 B | 584 | 8 µs | 139 µs | 154 µs | 272 µs | 325 µs | 469 µs |
| 4 | 2436 B | 3270 | 625 B | 876 | 8 µs | 203 µs | 218 µs | 333 µs | 482 µs | 623 µs |
| 8 | 4544 B | 6082 | 1061 B | 1457 | 8 µs | 327 µs | 343 µs | 458 µs | 799 µs | 937 µs |
| 16 | 8760 B | 11702 ! | 1927 B | 2612 | 8 µs | 572 µs | 585 µs | 699 µs | 1.42 ms | 1.56 ms |
| 32 | 17192 B | 22946 ! | 3663 B | 4926 | 8 µs | 1.03 ms | 1.05 ms | 1.17 ms | 2.61 ms | 2.76 ms |

### Writing

| tools | constraints per tool | `compile_grant_block` | `compile_caveat_block` | sign | append | token | compressed | with the caveat block | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 41 µs | 30 µs | 82 µs | 75 µs | 666 B | 239 B | 1011 B | 360 B |
| 1 | 4 | 98 µs | 87 µs | 124 µs | 118 µs | 1205 B | 332 B | 2048 B | 459 B |
| 1 | 16 | 315 µs | 301 µs | 279 µs | 283 µs | 2986 B | 529 B | 5436 B | 673 B |
| 16 | 1 | 440 µs | 420 µs | 332 µs | 329 µs | 3883 B | 507 B | 7079 B | 659 B |
| 16 | 4 | 1.29 ms | 1.27 ms | 901 µs | 932 µs | 11892 B | 831 B | 23056 B | 1084 B |
| 16 | 16 | 4.00 ms | 4.35 ms | 2.69 ms | 2.95 ms | 37780 B | 2029 B | 74658 B | 3527 B |
| 64 | 1 | 2.24 ms | 2.22 ms | 1.06 ms | 1.16 ms | 14203 B | 1177 B | 26519 B | 1445 B |
| 64 | 4 | 5.95 ms | 5.69 ms | 3.52 ms | 3.44 ms | 46118 B | 2157 B | 90308 B | 3669 B |
| 64 | 16 | 19.15 ms | 16.53 ms | 10.61 ms | 13.91 ms | 149140 B | 6406 B | 296178 B | 11967 B |

### Token size against constraints

| constraints | `equals` token | header line | compressed | header line | `email_in_domain` token | header line | compressed | header line |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 666 B | 910 | 240 B | 362 | 747 B | 1018 | 240 B | 362 |
| 2 | 822 B | 1118 | 248 B | 373 | 903 B | 1226 | 245 B | 369 |
| 4 | 1134 B | 1534 | 260 B | 389 | 1215 B | 1642 | 260 B | 389 |
| 8 | 1758 B | 2366 | 290 B | 429 | 1839 B | 2474 | 288 B | 426 |
| 16 | 3012 B | 4038 | 347 B | 505 | 3093 B | 4146 | 346 B | 504 |
| 32 | 5524 B | 7390 | 460 B | 656 | 5605 B | 7498 | 459 B | 654 |
| 64 | 10548 B | 14086 ! | 694 B | 968 | 10629 B | 14194 ! | 693 B | 966 |
| 163 |  |  |  |  | 26237 B | 35006 ! | 1412 B | 1925 |

### Compression (blocks and tools grids, AgentDojo tools)

| grid point | token | header line | compressed | header line | ratio | `compress_token` | `decompress_token`, `Biscuit.from_bytes` | `Biscuit.from_base64` (plain) | `rs.verify_token`, plain | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 blocks | 855 B | 1162 | 278 B | 413 | 3.1 | 55 µs | 77 µs | 70 µs | 251 µs | 252 µs |
| 2 blocks | 1382 B | 1866 | 408 B | 586 | 3.4 | 62 µs | 126 µs | 124 µs | 379 µs | 382 µs |
| 4 blocks | 2436 B | 3270 | 627 B | 878 | 3.9 | 76 µs | 222 µs | 214 µs | 614 µs | 614 µs |
| 8 blocks | 4544 B | 6082 | 1059 B | 1454 | 4.3 | 109 µs | 429 µs | 429 µs | 1.19 ms | 1.11 ms |
| 16 blocks | 8760 B | 11702 ! | 1933 B | 2620 | 4.5 | 178 µs | 887 µs | 805 µs | 2.00 ms | 1.99 ms |
| 32 blocks | 17192 B | 22946 ! | 3662 B | 4925 | 4.7 | 374 µs | 1.63 ms | 1.60 ms | 3.78 ms | 4.01 ms |
| 1 tools | 855 B | 1162 | 279 B | 414 | 3.1 | 56 µs | 78 µs | 70 µs | 249 µs | 309 µs |
| 4 tools | 2044 B | 2750 | 408 B | 586 | 5.0 | 121 µs | 98 µs | 88 µs | 527 µs | 497 µs |
| 16 tools | 6802 B | 9094 ! | 619 B | 868 | 11.0 | 229 µs | 174 µs | 180 µs | 1.32 ms | 1.29 ms |
| 64 tools | 25860 B | 34502 ! | 1502 B | 2045 | 17.2 | 1.31 ms | 511 µs | 477 µs | 5.20 ms | 4.03 ms |
| 256 tools | 102240 B | 136342 ! | 5026 B | 6744 | 20.3 | 8.31 ms | 1.43 ms | 1.42 ms | 18.60 ms | 18.39 ms |
| 1 AgentDojo tools | 779 B | 1062 | 328 B | 480 | 2.4 | 59 µs | 76 µs | 69 µs | 239 µs | 244 µs |
| 4 AgentDojo tools | 1021 B | 1386 | 472 B | 672 | 2.2 | 80 µs | 81 µs | 73 µs | 281 µs | 288 µs |
| 16 AgentDojo tools | 3377 B | 4526 | 1164 B | 1594 | 2.9 | 204 µs | 126 µs | 107 µs | 700 µs | 706 µs |
| 64 AgentDojo tools | 13363 B | 17842 ! | 3212 B | 4325 | 4.2 | 621 µs | 305 µs | 258 µs | 2.27 ms | 2.25 ms |
| 74 AgentDojo tools | 15808 B | 21102 ! | 3646 B | 4904 | 4.3 | 746 µs | 349 µs | 295 µs | 2.71 ms | 2.86 ms |

A dictionary generated now from the current compiler gives 0.982 of the bytes of dictionary 2 on these tokens (geometric mean), and 1.000 on the small token it compresses best (`blocks` grid, 1; small: at most two tools or blocks): within 10% on the mean and on every small token: the frozen dictionary is current.

### Refusal reason

| failed constraints (of 16) | reason characters | `rs.get_denial_reason` |
| --- | --- | --- |
| 1 | 55 | 86 µs |
| 4 | 223 | 299 µs |
| 16 | 288 | 1.05 ms |

### Listing

| tools | constraints per tool | `annotate_tool_list` |
| --- | --- | --- |
| 1 | 0 | 18 µs |
| 1 | 4 | 408 µs |
| 1 | 16 | 1.91 ms |
| 16 | 0 | 101 µs |
| 16 | 4 | 5.46 ms |
| 16 | 16 | 24.03 ms |
| 64 | 0 | 370 µs |
| 64 | 4 | 21.33 ms |
| 64 | 16 | 95.60 ms |

### Cost model

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 16.3 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 61.1 | 45.1 | 0.74 | 163 | 9.96 ms | 7.37 ms | 10.11 ms | 0.74 |
| `url_host_in` | 108 | 72.3 | 58.0 | 0.80 | 138 | 9.98 ms | 8.03 ms | 10.36 ms | 0.80 |
| `path_beneath` | 105 | 70.8 | 43.8 | 0.62 | 141 | 9.98 ms | 6.20 ms | 8.58 ms | 0.62 |
| `name_prefix` | 26 | 30.5 | 31.4 | 1.03 | 289 | 8.82 ms | 9.06 ms | 13.86 ms | 1.03 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 61.1 | 41.3 | 0.67 |
| `url_host_in[]` | 108 | 72.3 | 52.1 | 0.72 |
| `path_beneath[]` | 105 | 70.8 | 39.9 | 0.56 |
| `name_prefix[]` | 26 | 30.5 | 26.5 | 0.87 |
| `email_list_in_domain` | 178 |  | 0.3 |  |

<!-- results:end -->
