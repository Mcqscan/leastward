# AgentDiet overhead

What AgentDiet costs in time and token size, measured on the core library ([python/agentdiet](../../python/agentdiet)) alone: no model, no network, no running gateway or server. The inputs are fixed (schemas, policies, calls, root key, time), so reruns on one machine are comparable; results are published with the machine and the versions they were measured on.

## What is measured

- **Verification**: `Biscuit.from_base64` with the root public key, and `rs.verify_token` (verification plus the expiry, audience and compiler-version checks), against the number of blocks.
- **Authorization**, each point as six timings: the projection of the call alone (`ts.get_fact_list`); `ts.authorize_call` on an allowed and on a denied call; `rs.authorize_call` on the denied call (with the refusal reason); `rs.decide_call` on both (the gateway's and the embedded server's path: the listing question, then the authorization). Against:
  - the number of constraints of one type in one block, one argument each: the value and bound types (`equals`, `one_of`, `at_most`, `between`, `date_range`, `forbid`, `absent`, `max_length`, `max_items`, `all_items_in`) at 1 to 64, the pattern types on strings (`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`) at 1 to 64, then the largest count the compiler's cost model accepts and the first it refuses;
  - arrays of strings under a pattern type (default item bound, 20) and the comma-separated `email_list_in_domain`: 1 to 8 arrays, 1 to 20 items, up to the compiler's limit;
  - the number of tools in the grant (1 to 256, two constraints each, the called tool last);
  - the number of blocks (1 to 32: the authority block and caveat blocks narrowing the same tool).

  The allowed call passes every constraint; the denied call fails only the last one, so every check is evaluated either way. Authorizations run with a 1 s time limit, so the curves continue past the default of 20 ms; a point over 20 ms is marked.
- **Writing**: `compile_grant_block`, `compile_caveat_block`, signing (`.build(private_key)`) and attenuation (`token.append`), against tools (1 to 64) and constraints per tool (1 to 16, cycling through the value and bound types).
- **Size**: token bytes and the `Authorization: Bearer` header line of every token above, plain and compressed (`agentdiet.compression`: bytes of the DEFLATE stream, header line of `agentdiet-deflate-1.…`), against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Compression**: on the tokens of the blocks and tools grids (about 1 KB to 120 KB), and on grants of real tool schemas: the first 1 to 74 tools of AgentDojo's four suites, up to two constraints per tool chosen from each argument's type and name, with values that differ by argument (schemas in [data/agentdojo_tools.json](data/agentdojo_tools.json), exported by `scripts/export_agentdojo_schemas.py`; AgentDojo is MIT-licensed, notice in [data/agentdojo_LICENSE](data/agentdojo_LICENSE)). The grids repeat one shape (same schema, constraints and values on every tool or block), which DEFLATE compresses far better than a real grant: their sizes are a best case. Measured: `compress_token`, `decompress_token` with `Biscuit.from_bytes`, the plain `Biscuit.from_base64`, and `rs.verify_token` on both forms; and the size a dictionary generated now from the current compiler would give on the same tokens, against the frozen dictionary 1 (a gap of more than about 10% is the signal to cut a new version of the compressed form).
- **Refusal**: building the refusal reason (`rs.get_denial_reason`: failed checks read back from the token) for 1 to 16 failed constraints.
- **Listing**: `listing.annotate_tool_list` against tools and constraints per tool.
- **Cost model**: the measured cost of pattern constraints against the profile's estimate (section 5.6: `PATTERN_BASE_COST` 2800 plus `PATTERN_CHARACTER_COST` 36 per character, in hundredths of a µs, summed per block up to `MAX_PATTERN_COST`, 10 ms; an array counts its item bound, 20 by default). Biscuit compiles a pattern at each evaluation, which the model assumes.

## How to run

```bash
cd benchmarks/overhead
uv run python -m agentdiet_overhead.run --machine <name>        # all measures, about 30 min
uv run python -m agentdiet_overhead.run --machine <name> --only blocks --only tools  # merged into the results
uv run --group plots python -m agentdiet_overhead.report --machine <name> --plots
uv run pytest                                                    # smoke run and case checks
```

`run` writes `results/<name>/overhead.json`: per measure and point, the median, quartiles, min and max of 11 runs (each at least 50 ms long, after a warm-up), and the machine, OS, Python, biscuit-python, biscuit-rust and agentdiet versions and commit. `report` writes the tables below from it, and with `--plots` three PNGs next to it. `--only` reruns some measures and merges them into the machine's existing results, which then name the rerun (commit, date). `--quick` runs the first two values of each grid with few repeats, for tests.

Close other programs and keep the laptop on mains power: frequency scaling makes the spread larger.

## Findings

On one laptop core (Intel Core i7-10750H, Python 3.11, biscuit-python 0.4.0), from the tables below:

- **A typical token costs well under a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`) takes about 0.3 ms, authorizing a call 0.2 to 0.5 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.5 to 1 ms.
- **Costs grow linearly, with no cliff:** about 35 µs per value or bound constraint, 70 to 90 µs per pattern constraint on a string, 45 to 80 µs per item of an array under a pattern, 30 µs per tool in the grant, 30 µs per block in the authorization and 140 µs per block in the verification.
- **Compressed, tokens fit the header line about four times longer.** A plain token passes the 8190-byte `Authorization` line of common servers beyond about 12 tools of two constraints, 35 constraints in one block, or 9 blocks of two constraints (about 470 B per such tool, 160 B per constraint, 620 B per block); a grant of AgentDojo's real tools near 20 tools. In compressed form, the form the issuer hands out, the AgentDojo grants shrink 2.5 to 5 times: all 74 tools (81 constraints) take a 5778-byte line, and the limit comes near 100 such tools, about 58 compressed bytes per tool. Small tokens shrink about 3 times either way (958 B to 295 B, a 436-character line). The grids, which repeat one tool or block, shrink up to 23 times and reach the line only near 300 tools or 55 blocks: a best case, not what a real grant gets. The dictionary halves small tokens against DEFLATE alone; on large real grants it gains about 8%.
- **Compression adds no meaningful time.** Reading the compressed form (`decompress_token`, then `Biscuit.from_bytes`) costs 7 to 150 µs more than `Biscuit.from_base64` on the plain one (the most on the 74-tool AgentDojo grant, about 3.5% of its `rs.verify_token`), and `rs.verify_token` takes the same time on both forms within 4%. Compressing costs 0.1 ms for a small token to 2 to 3 ms at 256 tools, paid once per issuance or attenuation. A dictionary generated now gives the same sizes as dictionary 1 (ratio 1.000).
- **No single authorization reached the default 20 ms limit.** The largest blocks the compiler accepts take 13 to 19 ms in all (`name_prefix` at 267 constraints: 18.5 ms), so the cost cap keeps one block under the limit on this machine, with little margin; a slower machine or several such blocks reach it, and the call is then refused (`limit`), which fails closed. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes 21 to 22 ms while each evaluation stays under 20 ms.
- **The cost model is conservative.** Measured, a pattern costs 0.69 to 0.91 of the model's estimate on a string (0.57 to 0.94 across three runs, see Precision) and 0.66 to 1.0 per array item; the 10 ms of `MAX_PATTERN_COST` is 7 to 9 ms of pattern time here. No change of `MAX_PATTERN_COST`, `PATTERN_BASE_COST` or `DEFAULT_MAX_ITEMS` is suggested by these numbers. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The projection redoes the schema at every call.** `ts.get_fact_list` normalises the tool's schema and hashes its summary on each call, without a cache: about 60 µs for a one-argument tool, plus about 25 µs per argument (declared and sent), a third to a half of an authorization. A cache by schema would remove most of it.
- **Writing is cheap for one grant:** compiling takes about 60 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 64 ms.
- **Refusals and listings stay small:** the refusal reason costs about 40 µs per failed check (its text is capped at 300 characters); the annotated tool list about 50 µs per constraint shown.

**Precision.** Within one run the interquartile range is about 1% of the median, but a second run right after the committed one differed by a median of 12% per timing (by measure from −12% to +19%: frequency scaling on a laptop with turbo under the `powersave` governor), and one point (256 tools, allowed call) by a factor of 2.5 under a passing load. Read the numbers to about 20%.

The measures run again for the compressed form (verification, constraints, tools, blocks, writing) came out within the precision below of the first run; the last rerun of `compression` ran 30 to 45% slower across the board than the one before it (machine state), so compare its timings with each other, not with the other tables.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-149-generic-x86_64-with-glibc2.39; CPython 3.11.13; agentdiet 0.1.0 at `ad68655`, biscuit-python 0.4.0 (biscuit-rust 6.0.0); 2026-11-19T12:16:09+00:00. Rerun at `eb42f60`, 2026-11-19T14:58:15+00:00: verification, constraints, tools, blocks, writing, compression. Rerun at `f2c5b9c`, 2026-11-19T15:41:49+00:00: compression.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (20 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | header line | compressed | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1302 | 296 B | 437 | 71 µs | 300 µs |
| 2 | 1582 B | 2134 | 422 B | 605 | 127 µs | 409 µs |
| 4 | 2830 B | 3798 | 643 B | 900 | 225 µs | 674 µs |
| 8 | 5326 B | 7126 | 1087 B | 1492 | 439 µs | 1.21 ms |
| 16 | 10318 B | 13782 ! | 1946 B | 2637 | 822 µs | 2.22 ms |
| 32 | 20302 B | 27094 ! | 3610 B | 4856 | 1.62 ms | 4.30 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest compiled; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 192 µs | 198 µs | 297 µs | 439 µs | 743 µs | 1.36 ms | 2.55 ms |  |
| `one_of` | 156 µs | 204 µs | 298 µs | 456 µs | 776 µs | 1.42 ms | 2.74 ms |  |
| `at_most` | 152 µs | 195 µs | 281 µs | 430 µs | 731 µs | 1.31 ms | 2.47 ms |  |
| `between` | 193 µs | 217 µs | 306 µs | 474 µs | 805 µs | 1.47 ms | 2.77 ms |  |
| `date_range` | 169 µs | 221 µs | 313 µs | 491 µs | 836 µs | 1.51 ms | 2.87 ms |  |
| `forbid` | 146 µs | 183 µs | 259 µs | 390 µs | 647 µs | 1.17 ms | 2.20 ms |  |
| `absent` | 124 µs | 177 µs | 207 µs | 292 µs | 413 µs | 713 µs | 1.29 ms |  |
| `max_length` | 154 µs | 199 µs | 286 µs | 445 µs | 754 µs | 1.38 ms | 2.60 ms |  |
| `max_items` | 218 µs | 317 µs | 498 µs | 896 µs | 1.65 ms | 3.42 ms | 6.33 ms |  |
| `all_items_in` | 227 µs | 380 µs | 581 µs | 1.06 ms | 2.09 ms | 4.59 ms | 12.58 ms |  |
| `email_in_domain` | 247 µs | 353 µs | 545 µs | 948 µs | 1.76 ms | 2.79 ms | 5.16 ms | 169: 13.54 ms; 170: `cost_limit` |
| `url_host_in` | 235 µs | 340 µs | 535 µs | 898 µs | 1.79 ms | 3.34 ms | 6.44 ms | 149: 14.83 ms; 150: `cost_limit` |
| `path_beneath` | 233 µs | 332 µs | 518 µs | 857 µs | 1.52 ms | 2.86 ms | 5.54 ms | 151: 12.96 ms; 152: `cost_limit` |
| `name_prefix` | 210 µs | 290 µs | 438 µs | 709 µs | 1.25 ms | 2.31 ms | 4.43 ms | 267: 18.48 ms; 268: `cost_limit` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 260 µs | 439 µs | 446 µs | 525 µs | 810 µs | 913 µs |
| `one_of` | 258 µs | 456 µs | 472 µs | 580 µs | 858 µs | 985 µs |
| `at_most` | 254 µs | 430 µs | 442 µs | 541 µs | 802 µs | 1.09 ms |
| `between` | 284 µs | 474 µs | 488 µs | 612 µs | 855 µs | 995 µs |
| `date_range` | 298 µs | 491 µs | 506 µs | 650 µs | 891 µs | 1.05 ms |
| `forbid` | 252 µs | 390 µs | 398 µs | 477 µs | 692 µs | 781 µs |
| `absent` | 137 µs | 292 µs | 297 µs | 383 µs | 629 µs | 746 µs |
| `max_length` | 263 µs | 445 µs | 458 µs | 548 µs | 823 µs | 926 µs |
| `max_items` | 672 µs | 896 µs | 967 µs | 1.05 ms | 1.39 ms | 1.54 ms |
| `all_items_in` | 715 µs | 1.06 ms | 1.18 ms | 1.48 ms | 1.56 ms | 1.81 ms |
| `email_in_domain` | 305 µs | 948 µs | 938 µs | 1.32 ms | 1.41 ms | 1.78 ms |
| `url_host_in` | 253 µs | 898 µs | 988 µs | 1.45 ms | 1.39 ms | 1.85 ms |
| `path_beneath` | 276 µs | 857 µs | 865 µs | 1.18 ms | 1.27 ms | 1.58 ms |
| `name_prefix` | 277 µs | 709 µs | 718 µs | 985 µs | 1.20 ms | 1.42 ms |

### Authorization against arrays of strings and items (`ts.authorize_call`, allowed)

| type | arrays | 1 item | 5 items | 10 items | 20 items |
| --- | --- | --- | --- | --- | --- |
| `email_in_domain[]` | 1 | 312 µs | 645 µs | 1.03 ms | 1.76 ms |
| `email_in_domain[]` | 2 | 474 µs | 1.14 ms | 1.65 ms | 3.33 ms |
| `email_in_domain[]` | 4 | 767 µs | 2.08 ms | 3.15 ms | 6.51 ms |
| `email_in_domain[]` | 8 | 1.36 ms | 3.56 ms | 6.23 ms | 11.32 ms |
| `url_host_in[]` | 1 | 327 µs | 667 µs | 1.18 ms | 1.82 ms |
| `url_host_in[]` | 2 | 553 µs | 1.14 ms | 1.92 ms | 3.41 ms |
| `url_host_in[]` | 4 | 912 µs | 2.11 ms | 3.66 ms | 6.66 ms |
| `url_host_in[]` | 8 | `cost_limit` |  |  |  |
| `path_beneath[]` | 1 | 318 µs | 600 µs | 933 µs | 1.78 ms |
| `path_beneath[]` | 2 | 523 µs | 1.15 ms | 1.66 ms | 2.89 ms |
| `path_beneath[]` | 4 | 773 µs | 1.82 ms | 3.09 ms | 5.61 ms |
| `path_beneath[]` | 8 | `cost_limit` |  |  |  |
| `name_prefix[]` | 1 | 295 µs | 494 µs | 724 µs | 1.17 ms |
| `name_prefix[]` | 2 | 440 µs | 817 µs | 1.42 ms | 2.17 ms |
| `name_prefix[]` | 4 | 688 µs | 1.44 ms | 2.36 ms | 4.14 ms |
| `name_prefix[]` | 8 | 1.20 ms | 2.74 ms | 4.66 ms | 9.78 ms |
| `email_list_in_domain` | 1 | 290 µs | 290 µs | 292 µs | 292 µs |
| `email_list_in_domain` | 2 | 454 µs | 431 µs | 431 µs | 433 µs |
| `email_list_in_domain` | 4 | 674 µs | 694 µs | 707 µs | 707 µs |
| `email_list_in_domain` | 8 | 1.15 ms | 1.20 ms | 1.34 ms | 1.21 ms |

### Authorization against tools per grant

| tools | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1302 | 295 B | 436 | 106 µs | 216 µs | 224 µs | 348 µs | 453 µs | 582 µs |
| 4 | 2359 B | 3170 | 449 B | 641 | 105 µs | 293 µs | 299 µs | 420 µs | 653 µs | 784 µs |
| 16 | 7969 B | 10650 ! | 729 B | 1014 | 106 µs | 575 µs | 582 µs | 696 µs | 1.44 ms | 1.56 ms |
| 64 | 30435 B | 40602 ! | 1659 B | 2254 | 107 µs | 1.70 ms | 1.70 ms | 1.82 ms | 4.58 ms | 4.71 ms |
| 256 | 120447 B | 160618 ! | 5286 B | 7090 | 106 µs | 7.67 ms | 7.65 ms | 8.96 ms | 21.49 ms | 21.79 ms |

### Authorization against blocks

| blocks | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1302 | 295 B | 436 | 105 µs | 217 µs | 225 µs | 358 µs | 462 µs | 580 µs |
| 2 | 1582 B | 2134 | 422 B | 605 | 106 µs | 255 µs | 259 µs | 386 µs | 547 µs | 675 µs |
| 4 | 2830 B | 3798 | 643 B | 900 | 106 µs | 324 µs | 330 µs | 458 µs | 760 µs | 853 µs |
| 8 | 5326 B | 7126 | 1084 B | 1488 | 106 µs | 448 µs | 456 µs | 579 µs | 1.06 ms | 1.19 ms |
| 16 | 10318 B | 13782 ! | 1948 B | 2640 | 106 µs | 694 µs | 701 µs | 821 µs | 1.72 ms | 1.84 ms |
| 32 | 20302 B | 27094 ! | 3611 B | 4857 | 106 µs | 1.18 ms | 1.18 ms | 1.30 ms | 3.11 ms | 3.19 ms |

### Writing

| tools | constraints per tool | `compile_grant_block` | `compile_caveat_block` | sign | append | token | compressed | with the caveat block | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 121 µs | 108 µs | 93 µs | 87 µs | 769 B | 256 B | 1211 B | 377 B |
| 1 | 4 | 325 µs | 295 µs | 138 µs | 131 µs | 1308 B | 351 B | 2248 B | 476 B |
| 1 | 16 | 1.04 ms | 1.02 ms | 297 µs | 297 µs | 3089 B | 548 B | 5636 B | 692 B |
| 16 | 1 | 1.59 ms | 1.61 ms | 430 µs | 454 µs | 5050 B | 610 B | 9798 B | 843 B |
| 16 | 4 | 4.58 ms | 4.57 ms | 968 µs | 1.04 ms | 13059 B | 936 B | 25775 B | 1313 B |
| 16 | 16 | 15.55 ms | 15.55 ms | 2.78 ms | 3.25 ms | 38947 B | 2105 B | 77377 B | 3599 B |
| 64 | 1 | 6.07 ms | 6.82 ms | 1.43 ms | 1.53 ms | 18780 B | 1338 B | 37306 B | 1957 B |
| 64 | 4 | 20.01 ms | 20.30 ms | 3.59 ms | 3.83 ms | 50693 B | 2275 B | 101091 B | 4023 B |
| 64 | 16 | 64.33 ms | 67.02 ms | 11.13 ms | 12.16 ms | 153715 B | 6289 B | 306961 B | 11741 B |

### Token size against constraints

| constraints | `equals` token | header line | compressed | header line | `email_in_domain` token | header line | compressed | header line |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 769 B | 1050 | 256 B | 384 | 850 B | 1158 | 257 B | 385 |
| 2 | 925 B | 1258 | 265 B | 396 | 1006 B | 1366 | 264 B | 394 |
| 4 | 1237 B | 1674 | 278 B | 413 | 1318 B | 1782 | 277 B | 412 |
| 8 | 1861 B | 2506 | 306 B | 450 | 1942 B | 2614 | 305 B | 449 |
| 16 | 3115 B | 4178 | 365 B | 529 | 3196 B | 4286 | 362 B | 525 |
| 32 | 5627 B | 7526 | 480 B | 682 | 5708 B | 7634 | 480 B | 682 |
| 64 | 10651 B | 14226 ! | 653 B | 913 | 10732 B | 14334 ! | 655 B | 916 |
| 169 |  |  |  |  | 27288 B | 36406 ! | 1211 B | 1657 |

### Compression (blocks and tools grids, AgentDojo tools)

| grid point | token | header line | compressed | header line | ratio | `compress_token` | `decompress_token`, `Biscuit.from_bytes` | `Biscuit.from_base64` (plain) | `rs.verify_token`, plain | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 blocks | 958 B | 1302 | 295 B | 436 | 3.2 | 151 µs | 106 µs | 93 µs | 343 µs | 348 µs |
| 2 blocks | 1582 B | 2134 | 422 B | 605 | 3.7 | 179 µs | 174 µs | 151 µs | 546 µs | 572 µs |
| 4 blocks | 2830 B | 3798 | 642 B | 898 | 4.4 | 214 µs | 300 µs | 300 µs | 927 µs | 946 µs |
| 8 blocks | 5326 B | 7126 | 1085 B | 1489 | 4.9 | 278 µs | 610 µs | 551 µs | 1.65 ms | 1.66 ms |
| 16 blocks | 10318 B | 13782 ! | 1946 B | 2637 | 5.3 | 354 µs | 1.23 ms | 1.12 ms | 3.02 ms | 3.10 ms |
| 32 blocks | 20302 B | 27094 ! | 3613 B | 4860 | 5.6 | 510 µs | 2.38 ms | 2.25 ms | 6.28 ms | 6.33 ms |
| 1 tools | 958 B | 1302 | 295 B | 436 | 3.2 | 144 µs | 107 µs | 92 µs | 359 µs | 352 µs |
| 4 tools | 2359 B | 3170 | 446 B | 637 | 5.3 | 200 µs | 137 µs | 117 µs | 663 µs | 680 µs |
| 16 tools | 7969 B | 10650 ! | 731 B | 1017 | 10.9 | 297 µs | 260 µs | 219 µs | 1.93 ms | 1.85 ms |
| 64 tools | 30435 B | 40602 ! | 1655 B | 2249 | 18.4 | 701 µs | 703 µs | 598 µs | 7.05 ms | 6.93 ms |
| 256 tools | 120447 B | 160618 ! | 5281 B | 7084 | 22.8 | 2.60 ms | 2.77 ms | 2.56 ms | 33.61 ms | 33.77 ms |
| 1 AgentDojo tools | 885 B | 1202 | 315 B | 462 | 2.8 | 145 µs | 111 µs | 92 µs | 321 µs | 338 µs |
| 4 AgentDojo tools | 1373 B | 1854 | 541 B | 764 | 2.5 | 204 µs | 122 µs | 101 µs | 436 µs | 437 µs |
| 16 AgentDojo tools | 4887 B | 6538 | 1382 B | 1885 | 3.5 | 359 µs | 227 µs | 165 µs | 1.04 ms | 1.05 ms |
| 64 AgentDojo tools | 19099 B | 25490 ! | 3764 B | 5061 | 5.1 | 847 µs | 549 µs | 417 µs | 3.48 ms | 3.58 ms |
| 74 AgentDojo tools | 22424 B | 29922 ! | 4302 B | 5778 | 5.2 | 1000 µs | 666 µs | 514 µs | 4.39 ms | 4.45 ms |

A dictionary generated now from the current compiler gives 1.000 of the bytes of dictionary 1 on these tokens (geometric mean): within 10%: the frozen dictionary is current.

### Refusal reason

| failed constraints (of 16) | reason characters | `rs.get_denial_reason` |
| --- | --- | --- |
| 1 | 55 | 43 µs |
| 4 | 223 | 151 µs |
| 16 | 288 | 631 µs |

### Listing

| tools | constraints per tool | `annotate_tool_list` |
| --- | --- | --- |
| 1 | 0 | 31 µs |
| 1 | 4 | 263 µs |
| 1 | 16 | 1.04 ms |
| 16 | 0 | 211 µs |
| 16 | 4 | 3.29 ms |
| 16 | 16 | 13.41 ms |
| 64 | 0 | 673 µs |
| 64 | 4 | 13.03 ms |
| 64 | 16 | 53.03 ms |

### Cost model

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 37.6 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 59.0 | 40.8 | 0.69 | 169 | 9.96 ms | 7.04 ms | 13.54 ms | 0.71 |
| `url_host_in` | 108 | 66.9 | 60.9 | 0.91 | 149 | 9.97 ms | 9.08 ms | 14.83 ms | 0.91 |
| `path_beneath` | 105 | 65.8 | 47.0 | 0.71 | 151 | 9.94 ms | 7.13 ms | 12.96 ms | 0.72 |
| `name_prefix` | 26 | 37.4 | 31.0 | 0.83 | 267 | 9.98 ms | 8.29 ms | 18.48 ms | 0.83 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 59.0 | 59.0 | 1.00 |
| `url_host_in[]` | 108 | 66.9 | 61.2 | 0.91 |
| `path_beneath[]` | 105 | 65.8 | 56.1 | 0.85 |
| `name_prefix[]` | 26 | 37.4 | 24.8 | 0.66 |
| `email_list_in_domain` | 178 |  | 0.0 |  |

<!-- results:end -->
