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
- **Size**: token bytes and the `Authorization: Bearer` header line of every token above, plain and compressed (`agentdiet.compression`: bytes of the DEFLATE stream, header line of `agentdiet-deflate-2.…`), against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Compression**: on the tokens of the blocks and tools grids (about 1 KB to 120 KB), and on grants of real tool schemas: the first 1 to 74 tools of AgentDojo's four suites, up to two constraints per tool chosen from each argument's type and name, with values that differ by argument (schemas in [data/agentdojo_tools.json](data/agentdojo_tools.json), exported by `scripts/export_agentdojo_schemas.py`; AgentDojo is MIT-licensed, notice in [data/agentdojo_LICENSE](data/agentdojo_LICENSE)). The grids repeat one shape (same schema, constraints and values on every tool or block), which DEFLATE compresses far better than a real grant: their sizes are a best case. Measured: `compress_token`, `decompress_token` with `Biscuit.from_bytes`, the plain `Biscuit.from_base64`, and `rs.verify_token` on both forms; and the size a dictionary generated now from the current compiler would give on the same tokens, against the frozen dictionary of the current version (2) (a gap of more than 10%, on the mean of the tokens or on any small token of one or two tools or blocks, is the signal to cut a new version of the compressed form: the mean alone, dominated by the grids, once hid an 18% loss on one-tool tokens).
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

- **A typical token costs well under a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`) takes 0.25 to 0.4 ms, authorizing a call 0.2 to 0.5 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.5 to 1 ms.
- **Costs grow linearly, with no cliff:** about 35 µs per value or bound constraint, 70 to 90 µs per pattern constraint on a string, 45 to 80 µs per item of an array under a pattern, 25 µs per tool in the grant, 30 µs per block in the authorization and 130 µs per block in the verification.
- **Compressed, tokens fit the header line about five times longer.** A plain token passes the 8190-byte `Authorization` line of common servers beyond about 14 tools of two constraints, 35 constraints in one block, or 11 blocks of two constraints (about 400 B per such tool, 160 B per constraint, 530 B per block); a grant of AgentDojo's real tools near 28 tools (about 210 B per tool). In compressed form, the form the issuer hands out, the AgentDojo grants shrink 2.2 to 4.5 times: all 74 tools (81 constraints) take a 4746-byte line, and the limit comes near 140 such tools, about 41 compressed bytes per added tool. Small tokens shrink about 3 times either way (855 B to 277 B, a 412-character line). The grids, which repeat one tool or block, shrink up to 24 times and reach the line only near 380 tools or 57 blocks: a best case, not what a real grant gets. The dictionary halves small tokens against DEFLATE alone (599 B without it, 278 B with it); on large real grants it gains about 9%.
- **One binding check per block made tokens smaller.** Each block now binds its tools to their schemas in one check, with the hashes as byte arrays, and caveat blocks have no tool allow-list. Against the previous compiler and dictionary, on the same inputs: 11 to 15% smaller plain on the grids, 26 to 31% on the AgentDojo grants of 4 tools or more; compressed, 2 to 19% smaller on the grids and 13 to 18% on those AgentDojo grants (74 tools: 4302 B to 3528 B). The one-tool AgentDojo grant is 4% larger compressed (315 B to 329 B), its only gain being the plain 12%. Authorization got 7 to 11% faster on the tools and blocks grids (256 tools: 7.7 ms to 6.7 ms), and stayed the same within the precision elsewhere.
- **Compression adds no meaningful time.** Reading the compressed form (`decompress_token`, then `Biscuit.from_bytes`) costs 10 to 150 µs more than `Biscuit.from_base64` on the plain one (on the 74-tool AgentDojo grant 90 µs, about 5% of its `rs.verify_token`), and `rs.verify_token` takes the same time on both forms within the precision. Compressing costs 0.1 ms for a small token to 1.4 ms at 256 tools, paid once per issuance or attenuation. A dictionary generated now gives the same sizes as dictionary 2 (ratio 1.000 on the mean and on the small tokens).
- **No single authorization reached the default 20 ms limit.** The largest blocks the compiler accepts take 13 to 19 ms in all (`name_prefix` at 267 constraints: 18.5 ms), so the cost cap keeps one block under the limit on this machine, with little margin; a slower machine or several such blocks reach it, and the call is then refused (`limit`), which fails closed. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes about 18 ms (21 to 22 ms with the previous compiler).
- **The cost model is conservative.** Measured, a pattern costs 0.69 to 0.91 of the model's estimate on a string (0.57 to 0.94 across three runs, see Precision) and 0.66 to 1.0 per array item; the 10 ms of `MAX_PATTERN_COST` is 7 to 9 ms of pattern time here. No change of `MAX_PATTERN_COST`, `PATTERN_BASE_COST` or `DEFAULT_MAX_ITEMS` is suggested by these numbers. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The projection redoes the schema at every call.** `ts.get_fact_list` normalises the tool's schema and hashes its summary on each call, without a cache: about 60 µs for a one-argument tool, plus about 25 µs per argument (declared and sent), a third to a half of an authorization. A cache by schema would remove most of it.
- **Writing is cheap for one grant:** compiling takes about 60 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 64 ms.
- **Refusals and listings stay small:** the refusal reason costs about 40 µs per failed check (its text is capped at 300 characters); the annotated tool list about 50 µs per constraint shown.

**Precision.** Within one run the interquartile range is about 1% of the median, but a second run right after the committed one differed by a median of 12% per timing (by measure from −12% to +19%: frequency scaling on a laptop with turbo under the `powersave` governor), and one point (256 tools, allowed call) by a factor of 2.5 under a passing load. Read the numbers to about 20%.

The measures run again for the compressed form (verification, constraints, tools, blocks, writing) came out within the precision of the first run. Those run again for one binding check per block (verification, constraints, arrays, tools, blocks, writing, compression) did too, except where the bullet above says; the `compression` timings are lower than its previous rerun's by 20 to 45%, about what that rerun had lost to the machine's state, so compare its timings with each other rather than across runs.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-149-generic-x86_64-with-glibc2.39; CPython 3.11.13; agentdiet 0.1.0 at `ad68655`, biscuit-python 0.4.0 (biscuit-rust 6.0.0); 2026-11-19T12:16:09+00:00. Rerun at `eb42f60`, 2026-11-19T14:58:15+00:00: verification, constraints, tools, blocks, writing, compression. Rerun at `f2c5b9c`, 2026-11-19T15:41:49+00:00: compression. Rerun at `c02dc36`, 2026-11-19T16:54:59+00:00: verification, constraints, arrays, tools, blocks, writing, compression.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (20 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | header line | compressed | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 277 B | 412 | 72 µs | 256 µs |
| 2 | 1382 B | 1866 | 407 B | 585 | 124 µs | 398 µs |
| 4 | 2436 B | 3270 | 626 B | 877 | 227 µs | 647 µs |
| 8 | 4544 B | 6082 | 1060 B | 1456 | 442 µs | 1.12 ms |
| 16 | 8760 B | 11702 ! | 1912 B | 2592 | 862 µs | 2.17 ms |
| 32 | 17192 B | 22946 ! | 3551 B | 4777 | 1.78 ms | 4.23 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest compiled; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 155 µs | 195 µs | 274 µs | 419 µs | 707 µs | 1.29 ms | 2.45 ms |  |
| `one_of` | 152 µs | 197 µs | 286 µs | 445 µs | 756 µs | 1.41 ms | 2.55 ms |  |
| `at_most` | 154 µs | 196 µs | 279 µs | 428 µs | 726 µs | 1.31 ms | 2.47 ms |  |
| `between` | 160 µs | 210 µs | 302 µs | 472 µs | 799 µs | 1.45 ms | 2.75 ms |  |
| `date_range` | 168 µs | 222 µs | 314 µs | 494 µs | 837 µs | 1.51 ms | 2.86 ms |  |
| `forbid` | 140 µs | 190 µs | 267 µs | 408 µs | 683 µs | 1.25 ms | 2.37 ms |  |
| `absent` | 144 µs | 170 µs | 183 µs | 292 µs | 610 µs | 702 µs | 1.26 ms |  |
| `max_length` | 179 µs | 227 µs | 355 µs | 455 µs | 857 µs | 1.47 ms | 2.78 ms |  |
| `max_items` | 229 µs | 331 µs | 526 µs | 905 µs | 1.67 ms | 3.20 ms | 6.35 ms |  |
| `all_items_in` | 234 µs | 337 µs | 547 µs | 982 µs | 1.98 ms | 4.43 ms | 11.33 ms |  |
| `email_in_domain` | 231 µs | 333 µs | 518 µs | 864 µs | 1.56 ms | 2.89 ms | 5.62 ms | 169: 13.44 ms; 170: `cost_limit` |
| `url_host_in` | 232 µs | 334 µs | 528 µs | 888 µs | 1.60 ms | 3.02 ms | 5.84 ms | 149: 13.42 ms; 150: `cost_limit` |
| `path_beneath` | 221 µs | 313 µs | 482 µs | 794 µs | 1.41 ms | 2.64 ms | 5.07 ms | 151: 11.89 ms; 152: `cost_limit` |
| `name_prefix` | 201 µs | 278 µs | 412 µs | 659 µs | 1.14 ms | 2.17 ms | 4.05 ms | 267: 20.91 ms !; 268: `cost_limit` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 246 µs | 419 µs | 429 µs | 511 µs | 774 µs | 863 µs |
| `one_of` | 251 µs | 445 µs | 458 µs | 565 µs | 839 µs | 963 µs |
| `at_most` | 254 µs | 428 µs | 446 µs | 540 µs | 792 µs | 912 µs |
| `between` | 284 µs | 472 µs | 484 µs | 613 µs | 844 µs | 988 µs |
| `date_range` | 302 µs | 494 µs | 506 µs | 649 µs | 890 µs | 1.05 ms |
| `forbid` | 271 µs | 408 µs | 416 µs | 497 µs | 711 µs | 799 µs |
| `absent` | 122 µs | 292 µs | 299 µs | 415 µs | 606 µs | 753 µs |
| `max_length` | 323 µs | 455 µs | 472 µs | 642 µs | 955 µs | 1.17 ms |
| `max_items` | 690 µs | 905 µs | 980 µs | 1.07 ms | 1.38 ms | 1.55 ms |
| `all_items_in` | 674 µs | 982 µs | 987 µs | 1.11 ms | 1.46 ms | 1.58 ms |
| `email_in_domain` | 278 µs | 864 µs | 878 µs | 1.23 ms | 1.27 ms | 1.63 ms |
| `url_host_in` | 252 µs | 888 µs | 895 µs | 1.31 ms | 1.26 ms | 1.68 ms |
| `path_beneath` | 251 µs | 794 µs | 804 µs | 1.10 ms | 1.17 ms | 1.48 ms |
| `name_prefix` | 251 µs | 659 µs | 669 µs | 929 µs | 1.07 ms | 1.33 ms |

### Authorization against arrays of strings and items (`ts.authorize_call`, allowed)

| type | arrays | 1 item | 5 items | 10 items | 20 items |
| --- | --- | --- | --- | --- | --- |
| `email_in_domain[]` | 1 | 354 µs | 537 µs | 831 µs | 1.42 ms |
| `email_in_domain[]` | 2 | 430 µs | 918 µs | 1.51 ms | 2.65 ms |
| `email_in_domain[]` | 4 | 690 µs | 1.67 ms | 2.84 ms | 5.13 ms |
| `email_in_domain[]` | 8 | 1.22 ms | 3.19 ms | 5.68 ms | 10.33 ms |
| `url_host_in[]` | 1 | 294 µs | 596 µs | 945 µs | 1.63 ms |
| `url_host_in[]` | 2 | 451 µs | 1.03 ms | 1.75 ms | 3.15 ms |
| `url_host_in[]` | 4 | 738 µs | 1.92 ms | 3.33 ms | 6.17 ms |
| `url_host_in[]` | 8 | `cost_limit` |  |  |  |
| `path_beneath[]` | 1 | 283 µs | 537 µs | 834 µs | 1.44 ms |
| `path_beneath[]` | 2 | 537 µs | 1.17 ms | 1.81 ms | 3.17 ms |
| `path_beneath[]` | 4 | 836 µs | 2.03 ms | 3.34 ms | 6.10 ms |
| `path_beneath[]` | 8 | `cost_limit` |  |  |  |
| `name_prefix[]` | 1 | 311 µs | 499 µs | 844 µs | 1.15 ms |
| `name_prefix[]` | 2 | 426 µs | 804 µs | 1.26 ms | 2.15 ms |
| `name_prefix[]` | 4 | 685 µs | 1.44 ms | 2.35 ms | 4.15 ms |
| `name_prefix[]` | 8 | 1.18 ms | 3.16 ms | 4.69 ms | 8.69 ms |
| `email_list_in_domain` | 1 | 270 µs | 277 µs | 277 µs | 276 µs |
| `email_list_in_domain` | 2 | 406 µs | 417 µs | 413 µs | 416 µs |
| `email_list_in_domain` | 4 | 654 µs | 675 µs | 653 µs | 657 µs |
| `email_list_in_domain` | 8 | 1.08 ms | 1.13 ms | 1.13 ms | 1.14 ms |

### Authorization against tools per grant

| tools | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 279 B | 414 | 108 µs | 217 µs | 224 µs | 347 µs | 449 µs | 574 µs |
| 4 | 2044 B | 2750 | 414 B | 594 | 107 µs | 276 µs | 283 µs | 402 µs | 609 µs | 736 µs |
| 16 | 6802 B | 9094 ! | 641 B | 897 | 109 µs | 510 µs | 520 µs | 631 µs | 1.27 ms | 1.39 ms |
| 64 | 25860 B | 34502 ! | 1385 B | 1889 | 108 µs | 1.44 ms | 1.45 ms | 1.60 ms | 3.98 ms | 4.12 ms |
| 256 | 102240 B | 136342 ! | 4280 B | 5749 | 109 µs | 6.68 ms | 6.55 ms | 6.60 ms | 17.79 ms | 17.83 ms |

### Authorization against blocks

| blocks | token | header line | compressed | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 107 µs | 217 µs | 263 µs | 425 µs | 534 µs | 603 µs |
| 2 | 1382 B | 1866 | 408 B | 586 | 117 µs | 278 µs | 286 µs | 385 µs | 538 µs | 672 µs |
| 4 | 2436 B | 3270 | 625 B | 876 | 111 µs | 306 µs | 314 µs | 439 µs | 685 µs | 815 µs |
| 8 | 4544 B | 6082 | 1060 B | 1456 | 112 µs | 410 µs | 418 µs | 550 µs | 972 µs | 1.14 ms |
| 16 | 8760 B | 11702 ! | 1907 B | 2585 | 113 µs | 617 µs | 627 µs | 770 µs | 1.54 ms | 1.74 ms |
| 32 | 17192 B | 22946 ! | 3550 B | 4776 | 113 µs | 1.07 ms | 1.08 ms | 1.18 ms | 2.66 ms | 2.75 ms |

### Writing

| tools | constraints per tool | `compile_grant_block` | `compile_caveat_block` | sign | append | token | compressed | with the caveat block | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 132 µs | 100 µs | 90 µs | 81 µs | 666 B | 239 B | 1011 B | 359 B |
| 1 | 4 | 314 µs | 288 µs | 135 µs | 126 µs | 1205 B | 335 B | 2048 B | 461 B |
| 1 | 16 | 1.05 ms | 1.02 ms | 297 µs | 297 µs | 2986 B | 530 B | 5436 B | 676 B |
| 16 | 1 | 1.56 ms | 1.44 ms | 355 µs | 333 µs | 3883 B | 509 B | 7079 B | 664 B |
| 16 | 4 | 4.59 ms | 4.48 ms | 927 µs | 952 µs | 11892 B | 863 B | 23056 B | 1120 B |
| 16 | 16 | 15.86 ms | 15.77 ms | 2.75 ms | 2.92 ms | 37780 B | 2034 B | 74658 B | 3440 B |
| 64 | 1 | 6.63 ms | 6.38 ms | 1.09 ms | 1.04 ms | 14203 B | 1049 B | 26519 B | 1345 B |
| 64 | 4 | 18.78 ms | 18.49 ms | 3.24 ms | 3.49 ms | 46118 B | 2002 B | 90308 B | 3303 B |
| 64 | 16 | 65.48 ms | 64.95 ms | 10.93 ms | 11.95 ms | 149140 B | 6016 B | 296178 B | 10962 B |

### Token size against constraints

| constraints | `equals` token | header line | compressed | header line | `email_in_domain` token | header line | compressed | header line |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 666 B | 910 | 239 B | 361 | 747 B | 1018 | 240 B | 362 |
| 2 | 822 B | 1118 | 248 B | 373 | 903 B | 1226 | 247 B | 372 |
| 4 | 1134 B | 1534 | 261 B | 390 | 1215 B | 1642 | 260 B | 389 |
| 8 | 1758 B | 2366 | 289 B | 428 | 1839 B | 2474 | 288 B | 426 |
| 16 | 3012 B | 4038 | 350 B | 509 | 3093 B | 4146 | 349 B | 508 |
| 32 | 5524 B | 7390 | 465 B | 662 | 5605 B | 7498 | 465 B | 662 |
| 64 | 10548 B | 14086 ! | 643 B | 900 | 10629 B | 14194 ! | 641 B | 897 |
| 169 |  |  |  |  | 27185 B | 36270 ! | 1200 B | 1642 |

### Compression (blocks and tools grids, AgentDojo tools)

| grid point | token | header line | compressed | header line | ratio | `compress_token` | `decompress_token`, `Biscuit.from_bytes` | `Biscuit.from_base64` (plain) | `rs.verify_token`, plain | compressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 blocks | 855 B | 1162 | 277 B | 412 | 3.1 | 107 µs | 85 µs | 75 µs | 257 µs | 267 µs |
| 2 blocks | 1382 B | 1866 | 409 B | 588 | 3.4 | 126 µs | 139 µs | 126 µs | 395 µs | 409 µs |
| 4 blocks | 2436 B | 3270 | 628 B | 880 | 3.9 | 157 µs | 246 µs | 228 µs | 645 µs | 653 µs |
| 8 blocks | 4544 B | 6082 | 1062 B | 1458 | 4.3 | 191 µs | 463 µs | 435 µs | 1.13 ms | 1.14 ms |
| 16 blocks | 8760 B | 11702 ! | 1906 B | 2584 | 4.6 | 252 µs | 903 µs | 848 µs | 2.07 ms | 2.08 ms |
| 32 blocks | 17192 B | 22946 ! | 3550 B | 4776 | 4.8 | 352 µs | 1.74 ms | 1.65 ms | 3.89 ms | 3.91 ms |
| 1 tools | 855 B | 1162 | 278 B | 413 | 3.1 | 108 µs | 85 µs | 75 µs | 256 µs | 268 µs |
| 4 tools | 2044 B | 2750 | 414 B | 594 | 4.9 | 145 µs | 106 µs | 92 µs | 466 µs | 431 µs |
| 16 tools | 6802 B | 9094 ! | 642 B | 898 | 10.6 | 186 µs | 170 µs | 146 µs | 1.39 ms | 1.12 ms |
| 64 tools | 25860 B | 34502 ! | 1387 B | 1892 | 18.6 | 406 µs | 494 µs | 435 µs | 3.94 ms | 3.99 ms |
| 256 tools | 102240 B | 136342 ! | 4282 B | 5752 | 23.9 | 1.38 ms | 1.65 ms | 1.51 ms | 20.66 ms | 16.89 ms |
| 1 AgentDojo tools | 779 B | 1062 | 329 B | 481 | 2.4 | 108 µs | 76 µs | 66 µs | 206 µs | 217 µs |
| 4 AgentDojo tools | 1021 B | 1386 | 472 B | 672 | 2.2 | 126 µs | 81 µs | 69 µs | 240 µs | 251 µs |
| 16 AgentDojo tools | 3377 B | 4526 | 1162 B | 1592 | 2.9 | 223 µs | 127 µs | 102 µs | 514 µs | 532 µs |
| 64 AgentDojo tools | 13363 B | 17842 ! | 3115 B | 4196 | 4.3 | 495 µs | 321 µs | 241 µs | 1.59 ms | 1.62 ms |
| 74 AgentDojo tools | 15808 B | 21102 ! | 3528 B | 4746 | 4.5 | 555 µs | 364 µs | 273 µs | 1.85 ms | 1.88 ms |

A dictionary generated now from the current compiler gives 1.000 of the bytes of dictionary 2 on these tokens (geometric mean), and 1.000 on the small token it compresses best (`blocks` grid, 1; small: at most two tools or blocks): within 10% on the mean and on every small token: the frozen dictionary is current.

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

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 36.4 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 59.0 | 42.4 | 0.72 | 169 | 9.96 ms | 7.17 ms | 13.44 ms | 0.72 |
| `url_host_in` | 108 | 66.9 | 52.6 | 0.79 | 149 | 9.97 ms | 7.87 ms | 13.42 ms | 0.79 |
| `path_beneath` | 105 | 65.8 | 41.2 | 0.63 | 151 | 9.94 ms | 6.28 ms | 11.89 ms | 0.63 |
| `name_prefix` | 26 | 37.4 | 41.6 | 1.11 | 267 | 9.98 ms | 11.08 ms | 20.91 ms | 1.11 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 59.0 | 41.6 | 0.70 |
| `url_host_in[]` | 108 | 66.9 | 53.7 | 0.80 |
| `path_beneath[]` | 105 | 65.8 | 44.8 | 0.68 |
| `name_prefix[]` | 26 | 37.4 | 26.8 | 0.72 |
| `email_list_in_domain` | 178 |  | 0.2 |  |

<!-- results:end -->
