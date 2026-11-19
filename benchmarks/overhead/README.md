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
- **Size**: token bytes, base64 characters and the `Authorization: Bearer` header line of every token above, against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Refusal**: building the refusal reason (`rs.get_denial_reason`: failed checks read back from the token) for 1 to 16 failed constraints.
- **Listing**: `listing.annotate_tool_list` against tools and constraints per tool.
- **Cost model**: the measured cost of pattern constraints against the profile's estimate (section 5.6: `PATTERN_BASE_COST` 2800 plus `PATTERN_CHARACTER_COST` 36 per character, in hundredths of a µs, summed per block up to `MAX_PATTERN_COST`, 10 ms; an array counts its item bound, 20 by default). Biscuit compiles a pattern at each evaluation, which the model assumes.

## How to run

```bash
cd benchmarks/overhead
uv run python -m agentdiet_overhead.run --machine <name>        # all measures, about 25 min
uv run python -m agentdiet_overhead.run --machine <name> --only blocks --only tools
uv run --group plots python -m agentdiet_overhead.report --machine <name> --plots
uv run pytest                                                    # smoke run and case checks
```

`run` writes `results/<name>/overhead.json`: per measure and point, the median, quartiles, min and max of 11 runs (each at least 50 ms long, after a warm-up), and the machine, OS, Python, biscuit-python, biscuit-rust and agentdiet versions and commit. `report` writes the tables below from it, and with `--plots` three PNGs next to it. `--quick` runs the first two values of each grid with few repeats, for tests.

Close other programs and keep the laptop on mains power: frequency scaling makes the spread larger.

## Findings

On one laptop core (Intel Core i7-10750H, Python 3.11, biscuit-python 0.4.0), from the tables below:

- **A typical token costs well under a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`) takes about 0.3 ms, authorizing a call 0.2 to 0.5 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.5 to 1 ms.
- **Costs grow linearly, with no cliff:** about 35 µs per value or bound constraint, 70 to 90 µs per pattern constraint on a string, 45 to 80 µs per item of an array under a pattern, 30 µs per tool in the grant, 30 µs per block in the authorization and 140 µs per block in the verification.
- **The header line is the first limit an adopter meets, not time.** A token passes the 8190-byte `Authorization` line of common servers beyond about 12 tools of two constraints, 35 constraints in one block, or 9 blocks of two constraints; about 470 B per such tool, 160 B per constraint, 620 B per block. A large grant has to travel in a body or by reference, or be split per sub-agent.
- **No single authorization reached the default 20 ms limit.** The largest blocks the compiler accepts take 12 to 19 ms in all (`name_prefix` at 267 constraints: 18.8 ms), so the cost cap keeps one block under the limit on this machine, with little margin; a slower machine or several such blocks reach it, and the call is then refused (`limit`), which fails closed. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes 22 ms while each evaluation stays under 20 ms.
- **The cost model is conservative.** Measured, a pattern costs 0.67 to 0.94 of the model's estimate on a string and 0.66 to 1.0 per array item (0.57 to 0.74 on a string in a second run, see Precision); the 10 ms of `MAX_PATTERN_COST` is 7 to 9 ms of pattern time here. No change of `MAX_PATTERN_COST`, `PATTERN_BASE_COST` or `DEFAULT_MAX_ITEMS` is suggested by these numbers. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The projection redoes the schema at every call.** `ts.get_fact_list` normalises the tool's schema and hashes its summary on each call, without a cache: about 60 µs for a one-argument tool, plus about 25 µs per argument (declared and sent), a third to a half of an authorization. A cache by schema would remove most of it.
- **Writing is cheap for one grant:** compiling takes about 60 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 64 ms.
- **Refusals and listings stay small:** the refusal reason costs about 40 µs per failed check (its text is capped at 300 characters); the annotated tool list about 50 µs per constraint shown.

**Precision.** Within one run the interquartile range is about 1% of the median, but a second run right after the committed one differed by a median of 12% per timing (by measure from −12% to +19%: frequency scaling on a laptop with turbo under the `powersave` governor), and one point (256 tools, allowed call) by a factor of 2.5 under a passing load. Read the numbers to about 20%.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-149-generic-x86_64-with-glibc2.39; CPython 3.11.13; agentdiet 0.1.0 at `ad68655`, biscuit-python 0.4.0 (biscuit-rust 6.0.0); 2026-11-19T12:16:09+00:00.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (20 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | base64 characters | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1280 | 1302 | 78 µs | 291 µs |
| 2 | 1582 B | 2112 | 2134 | 111 µs | 370 µs |
| 4 | 2830 B | 3776 | 3798 | 199 µs | 613 µs |
| 8 | 5326 B | 7104 | 7126 | 381 µs | 1.08 ms |
| 16 | 10318 B | 13760 | 13782 ! | 747 µs | 2.49 ms |
| 32 | 20302 B | 27072 | 27094 ! | 1.45 ms | 4.54 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest compiled; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 176 µs | 190 µs | 272 µs | 417 µs | 701 µs | 1.27 ms | 2.38 ms |  |
| `one_of` | 153 µs | 197 µs | 282 µs | 433 µs | 730 µs | 1.31 ms | 2.48 ms |  |
| `at_most` | 148 µs | 192 µs | 274 µs | 418 µs | 703 µs | 1.26 ms | 2.39 ms |  |
| `between` | 158 µs | 207 µs | 298 µs | 461 µs | 786 µs | 1.41 ms | 2.66 ms |  |
| `date_range` | 166 µs | 217 µs | 310 µs | 481 µs | 824 µs | 1.48 ms | 2.82 ms |  |
| `forbid` | 143 µs | 179 µs | 252 µs | 377 µs | 630 µs | 1.13 ms | 2.13 ms |  |
| `absent` | 121 µs | 141 µs | 178 µs | 251 µs | 386 µs | 660 µs | 1.19 ms |  |
| `max_length` | 148 µs | 191 µs | 275 µs | 426 µs | 701 µs | 1.27 ms | 2.40 ms |  |
| `max_items` | 211 µs | 299 µs | 468 µs | 797 µs | 1.46 ms | 2.80 ms | 5.53 ms |  |
| `all_items_in` | 217 µs | 308 µs | 492 µs | 871 µs | 1.75 ms | 3.88 ms | 9.83 ms |  |
| `email_in_domain` | 216 µs | 309 µs | 479 µs | 781 µs | 1.41 ms | 2.64 ms | 5.10 ms | 169: 13.38 ms; 170: `cost_limit` |
| `url_host_in` | 227 µs | 333 µs | 529 µs | 886 µs | 1.59 ms | 3.01 ms | 5.83 ms | 149: 13.41 ms; 150: `cost_limit` |
| `path_beneath` | 220 µs | 312 µs | 484 µs | 804 µs | 1.43 ms | 2.68 ms | 5.18 ms | 151: 12.16 ms; 152: `cost_limit` |
| `name_prefix` | 211 µs | 290 µs | 433 µs | 687 µs | 1.19 ms | 2.21 ms | 4.64 ms | 267: 18.82 ms; 268: `cost_limit` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 240 µs | 417 µs | 429 µs | 504 µs | 776 µs | 866 µs |
| `one_of` | 240 µs | 433 µs | 446 µs | 553 µs | 816 µs | 939 µs |
| `at_most` | 245 µs | 418 µs | 430 µs | 530 µs | 776 µs | 887 µs |
| `between` | 275 µs | 461 µs | 475 µs | 600 µs | 830 µs | 971 µs |
| `date_range` | 291 µs | 481 µs | 497 µs | 638 µs | 873 µs | 1.03 ms |
| `forbid` | 241 µs | 377 µs | 386 µs | 462 µs | 668 µs | 757 µs |
| `absent` | 114 µs | 251 µs | 288 µs | 366 µs | 596 µs | 711 µs |
| `max_length` | 242 µs | 426 µs | 430 µs | 518 µs | 774 µs | 879 µs |
| `max_items` | 597 µs | 797 µs | 862 µs | 941 µs | 1.24 ms | 1.37 ms |
| `all_items_in` | 589 µs | 871 µs | 878 µs | 987 µs | 1.32 ms | 1.44 ms |
| `email_in_domain` | 246 µs | 781 µs | 799 µs | 1.13 ms | 1.15 ms | 1.50 ms |
| `url_host_in` | 249 µs | 886 µs | 894 µs | 1.31 ms | 1.26 ms | 1.68 ms |
| `path_beneath` | 247 µs | 804 µs | 812 µs | 1.13 ms | 1.19 ms | 1.51 ms |
| `name_prefix` | 257 µs | 687 µs | 702 µs | 965 µs | 1.13 ms | 1.40 ms |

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

| tools | token | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1302 | 130 µs | 238 µs | 247 µs | 419 µs | 549 µs | 632 µs |
| 4 | 2359 B | 3170 | 111 µs | 313 µs | 322 µs | 493 µs | 771 µs | 843 µs |
| 16 | 7969 B | 10650 ! | 112 µs | 606 µs | 614 µs | 790 µs | 1.52 ms | 1.65 ms |
| 64 | 30435 B | 40602 ! | 111 µs | 1.77 ms | 1.78 ms | 1.91 ms | 4.81 ms | 4.87 ms |
| 256 | 120447 B | 160618 ! | 113 µs | 7.82 ms | 7.79 ms | 7.93 ms | 22.09 ms | 22.14 ms |

### Authorization against blocks

| blocks | token | header line | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 958 B | 1302 | 111 µs | 262 µs | 245 µs | 417 µs | 550 µs | 699 µs |
| 2 | 1582 B | 2134 | 112 µs | 275 µs | 309 µs | 415 µs | 592 µs | 734 µs |
| 4 | 2830 B | 3798 | 112 µs | 339 µs | 349 µs | 488 µs | 775 µs | 1.01 ms |
| 8 | 5326 B | 7126 | 130 µs | 476 µs | 485 µs | 614 µs | 1.11 ms | 1.22 ms |
| 16 | 10318 B | 13782 ! | 123 µs | 751 µs | 704 µs | 831 µs | 1.73 ms | 1.86 ms |
| 32 | 20302 B | 27094 ! | 108 µs | 1.17 ms | 1.18 ms | 1.42 ms | 3.00 ms | 3.13 ms |

### Writing

| tools | constraints per tool | `compile_grant_block` | `compile_caveat_block` | sign | append | token | with the caveat block |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 144 µs | 126 µs | 97 µs | 85 µs | 769 B | 1211 B |
| 1 | 4 | 313 µs | 296 µs | 137 µs | 132 µs | 1308 B | 2248 B |
| 1 | 16 | 1.03 ms | 1.02 ms | 294 µs | 298 µs | 3089 B | 5636 B |
| 16 | 1 | 1.86 ms | 1.64 ms | 462 µs | 450 µs | 5050 B | 9798 B |
| 16 | 4 | 4.59 ms | 4.61 ms | 968 µs | 1.03 ms | 13059 B | 25775 B |
| 16 | 16 | 15.58 ms | 15.62 ms | 2.79 ms | 2.95 ms | 38947 B | 77377 B |
| 64 | 1 | 6.14 ms | 6.72 ms | 1.37 ms | 1.49 ms | 18780 B | 37306 B |
| 64 | 4 | 18.57 ms | 18.63 ms | 3.49 ms | 3.74 ms | 50693 B | 101091 B |
| 64 | 16 | 64.26 ms | 64.86 ms | 11.03 ms | 12.10 ms | 153715 B | 306961 B |

### Token size against constraints

| constraints | `equals` token | header line | `email_in_domain` token | header line |
| --- | --- | --- | --- | --- |
| 1 | 769 B | 1050 | 850 B | 1158 |
| 2 | 925 B | 1258 | 1006 B | 1366 |
| 4 | 1237 B | 1674 | 1318 B | 1782 |
| 8 | 1861 B | 2506 | 1942 B | 2614 |
| 16 | 3115 B | 4178 | 3196 B | 4286 |
| 32 | 5627 B | 7526 | 5708 B | 7634 |
| 64 | 10651 B | 14226 ! | 10732 B | 14334 ! |
| 169 |  |  | 27288 B | 36406 ! |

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

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 35.1 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 59.0 | 43.1 | 0.73 | 169 | 9.96 ms | 7.31 ms | 13.38 ms | 0.73 |
| `url_host_in` | 108 | 66.9 | 53.8 | 0.80 | 149 | 9.97 ms | 8.05 ms | 13.41 ms | 0.81 |
| `path_beneath` | 105 | 65.8 | 44.3 | 0.67 | 151 | 9.94 ms | 6.73 ms | 12.16 ms | 0.68 |
| `name_prefix` | 26 | 37.4 | 35.0 | 0.94 | 267 | 9.98 ms | 9.32 ms | 18.82 ms | 0.93 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 59.0 | 59.0 | 1.00 |
| `url_host_in[]` | 108 | 66.9 | 61.2 | 0.91 |
| `path_beneath[]` | 105 | 65.8 | 56.1 | 0.85 |
| `name_prefix[]` | 26 | 37.4 | 24.8 | 0.66 |
| `email_list_in_domain` | 178 |  | 0.0 |  |

<!-- results:end -->
