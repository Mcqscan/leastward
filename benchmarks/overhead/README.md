# Leastward overhead

What Leastward costs in time and token size, measured on the core library ([python/leastward](../../python/leastward), the Python binding of the Rust core) alone: no model, no network, no running gateway or server. The inputs are fixed (schemas, policies, calls, root key, time), so reruns on one machine are comparable; results are published with the machine and the versions they were measured on.

## What is measured

- **Verification**: `Biscuit.from_base64` with the root public key, and `rs.verify_token` (verification plus the size and symbol caps, the recognition of every block as compiler output, the expiry, audience and compiler-version checks), against the number of blocks.
- **Authorization**, each point as six timings: the projection of the call alone (`ts.get_fact_list`); `ts.authorize_call` on an allowed and on a denied call; `rs.authorize_call` on the denied call (with the refusal reason); `rs.decide_call` on both (the gateway's and the embedded server's path: the listing question, then the authorization). Against:
  - the number of constraints of one type in one block, one argument each: the value and bound types (`equals`, `one_of`, `at_most`, `between`, `date_range`, `forbid`, `absent`, `max_length`, `max_items`, `all_items_in`) at 1 to 64, the pattern types on strings (`email_in_domain`, `url_host_in`, `path_beneath`, `name_prefix`) at 1 to 64, then the largest count the compiler's cost model accepts and the first it refuses;
  - arrays of strings under a pattern type (default item bound, 20) and the comma-separated `email_list_in_domain`: 1 to 8 arrays, 1 to 20 items, up to the compiler's limit;
  - the number of tools in the grant (1 to 256, two constraints each, the called tool last);
  - the number of blocks (1 to 32: the authority block and caveat blocks narrowing the same tool).

  The allowed call passes every constraint; the denied call fails only the last one, so every check is evaluated either way. Authorizations run with a 1 s time limit, so the curves continue past the default of 200 ms; a point over it is marked.
- **Writing**: `compile_grant_block`, `compile_caveat_block`, signing (`.build(private_key)`) and attenuation (`token.append`), against tools (1 to 64) and constraints per tool (1 to 16, cycling through the value and bound types).
- **Size**: token bytes and the `Authorization: Bearer` header line of every token above, plain and compressed (`leastward.compression`: bytes of the DEFLATE stream, header line of `leastward-deflate-2.…`), against the 8190-byte header line many servers and proxies accept by default (nginx: 8 KB per header line, Apache: 8190 bytes).
- **Compression**: on the tokens of the blocks and tools grids (about 1 KB to 120 KB), and on grants of real tool schemas: the first 1 to 74 tools of AgentDojo's four suites, up to two constraints per tool chosen from each argument's type and name, with values that differ by argument (schemas in [data/agentdojo_tools.json](data/agentdojo_tools.json), exported by `scripts/export_agentdojo_schemas.py`; AgentDojo is MIT-licensed, notice in [data/agentdojo_LICENSE](data/agentdojo_LICENSE)). The grids repeat one shape (same schema, constraints and values on every tool or block), which DEFLATE compresses far better than a real grant: their sizes are a best case. Measured: `compress_token`, `decompress_token` with `Biscuit.from_bytes`, the plain `Biscuit.from_base64`, and `rs.verify_token` on both forms; and the size a dictionary generated now from the current compiler would give on the same tokens, against the frozen dictionary of the current version (2) (a gap of more than 10%, on the mean of the tokens or on any small token of one or two tools or blocks, is the signal to cut a new version of the compressed form: the mean alone, dominated by the grids, once hid an 18% loss on one-tool tokens).
- **Token cache**: `rs.verify_token` without a cache against a hit in a `TokenCache` holding the token, in plain and compressed form (a hit hashes the text with SHA-256 and checks the expiry), on a one-block token and the largest ones of the recognition measure; and the heap memory a verified token takes per byte of its decompressed size (glibc's `mallinfo2`, in-use and mapped chunks, while about 32 MiB of decompressed tokens are kept as verified copies).
- **Recognition at verification**: `rs.verify_token` reads every statement of every block as compiler output before anything evaluates the token (section 7.1 of the profile). Timed inside it on the largest tokens (64 and 256 tools of the tools grid, all 74 AgentDojo tools, 32 blocks, the largest `name_prefix` block), and replayed through the binding (`read_blocks`: `ts.get_block_statement_list`, then `decompiler.recognize_check` on each check, one crossing of the binding per statement more than the core's own reading), against `Biscuit.from_base64`.
- **Cost of a call**: the cost the core prices a call at before authorizing it (section 7.5: per pattern check of the called tool, per string the call sends at its path, the pattern's cost plus `INPUT_BYTE_COST`, 2, per byte; a call past `MAX_AUTHORIZATION_COST`, 21 ms of model, is denied, cause `cost`), against the time of `ts.authorize_call`, which does not price it. Points: one string of 16 B to 1 MiB under each pattern type, under `email_in_domain` on 500 domains with their subdomains (a pattern near `MAX_PATTERN_COST` alone), and unchecked next to an `equals` check (the call's own cost per byte); one array of 20 to 2000 items under `email_in_domain` (past its item bound of 20, denied by `max_items` after every pattern ran); the largest block of each pattern type, alone and repeated in a caveat block. Each point's `rs.decide_call` is checked against the model.
- **Budgets**: `rs.authorize_call` with a ledger (`has_ledger=True`) on a call whose tool has two budgets (a total of an argument and a number of calls) in every block, against the same call without budgets: 1 to 16 blocks, and grants of 1 to 256 tools with the budgets in the authority block. The difference is what budgets add to the authorization: their declarations evaluated, read back from the authorization's facts (`Authorizer::dump()`), the authority block's text printed for the entries' expiry, the entries built. The ledger's spend is not timed.
- **Refusal**: building the refusal reason (`rs.get_denial_reason`: failed checks read back from the token) for 1 to 16 failed constraints.
- **Listing**: `listing.annotate_tool_list` against tools and constraints per tool.
- **Cost model**: the measured cost of pattern constraints against the profile's estimate (section 5.6: `PATTERN_BASE_COST` 2800 plus `PATTERN_CHARACTER_COST` 36 per character, in hundredths of a µs, summed per block up to `MAX_PATTERN_COST`, 10 ms; an array counts its item bound, 20 by default). Biscuit compiles a pattern at each evaluation, which the model assumes. The cost of a call (above) applies the same model to the values the call sends.

## How to run

```bash
cd benchmarks/overhead
uv run python -m leastward_overhead.run --machine <name>        # all measures, about 40 min
uv run python -m leastward_overhead.run --machine <name> --only blocks --only tools  # merged into the results
uv run --group plots python -m leastward_overhead.report --machine <name> --plots
uv run pytest                                                    # smoke run and case checks
```

`run` writes `results/<name>/overhead.json`: per measure and point, the median, quartiles, min and max of 11 runs (each at least 50 ms long, after a warm-up), and the machine, OS, Python, biscuit-rust and leastward versions and commit. `report` writes the tables below from it, and with `--plots` three PNGs next to it. `--only` reruns some measures and merges them into the machine's existing results, which then name the rerun (commit, date). `--quick` runs the first two values of each grid with few repeats, for tests.

Close other programs and keep the laptop on mains power: frequency scaling makes the spread larger.

## Findings

On one laptop core (Intel Core i7-10750H, Python 3.11), the library on the Rust core (biscuit-rust 6.0.0 through the Python binding; verification, the constraints and arrays grids, recognition and the cost of a call rerun on biscuit-rust 7.0.0 on 2026-12-15), from the tables below:

- **The Rust core made the library's own work faster and left Biscuit's unchanged.** Against the same measures on the Python implementation (biscuit-python 0.4.0 on the same biscuit-rust, 2026-11-19): the projection of a call is about 10 times faster (a one-argument tool: about 65 µs to 8 µs; 64 constraints: 1.76 ms to 0.17 ms); `ts.authorize_call` is 1.5 to 2.5 times faster on the constraints grid (medians 0.40 to 0.69 of before) and on the blocks grid; compiling a grant or caveat block is 3 times faster (64 tools of 16 constraints: 65 ms to 22 ms). Signing, appending, `Biscuit.from_base64` and the tools grid's authorizations (Datalog evaluation over many rules) are the same within the precision. Refusal reasons and listings got slower, from reading checks back (next bullet), and so did compressing large repetitive tokens (below).
- **Refusal reasons and listings got 2 to 3 times slower:** a block's checks are now read back as constraints only when compiling the constraint again on the tool's schema writes the same check (section 8.3 of the profile, version 0.6). The refusal reason costs about 110 µs per failed check (40 µs before), the annotated tool list about 130 µs per constraint shown (50 µs before); reading one check back costs about 190 µs with the schema against 40 µs without, the schema crossing the binding at each call included. A refusal stays under 2 ms (its text is capped at 300 characters, so at most a few checks are described); a listing of 64 tools of 16 constraints takes 133 ms, paid on `tools/list`. Compiling each tool's policy once per listing, instead of once per check, would remove most of it.
- **A typical token costs about a millisecond per call.** One tool with a few constraints in one or two blocks is a token of 1 to 2 KB; verifying it (`rs.verify_token`, recognition included) takes 0.3 to 0.9 ms (0.86 ms for the load tests' token of three email checks, of which reading the three back is 0.7 ms), authorizing a call 0.1 to 0.2 ms, and the full decision of a gateway or embedded server (`rs.decide_call`) 0.2 to 0.5 ms.
- **Costs grow linearly, with no cliff:** about 11 µs per value or bound constraint (`all_items_in` more, its checks growing with its values), 40 to 70 µs per pattern constraint on a string, 25 to 50 µs per item of an array under a pattern, 30 µs per tool in the grant, 25 µs per block in the authorization and 95 µs per block in the verification.
- **Compressed, tokens fit the header line about five times longer.** A plain token passes the 8190-byte `Authorization` line of common servers beyond about 14 tools of two constraints, 35 constraints in one block, or 11 blocks of two constraints (about 400 B per such tool, 160 B per constraint, 530 B per block); a grant of AgentDojo's real tools near 28 tools (about 210 B per tool). In compressed form, the form the issuer hands out, the AgentDojo grants shrink 2.2 to 4.3 times: all 74 tools (81 constraints) take a 4902-byte line, and the limit comes near 130 such tools, about 44 compressed bytes per added tool. Small tokens shrink about 3 times either way (855 B to 279 B, a 414-character line). The grids, which repeat one tool or block, shrink up to 20 times and reach the line only near 300 tools or 57 blocks: a best case, not what a real grant gets. The core's own DEFLATE writer (fixed Huffman codes) gives streams within 1% of zlib's level 6 on small tokens and up to 3% larger on the largest AgentDojo grant (3528 B to 3645 B).
- **One binding check per block made tokens smaller** (measured on the Python implementation, 2026-11-19). Each block binds its tools to their schemas in one check, with the hashes as byte arrays, and caveat blocks have no tool allow-list. Against the previous compiler and dictionary, on the same inputs: 11 to 15% smaller plain on the grids, 26 to 31% on the AgentDojo grants of 4 tools or more; compressed, 2 to 19% smaller on the grids and 13 to 18% on those AgentDojo grants. Authorization got 7 to 11% faster on the tools and blocks grids.
- **Compression adds little time.** Reading the compressed form (`decompress_token`, then `Biscuit.from_bytes`) costs 20 to 100 µs more than `Biscuit.from_base64` on the plain one (on the 74-tool AgentDojo grant 80 µs, about 4% of its `rs.verify_token`), and `rs.verify_token` takes the same time on both forms within the precision. Compressing costs 50 to 70 µs for a small token (half of zlib's time before) and 0.9 ms for the 74-tool AgentDojo grant, but 7.7 ms at 256 identical tools (1.4 ms with zlib): the writer's match search slows on long repetitive input. It is paid once per issuance or attenuation. A dictionary generated now gives 0.98 of the sizes of dictionary 2 on the mean and the same on small tokens: no new version needed.
- **Recognizing the blocks makes verification up to three times slower, and paid on every request.** Verification now reads every statement back as compiler output, in place of printing the authority block for facts only the authorizer states. Against `main` before it (`1f55dcf`, same tokens and machine, 2026-12-15), `rs.verify_token` takes 1.1 ms more on 64 tools (3.7 to 4.8 ms), 3.8 ms more on 256 tools (17.8 to 21.6 ms), 3.5 ms more on all 74 AgentDojo tools (2.0 to 5.5 ms), 1.3 ms more on 32 blocks (3.1 to 4.4 ms), and 18.8 ms more on the largest `name_prefix` block (8.6 to 27.4 ms). A statement costs 20 to 40 µs to read back, a pattern check 150 to 250 µs: its round trip compiles the pattern again. A gateway or embedded server verifies the token of every request, so on large grants verification costs about twice the authorization; the token cache removes it from repeated requests (next finding).
- **A cached token costs microseconds, and about 17 times its size in memory.** A hit takes 2 to 14 µs on the compressed form (the issuer's) and 4 to 250 µs on the plain one, the SHA-256 of the text growing with its length, against 0.3 to 26 ms for `rs.verify_token`: 60 to 150 times less. A verified token holds about 17 heap bytes per decompressed byte (16.6 to 17.4 from 0.8 to 100 KB): biscuit-auth keeps the serialized blocks and their parsed Datalog, where each 1 to 2 byte varint becomes a term of 32 bytes in its own allocations, and the token's strings in two symbol tables. The cache's default 4 MiB of decompressed tokens is about 70 MiB of memory.
- **A budgeted call costs 0.1 to 0.8 ms more on small grants, and up to 2 ms on the largest.** Two budgets per block add about 50 µs per block over the 60 µs of the first (16 blocks, 32 entries: 0.80 ms). On the grant size the cost now grows: 0.29 ms at 16 tools, 0.83 ms at 64, 2.1 ms at 256 (8.4 ms without budgets). Most of it is printing the authority block for the entries' expiry (profile 0.7.7: 2.3 ms at 256 tools, measured with `block_source(0)` then). Before 0.7.7, when declarations and expiries were decoded from the token's bytes, the same calls cost 64 µs to 0.75 ms more on the blocks grid and 64 to 167 µs on the tools grid (same machine, `main` at `7f6f1eb`, measured just before). Caching the expiry per authority block would remove the growth. Measured on 2026-12-11, after the rest of the results.
- **The largest blocks the compiler accepts take 9 to 15 ms in all**, against the 200 ms time limit, now a safety net for busy hosts. `rs.decide_call` runs two evaluations (the listing question, then the authorization), so at 256 tools it takes about 21 ms (measured on biscuit-rust 6.0.0).
- **The cost model holds within about a third, not always above the time.** On biscuit-rust 7.0.0, a pattern costs 0.69 to 0.84 of the model's estimate on a string and 0.71 to 0.92 per array item, except `url_host_in`: 0.95 in one run, 1.31 in the next (149 constraints: 11.3 ms, then 14.7 ms, and 13.3 ms timed again alone), where the other types and `equals` did not move. On biscuit-rust 6.0.0 the range was 0.66 to 0.86. Runs on this laptop differ by about 20 % (see "Precision"), so read the model as the time within about a third either way. `email_list_in_domain` evaluates one pattern on the whole list, so its cost does not grow with the addresses at these sizes.
- **The cost of a call bounds compiled tokens closely; the input term is generous.** Over two runs, time over model is 0.72 to 1.12 for the largest block of each pattern type with short values, 0.72 to 1.34 for the same block repeated in a caveat block (20 ms of model), 0.71 to 0.99 for one array of 20 to 2000 items (2000 items: 118 ms of model, 84 to 117 ms measured, refused by the bound before evaluation). Per byte of a value, a grammar pattern takes 1.5 to 1.7 ns beyond the call's own 0.8 ns (16 KB to 1 MiB under one check), against the model's 20 ns: a 1 MiB string under one check is 21.03 ms of model and refused, for 2.5 to 2.8 ms measured. The pattern near `MAX_PATTERN_COST` alone (`email_in_domain` on 500 domains with their subdomains, about 26,000 characters) costs about 3.5 ms more once its value passes a few KB (its automaton is built as the value is read), then about 12 ns per byte: 12.8 to 13.1 ms for 9.9 ms of model at 16 KB, the most over the model measured here (1.30 to 1.33).
- **Two blocks at the compiler's bound fit the cost of a call.** The compiler bounds each block's patterns at 10 ms of model; the call is priced at the patterns plus 2 per byte of each value, against `MAX_AUTHORIZATION_COST`, twice that bound and a tenth more for the values' bytes (21 ms). Every type's largest block repeated in a caveat block prices at 20.02 to 20.11 ms with its short values and is allowed (16.2 to 19.5 ms measured). At twice the bound exactly, as first set, these calls were refused although each block compiled. Two of the largest `name_prefix` blocks make a 141 KB token, which verification refuses for its size (128 KiB) before any call.
- **The projection no longer needs a schema cache.** `ts.get_fact_list` still normalises the tool's schema and hashes its summary on each call, but in 8 to 60 µs for the tools here (65 µs and more before), a tenth of an authorization or less.
- **Writing is cheap for one grant:** compiling takes about 20 µs per constraint, signing or appending about 0.1 ms plus 10 µs per constraint; 64 tools of 16 constraints compile in 22 ms.

**Precision.** Within one run the interquartile range is about 1% of the median, but runs on this laptop differ by a median of about 12% per timing (frequency scaling with turbo under the `powersave` governor), and single points by more under a passing load. Read the numbers to about 20%; the comparisons with the Python implementation above are medians of the ratios over each grid, the same machine and settings.

Plots: [authorization against constraints](results/laptop-i7-10750h/authorization_constraints.png), [against blocks and tools](results/laptop-i7-10750h/authorization_blocks_tools.png), [token size](results/laptop-i7-10750h/token_size.png).

## Results

<!-- results:start -->

### Run

Machine `laptop-i7-10750h`: Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 logical CPUs, 15 GiB, governor `powersave`; Linux-6.8.0-149-generic-x86_64-with-glibc2.39; CPython 3.11.13; leastward 0.1.0 at `ec457aa`, biscuit-rust 6.0.0; 2026-11-25T08:52:29+00:00. Rerun at `5542682`, 2026-12-11T12:11:24+00:00: grant_text. Rerun at `453107b` (uncommitted changes), 2026-12-11T13:34:41+00:00: budgets. Rerun at `213f660` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-15T22:29:17+00:00: verification, constraints, arrays, recognition, call_cost. Rerun at `213f660` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-15T22:50:46+00:00: recognition. Rerun at `213f660` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-15T22:59:31+00:00: constraints, arrays. Rerun at `805cde9` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-15T23:32:20+00:00: call_cost. Rerun at `dcd510c` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-17T10:02:38+00:00: token_cache. Rerun at `dcd510c` (uncommitted changes) on biscuit-rust 7.0.0, 2026-12-17T10:04:10+00:00: token_cache.

Medians of 11 runs of at least 50 ms each, after a warm-up; spreads (quartiles, min, max) in the JSON. `!`: one authorization over the default authorizer time limit (200 ms), or a header line over 8190 bytes.

### Verification against blocks

| blocks | token | header line | compressed | header line | `Biscuit.from_base64` | `rs.verify_token` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 855 B | 1162 | 278 B | 413 | 83 µs | 275 µs |
| 2 | 1382 B | 1866 | 406 B | 584 | 139 µs | 436 µs |
| 4 | 2436 B | 3270 | 625 B | 876 | 245 µs | 719 µs |
| 8 | 4544 B | 6082 | 1056 B | 1450 | 470 µs | 1.41 ms |
| 16 | 8760 B | 11702 ! | 1926 B | 2610 | 782 µs | 1.97 ms |
| 32 | 17192 B | 22946 ! | 3661 B | 4924 | 1.57 ms | 3.71 ms |

### Authorization against constraints in one block (`ts.authorize_call`, allowed)

| type | 1 | 2 | 4 | 8 | 16 | 32 | 64 | largest compiled; first refused |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `equals` | 62 µs | 73 µs | 101 µs | 158 µs | 250 µs | 424 µs | 747 µs |  |
| `one_of` | 61 µs | 74 µs | 105 µs | 155 µs | 254 µs | 448 µs | 859 µs |  |
| `at_most` | 61 µs | 99 µs | 116 µs | 174 µs | 255 µs | 450 µs | 898 µs |  |
| `between` | 67 µs | 98 µs | 135 µs | 160 µs | 261 µs | 578 µs | 915 µs |  |
| `date_range` | 70 µs | 104 µs | 111 µs | 162 µs | 271 µs | 473 µs | 890 µs |  |
| `forbid` | 59 µs | 65 µs | 76 µs | 109 µs | 158 µs | 319 µs | 588 µs |  |
| `absent` | 72 µs | 86 µs | 102 µs | 151 µs | 555 µs | 1.14 ms | 795 µs |  |
| `max_length` | 76 µs | 87 µs | 117 µs | 172 µs | 293 µs | 463 µs | 854 µs |  |
| `max_items` | 78 µs | 88 µs | 118 µs | 177 µs | 310 µs | 549 µs | 1.13 ms |  |
| `all_items_in` | 72 µs | 89 µs | 133 µs | 249 µs | 600 µs | 1.78 ms | 6.11 ms |  |
| `email_in_domain` | 128 µs | 190 µs | 318 µs | 547 µs | 1.02 ms | 2.07 ms | 3.52 ms | 169: 9.25 ms; 170: `cost_limit` |
| `url_host_in` | 137 µs | 251 µs | 415 µs | 731 µs | 1.21 ms | 2.45 ms | 6.29 ms | 149: 14.73 ms; 150: `cost_limit` |
| `path_beneath` | 175 µs | 193 µs | 331 µs | 523 µs | 954 µs | 1.95 ms | 3.46 ms | 151: 8.62 ms; 152: `cost_limit` |
| `name_prefix` | 117 µs | 174 µs | 249 µs | 403 µs | 814 µs | 1.43 ms | 2.46 ms | 267: 10.45 ms; 268: `cost_limit` |

### Authorization at 8 constraints, every timing

| type | projection | `ts.authorize_call` allowed | denied | `rs.authorize_call` denied, with reason | `rs.decide_call` allowed | denied |
| --- | --- | --- | --- | --- | --- | --- |
| `equals` | 16 µs | 158 µs | 181 µs | 271 µs | 356 µs | 480 µs |
| `one_of` | 14 µs | 155 µs | 169 µs | 288 µs | 360 µs | 505 µs |
| `at_most` | 24 µs | 174 µs | 185 µs | 302 µs | 397 µs | 485 µs |
| `between` | 21 µs | 160 µs | 172 µs | 306 µs | 354 µs | 505 µs |
| `date_range` | 18 µs | 162 µs | 178 µs | 312 µs | 372 µs | 533 µs |
| `forbid` | 16 µs | 109 µs | 120 µs | 187 µs | 246 µs | 314 µs |
| `absent` | 13 µs | 151 µs | 173 µs | 279 µs | 394 µs | 703 µs |
| `max_length` | 17 µs | 172 µs | 190 µs | 337 µs | 415 µs | 595 µs |
| `max_items` | 41 µs | 177 µs | 197 µs | 275 µs | 355 µs | 455 µs |
| `all_items_in` | 29 µs | 249 µs | 264 µs | 385 µs | 415 µs | 560 µs |
| `email_in_domain` | 15 µs | 547 µs | 563 µs | 892 µs | 762 µs | 1.47 ms |
| `url_host_in` | 17 µs | 731 µs | 745 µs | 1.36 ms | 963 µs | 1.61 ms |
| `path_beneath` | 15 µs | 523 µs | 527 µs | 843 µs | 718 µs | 1.04 ms |
| `name_prefix` | 14 µs | 403 µs | 431 µs | 745 µs | 796 µs | 1.08 ms |

### Authorization against arrays of strings and items (`ts.authorize_call`, allowed)

| type | arrays | 1 item | 5 items | 10 items | 20 items |
| --- | --- | --- | --- | --- | --- |
| `email_in_domain[]` | 1 | 171 µs | 405 µs | 621 µs | 1.11 ms |
| `email_in_domain[]` | 2 | 258 µs | 670 µs | 1.15 ms | 2.23 ms |
| `email_in_domain[]` | 4 | 447 µs | 1.31 ms | 2.30 ms | 4.72 ms |
| `email_in_domain[]` | 8 | 800 µs | 2.49 ms | 4.53 ms | 8.61 ms |
| `url_host_in[]` | 1 | 171 µs | 434 µs | 737 µs | 1.33 ms |
| `url_host_in[]` | 2 | 278 µs | 781 µs | 1.38 ms | 2.82 ms |
| `url_host_in[]` | 4 | 519 µs | 1.39 ms | 3.10 ms | 5.73 ms |
| `url_host_in[]` | 8 | `cost_limit` |  |  |  |
| `path_beneath[]` | 1 | 153 µs | 404 µs | 654 µs | 1.06 ms |
| `path_beneath[]` | 2 | 270 µs | 628 µs | 1.26 ms | 2.19 ms |
| `path_beneath[]` | 4 | 451 µs | 1.30 ms | 1.98 ms | 4.01 ms |
| `path_beneath[]` | 8 | `cost_limit` |  |  |  |
| `name_prefix[]` | 1 | 121 µs | 245 µs | 365 µs | 709 µs |
| `name_prefix[]` | 2 | 219 µs | 448 µs | 714 µs | 1.27 ms |
| `name_prefix[]` | 4 | 351 µs | 824 µs | 1.37 ms | 2.66 ms |
| `name_prefix[]` | 8 | 629 µs | 1.65 ms | 2.90 ms | 5.39 ms |
| `email_list_in_domain` | 1 | 175 µs | 181 µs | 192 µs | 175 µs |
| `email_list_in_domain` | 2 | 271 µs | 282 µs | 294 µs | 377 µs |
| `email_list_in_domain` | 4 | 422 µs | 439 µs | 442 µs | 573 µs |
| `email_list_in_domain` | 8 | 1.00 ms | 880 µs | 948 µs | 822 µs |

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
| 4 | 1134 B | 1534 | 260 B | 389 | 1215 B | 1642 | 259 B | 388 |
| 8 | 1758 B | 2366 | 288 B | 426 | 1839 B | 2474 | 285 B | 422 |
| 16 | 3012 B | 4038 | 348 B | 506 | 3093 B | 4146 | 345 B | 502 |
| 32 | 5524 B | 7390 | 461 B | 657 | 5605 B | 7498 | 459 B | 654 |
| 64 | 10548 B | 14086 ! | 694 B | 968 | 10629 B | 14194 ! | 693 B | 966 |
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

### Recognition of the blocks at verification

| token | blocks | statements | size | `Biscuit.from_base64` | `rs.verify_token` | `read_blocks` | per statement |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 64 tools | 1 | 198 | 25860 B | 650 µs | 4.99 ms | 5.27 ms | 27 µs |
| 256 tools | 1 | 774 | 102240 B | 2.54 ms | 21.22 ms | 19.33 ms | 25 µs |
| 74 AgentDojo tools | 1 | 178 | 15808 B | 418 µs | 4.95 ms | 6.86 ms | 39 µs |
| 32 blocks | 32 | 133 | 17192 B | 1.85 ms | 4.34 ms | 2.82 ms | 21 µs |
| 267 `name_prefix` | 1 | 274 | 71994 B | 1.67 ms | 25.38 ms | 40.50 ms | 148 µs |

### Token cache (`rs.verify_token`, `TokenCache`)

| token | size | compressed | `rs.verify_token` | hit, plain | hit, compressed | ratio (plain) | heap bytes per byte |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 blocks | 855 B | 279 B | 282 µs | 4 µs | 2 µs | 79 | 16.6 |
| 64 tools | 25860 B | 1502 B | 3.99 ms | 65 µs | 5 µs | 61 | 17.4 |
| 256 tools | 102240 B | 5027 B | 20.20 ms | 252 µs | 14 µs | 80 | 17.4 |
| 74 AgentDojo tools | 15808 B | 3645 B | 4.23 ms | 40 µs | 11 µs | 105 | 17.2 |
| 267 `name_prefix` | 71994 B | 2112 B | 26.25 ms | 178 µs | 7 µs | 148 | 17.3 |

### Cost of a call

The cost the core prices a call at (`MAX_AUTHORIZATION_COST`: 21 ms of model), against `ts.authorize_call`, which does not price it; `rs.decide_call`'s decision, `cost` past the bound:

| call | check | blocks | values | bytes | model | measured | measured / model | `rs.decide_call` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| one string under one check | `unchecked` | 1 | 2 | 21 | 0.00 ms | 68 µs |  | allowed |
| one string under one check | `unchecked` | 1 | 2 | 1029 | 0.00 ms | 68 µs |  | allowed |
| one string under one check | `unchecked` | 1 | 2 | 16389 | 0.00 ms | 75 µs |  | allowed |
| one string under one check | `unchecked` | 1 | 2 | 262149 | 0.00 ms | 115 µs |  | allowed |
| one string under one check | `unchecked` | 1 | 2 | 1048581 | 0.00 ms | 1.53 ms |  | allowed |
| one string under one check | `email_in_domain` | 1 | 1 | 30 | 0.06 ms | 119 µs | 2.00 | allowed |
| one string under one check | `email_in_domain` | 1 | 1 | 1038 | 0.08 ms | 131 µs | 1.64 | allowed |
| one string under one check | `email_in_domain` | 1 | 1 | 16398 | 0.39 ms | 155 µs | 0.40 | allowed |
| one string under one check | `email_in_domain` | 1 | 1 | 262158 | 5.30 ms | 535 µs | 0.10 | allowed |
| one string under one check | `email_in_domain` | 1 | 1 | 1048590 | 21.03 ms | 2.84 ms | 0.14 | cost |
| one string under one check | `url_host_in` | 1 | 1 | 36 | 0.07 ms | 135 µs | 1.99 | allowed |
| one string under one check | `url_host_in` | 1 | 1 | 1044 | 0.09 ms | 145 µs | 1.65 | allowed |
| one string under one check | `url_host_in` | 1 | 1 | 16404 | 0.39 ms | 168 µs | 0.43 | allowed |
| one string under one check | `url_host_in` | 1 | 1 | 262164 | 5.31 ms | 545 µs | 0.10 | allowed |
| one string under one check | `url_host_in` | 1 | 1 | 1048596 | 21.04 ms | 3.36 ms | 0.16 | cost |
| one string under one check | `path_beneath` | 1 | 1 | 29 | 0.07 ms | 140 µs | 2.10 | allowed |
| one string under one check | `path_beneath` | 1 | 1 | 1034 | 0.09 ms | 151 µs | 1.74 | allowed |
| one string under one check | `path_beneath` | 1 | 1 | 16394 | 0.39 ms | 178 µs | 0.45 | allowed |
| one string under one check | `path_beneath` | 1 | 1 | 262154 | 5.31 ms | 628 µs | 0.12 | allowed |
| one string under one check | `path_beneath` | 1 | 1 | 1048589 | 21.04 ms | 3.40 ms | 0.16 | cost |
| one string under one check | `name_prefix` | 1 | 1 | 32 | 0.04 ms | 114 µs | 3.00 | allowed |
| one string under one check | `name_prefix` | 1 | 1 | 1040 | 0.06 ms | 125 µs | 2.15 | allowed |
| one string under one check | `name_prefix` | 1 | 1 | 16400 | 0.37 ms | 135 µs | 0.37 | allowed |
| one string under one check | `name_prefix` | 1 | 1 | 262160 | 5.28 ms | 535 µs | 0.10 | allowed |
| one string under one check | `name_prefix` | 1 | 1 | 1048592 | 21.01 ms | 2.84 ms | 0.14 | cost |
| one string under one check | `email_in_domain_500` | 1 | 1 | 38 | 9.52 ms | 8.12 ms | 0.85 | allowed |
| one string under one check | `email_in_domain_500` | 1 | 1 | 1047 | 9.54 ms | 8.71 ms | 0.91 | allowed |
| one string under one check | `email_in_domain_500` | 1 | 1 | 16402 | 9.85 ms | 12.82 ms | 1.30 | allowed |
| one string under one check | `email_in_domain_500` | 1 | 1 | 262170 | 14.76 ms | 15.59 ms | 1.06 | allowed |
| one string under one check | `email_in_domain_500` | 1 | 1 | 1048602 | 30.49 ms | 24.50 ms | 0.80 | cost |
| one array past its item bound (20) | `email_in_domain[]` | 1 | 20 | 300 | 1.19 ms | 1.04 ms | 0.88 | allowed |
| one array past its item bound (20) | `email_in_domain[]` | 1 | 200 | 3000 | 11.85 ms | 8.58 ms | 0.72 | checks |
| one array past its item bound (20) | `email_in_domain[]` | 1 | 2000 | 30000 | 118.52 ms | 83.95 ms | 0.71 | cost |
| the largest string block, repeated in caveat blocks | `email_in_domain` | 1 | 169 | 2535 | 10.01 ms | 9.16 ms | 0.91 | allowed |
| the largest string block, repeated in caveat blocks | `email_in_domain` | 2 | 169 | 2535 | 20.03 ms | 17.95 ms | 0.90 | allowed |
| the largest string block, repeated in caveat blocks | `url_host_in` | 1 | 149 | 4470 | 10.05 ms | 10.02 ms | 1.00 | allowed |
| the largest string block, repeated in caveat blocks | `url_host_in` | 2 | 149 | 4470 | 20.11 ms | 19.46 ms | 0.97 | allowed |
| the largest string block, repeated in caveat blocks | `path_beneath` | 1 | 151 | 3624 | 10.01 ms | 7.94 ms | 0.79 | allowed |
| the largest string block, repeated in caveat blocks | `path_beneath` | 2 | 151 | 3624 | 20.02 ms | 16.23 ms | 0.81 | allowed |
| the largest string block, repeated in caveat blocks | `name_prefix` | 1 | 267 | 3738 | 10.05 ms | 11.22 ms | 1.12 | allowed |
| the largest string block, repeated in caveat blocks | `name_prefix` | 2 | 267 | 3738 | 20.10 ms |  |  | token refused: `malformed_or_untrusted` (141345 B) |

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

Patterns on strings; per constraint, beyond a check without pattern (`equals`: 10.9 µs per constraint):

| type | pattern characters | model per constraint (µs) | measured per constraint (µs) | measured / model | largest block (constraints) | its model cost | measured pattern part | measured authorization | measured / model |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `email_in_domain` | 86 | 59.0 | 43.2 | 0.73 | 169 | 9.96 ms | 7.35 ms | 9.25 ms | 0.74 |
| `url_host_in` | 108 | 66.9 | 88.3 | 1.32 | 149 | 9.97 ms | 13.05 ms | 14.73 ms | 1.31 |
| `path_beneath` | 105 | 65.8 | 45.2 | 0.69 | 151 | 9.94 ms | 6.91 ms | 8.62 ms | 0.70 |
| `name_prefix` | 26 | 37.4 | 27.8 | 0.74 | 267 | 9.98 ms | 7.48 ms | 10.45 ms | 0.75 |

Patterns on the items of one array; per item, beyond the projection of the item:

| type | pattern characters | model per item (µs) | measured per item (µs) | measured / model |
| --- | --- | --- | --- | --- |
| `email_in_domain[]` | 86 | 59.0 | 48.4 | 0.82 |
| `url_host_in[]` | 108 | 66.9 | 60.0 | 0.90 |
| `path_beneath[]` | 105 | 65.8 | 46.4 | 0.71 |
| `name_prefix[]` | 26 | 37.4 | 30.1 | 0.81 |
| `email_list_in_domain` | 178 |  | -0.1 |  |

<!-- results:end -->
