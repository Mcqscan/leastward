# Leastward load tests

How the authorizer behaves when many calls arrive at once: whether calls a token allows get stopped on a busy host or under a CPU quota, what tokens with a hand-written block cost the gateway, and how its latency and capacity hold up. The per-call costs, measured one call at a time on an idle host, are in [overhead](../overhead/README.md).

## What is measured

What bounds an authorization is deterministic: verification accepts only blocks a Leastward compiler writes, the compiler bounds the pattern cost of each block at 10 ms of model (profile, section 5.6), a call whose values would make the token's checks cost more than 21 ms of model is refused before it is evaluated (section 7.5), and the authorizer stops after 100,000 Datalog steps. The time limit (`AUTHORIZER_MAX_TIME`, 200 ms; the gateway's `authorizer_max_time_ms`), measured in wall time, is a safety net: a call stopped there is answered as a busy server (HTTP 503), not refused. Two levels:

- **Core level** (`leastward_load.core_load`): `decide_call` (the listing authorization, then the call's) in 1 to 24 threads at once, no network, on the token as `verify_token` returns it; for a token verification refuses, `verify_token` itself. Next to busy background processes (`--burners`), or inside a CPU quota (`systemd-run --user --scope -p CPUQuota=<n>%`, the CFS quota behind `docker --cpus` and Kubernetes `limits.cpu`). Per call: wall time, the thread's CPU time, and the decision.
- **Service level** (`leastward_load.service_load`): the reference gateway (`lw-gateway`) in front of a stub MCP server that answers at once, both local processes, the gateway pinned to one CPU and optionally under a quota. Client classes send `tools/call` at fixed rates on a fixed schedule (open loop: a request never waits for earlier answers, and latency runs from its scheduled time, so time queued behind a busy event loop counts). A probe requests the gateway's protected resource metadata every 10 ms: it needs no token, so its latency is the time a request waits for the event loop.

Token cases (`leastward_load.cases`), one tool `send(to, cc, bcc)` with email checks on the three arrays; the first four written by the compiler, the last two adding a block a holder writes by hand:

| Case | Token | Call |
|---|---|---|
| `light` | one email check per array | one address per array |
| `half` | arrays bounded at half the compiler's processing-time budget | arrays full |
| `budget` | arrays bounded at the compiler's processing-time budget | arrays full |
| `two_blocks` | `budget`, plus the same policy appended as an attenuation | arrays full |
| `bomb` | `light`, plus one check of 3000 `.matches()` of a short pattern, each compiling it | one address per array |
| `join_bomb` | `light`, plus 100 facts and a three-way join over them in one check (a million steps) | one address per array |

Every case is sent in the compressed form and fits one 8 KB header line. Verification refuses `bomb` and `join_bomb` (`unrecognized_lw_block`), before anything evaluates them: their blocks are not compiler output.

Outcomes: `allowed`; `limit`, stopped at the time limit (the gateway's HTTP 503, "the server is too busy to authorize this call; try again later"); `cost`, refused for the cost of the call or the step limit ("the call is too large for the token's checks; send fewer items per call"); `unknown_tool`, the gateway's JSON-RPC error `Unknown tool: send`; at the core level, a token's rejection class (`unrecognized_lw_block`); `jsonrpc_<code>`, `http_<status>` (401 for a refused token), `timeout`.

## How to run

```bash
cd benchmarks/load
uv sync
uv run pytest                                   # quick checks, about 5 s
scripts/run_all.sh laptop                       # the whole suite, about 6 min, results/laptop/
uv run python -m leastward_load.report results/laptop/*.json
```

Single runs:

```bash
uv run python -m leastward_load.core_load --cases budget,two_blocks --threads 1,4,12 --burners 12
systemd-run --user --scope -p CPUQuota=50% uv run python -m leastward_load.core_load --cases budget
taskset -c 1-5,7-11 uv run python -m leastward_load.service_load --gateway-cpus 0 \
    --client light:50 --client budget:20 --cpu-quota 50 --duration 20
```

`--max-time-ms` sets the time limit (default 200). In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

From the run of 2026-12-15 on the development laptop, on the authorizer that accepts only blocks a Leastward compiler writes, prices each call before evaluating it, and answers a time-limit stop as a busy server; the three runs before it (2026-11-27 to 2026-12-01, on the 20 ms limit, every stop a refusal) are in the history of `results/laptop/`.

1. **Compiled tokens are no longer refused on a busy host.** Every call of the compiled cases is allowed at 1 to 12 threads, idle or next to one busy process per logical CPU, where the runs before refused `budget` on 43–70 % of the calls from one busy thread and `two_blocks` on all of them. The time limit is reached only far past the host's capacity: `two_blocks` from 24 threads on 12 logical CPUs (0.4 % of calls idle, 1.7 % next to busy processes), or with more threads than a CPU quota allows (13–20 % of `two_blocks` calls from 2 threads under 50 % of a CPU, 4 threads under 100 %). Those calls get the busy answer (HTTP 503), to retry, not a refusal telling the agent to send fewer items.
2. **Tokens with a hand-written block cost a verification, not an authorization.** `bomb` and `join_bomb` are refused at verification (`unrecognized_lw_block`, HTTP 401) before anything evaluates them: 9 ms for `bomb` (the time to print its one check of 3000 expressions and refuse it), 1.2 ms for `join_bomb`, against tens of seconds and a million steps if evaluated. Next to them, `light` clients at 50/s keep a p99 latency of 28–54 ms (15 ms alone).
3. **The latency of the time limit's work moved to the queue.** With every call allowed, `two_blocks` at 20/s next to `light` at 50/s keeps the gateway busy for the whole 20 ms of each authorization: `light` calls wait up to 205 ms at p99 (55 ms before, when a third of `two_blocks` calls stopped at 20 ms). Under a 50 % quota, `budget` or `two_blocks` clients put the gateway behind (p99 24–52 s), as before.
4. **The gateway's capacity**, pinned to one CPU with `light` tokens, is between 160 and 200 calls per second: 160/s served with a median of 8 ms; at 200/s it saturated twice (64 and 78 per second done), where two of the three runs before served it. Verification of the `light` token now reads its three email checks back (0.86 ms against about 0.3 ms before), which puts 200/s just past what one CPU serves.

`light` tokens are allowed on every call, also under the quotas. The problems that remain are the queue behind tokens near the processing-time budget and the cost of verifying every request.

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; commit `213f660`, the load tests' own changes not yet committed. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision"); the shares of refusals vary more near their thresholds.

Printed by `uv run python -m leastward_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.6 / 0.8 / 0.8 | 0.6 | 1.00 |
| light | 2 | 60 | – | 0.7 / 1.0 / 1.0 | 0.7 | 1.00 |
| light | 4 | 120 | – | 0.9 / 1.1 / 1.1 | 0.9 | 1.01 |
| light | 8 | 240 | – | 0.9 / 1.1 / 1.1 | 0.9 | 1.01 |
| light | 12 | 360 | – | 1.0 / 3.5 / 4.9 | 0.9 | 1.30 |
| light | 24 | 720 | – | 2.1 / 7.1 / 14.3 | 0.9 | 2.80 |
| half | 1 | 30 | – | 4.8 / 5.2 / 5.2 | 4.7 | 1.00 |
| half | 2 | 60 | – | 4.6 / 5.1 / 5.1 | 4.6 | 1.00 |
| half | 4 | 120 | – | 5.5 / 7.4 / 7.6 | 5.5 | 1.00 |
| half | 8 | 240 | – | 6.6 / 10.8 / 11.0 | 6.6 | 1.00 |
| half | 12 | 360 | – | 10.3 / 20.0 / 37.8 | 10.2 | 1.11 |
| half | 24 | 720 | – | 19.5 / 54.8 / 65.5 | 10.3 | 2.16 |
| budget | 1 | 30 | – | 9.4 / 11.2 / 11.2 | 9.4 | 1.00 |
| budget | 2 | 60 | – | 9.4 / 10.8 / 10.8 | 9.4 | 1.00 |
| budget | 4 | 120 | – | 10.2 / 11.9 / 13.2 | 10.1 | 1.00 |
| budget | 8 | 240 | – | 12.4 / 20.9 / 21.2 | 12.3 | 1.00 |
| budget | 12 | 360 | – | 20.4 / 27.9 / 46.1 | 20.2 | 1.04 |
| budget | 24 | 720 | – | 38.7 / 83.8 / 117.1 | 20.5 | 1.94 |
| two_blocks | 1 | 30 | – | 19.9 / 21.4 / 21.4 | 19.9 | 1.00 |
| two_blocks | 2 | 60 | – | 19.3 / 20.0 / 20.0 | 19.3 | 1.00 |
| two_blocks | 4 | 120 | – | 17.8 / 20.7 / 23.4 | 17.8 | 1.00 |
| two_blocks | 8 | 240 | – | 21.8 / 38.6 / 38.7 | 21.8 | 1.00 |
| two_blocks | 12 | 360 | – | 40.3 / 68.8 / 81.6 | 40.0 | 1.05 |
| two_blocks | 24 | 720 | limit 0.4 % | 80.7 / 200.6 / 219.9 | 40.6 | 1.97 |
| bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 9.1 / 14.2 / 14.2 | 9.1 | 1.00 |
| bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 9.6 / 15.1 / 15.1 | 9.6 | 1.00 |
| bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 10.8 / 14.7 / 14.9 | 10.7 | 1.00 |
| bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 15.2 / 24.1 / 24.5 | 15.2 | 1.00 |
| bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 25.0 / 41.4 / 48.6 | 24.5 | 1.05 |
| bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 52.0 / 136.7 / 175.7 | 25.8 | 2.08 |
| join_bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 1.2 / 1.4 / 1.4 | 1.2 | 1.00 |
| join_bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 1.2 / 1.4 / 1.4 | 1.2 | 1.00 |
| join_bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 1.3 / 1.5 / 1.5 | 1.3 | 1.00 |
| join_bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 1.8 / 2.4 / 2.5 | 1.9 | 1.01 |
| join_bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 2.4 / 3.9 / 6.1 | 2.4 | 1.05 |
| join_bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 4.9 / 16.3 / 33.6 | 2.4 | 2.24 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 200:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.1 / 5.1 / 5.1 | 1.1 | 1.74 |
| light | 2 | 60 | – | 1.2 / 9.7 / 9.7 | 1.1 | 2.19 |
| light | 4 | 120 | – | 1.2 / 16.2 / 17.7 | 1.1 | 3.18 |
| light | 8 | 240 | – | 2.8 / 18.0 / 22.0 | 1.2 | 4.01 |
| light | 12 | 360 | – | 3.5 / 52.2 / 57.5 | 1.2 | 7.91 |
| light | 24 | 720 | – | 4.1 / 114.1 / 244.1 | 1.2 | 14.80 |
| half | 1 | 30 | – | 20.0 / 23.0 / 23.0 | 10.2 | 1.99 |
| half | 2 | 60 | – | 19.4 / 28.1 / 28.1 | 10.3 | 1.86 |
| half | 4 | 120 | – | 11.0 / 29.3 / 29.6 | 10.3 | 1.27 |
| half | 8 | 240 | – | 22.9 / 44.4 / 47.6 | 10.8 | 2.20 |
| half | 12 | 360 | – | 26.3 / 53.9 / 56.3 | 10.8 | 2.55 |
| half | 24 | 720 | – | 39.6 / 87.0 / 104.5 | 11.0 | 3.81 |
| budget | 1 | 30 | – | 19.8 / 41.3 / 41.3 | 19.8 | 1.30 |
| budget | 2 | 60 | – | 19.7 / 40.9 / 40.9 | 19.7 | 1.10 |
| budget | 4 | 120 | – | 21.0 / 64.7 / 73.4 | 19.9 | 1.51 |
| budget | 8 | 240 | – | 43.0 / 80.0 / 80.7 | 20.8 | 2.08 |
| budget | 12 | 360 | – | 50.2 / 109.0 / 114.2 | 21.3 | 2.57 |
| budget | 24 | 720 | – | 79.1 / 144.5 / 196.9 | 21.9 | 3.58 |
| two_blocks | 1 | 30 | – | 39.0 / 79.1 / 79.1 | 38.8 | 1.12 |
| two_blocks | 2 | 60 | – | 41.9 / 91.3 / 91.3 | 41.0 | 1.39 |
| two_blocks | 4 | 120 | – | 81.9 / 93.0 / 94.1 | 41.1 | 1.84 |
| two_blocks | 8 | 240 | – | 64.0 / 111.2 / 126.4 | 40.3 | 1.56 |
| two_blocks | 12 | 360 | – | 80.8 / 157.0 / 183.6 | 41.8 | 1.95 |
| two_blocks | 24 | 720 | limit 1.7 % | 132.1 / 209.0 / 238.6 | 42.8 | 2.98 |
| bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 22.3 / 61.7 / 61.7 | 22.2 | 1.14 |
| bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 22.8 / 61.3 / 61.3 | 22.2 | 1.29 |
| bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 25.9 / 68.4 / 73.1 | 22.6 | 1.52 |
| bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 47.9 / 115.6 / 220.2 | 23.5 | 2.10 |
| bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 52.7 / 97.2 / 114.0 | 24.3 | 2.24 |
| bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 85.8 / 144.8 / 206.5 | 25.0 | 3.40 |
| join_bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 2.7 / 7.6 / 7.6 | 2.7 | 1.25 |
| join_bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 2.6 / 8.9 / 8.9 | 2.6 | 1.36 |
| join_bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 5.6 / 13.3 / 13.9 | 2.6 | 2.05 |
| join_bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 5.7 / 21.1 / 24.1 | 2.7 | 2.63 |
| join_bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 12.0 / 56.0 / 85.7 | 2.8 | 5.38 |
| join_bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 15.0 / 166.4 / 212.0 | 2.8 | 9.85 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.5 / 0.7 / 0.7 | 0.5 | 1.00 |
| light | 2 | 60 | – | 0.6 / 8.4 / 8.4 | 0.6 | 1.22 |
| light | 4 | 120 | – | 0.6 / 67.1 / 67.3 | 0.6 | 3.75 |
| budget | 1 | 30 | – | 8.5 / 16.3 / 16.3 | 8.4 | 1.03 |
| budget | 2 | 60 | – | 11.0 / 72.2 / 72.2 | 10.0 | 1.88 |
| budget | 4 | 120 | – | 91.6 / 195.3 / 198.1 | 19.8 | 3.70 |
| two_blocks | 1 | 30 | – | 17.5 / 31.8 / 31.8 | 17.5 | 1.02 |
| two_blocks | 2 | 60 | – | 19.9 / 91.6 / 91.6 | 18.9 | 1.93 |
| two_blocks | 4 | 120 | limit 20.0 % | 104.5 / 290.6 / 291.0 | 28.7 | 3.92 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 1.1 / 1.1 | 0.7 | 1.00 |
| light | 2 | 60 | – | 0.6 / 65.2 / 65.2 | 0.6 | 2.64 |
| budget | 1 | 30 | – | 10.5 / 80.1 / 80.1 | 10.4 | 2.03 |
| budget | 2 | 60 | – | 85.2 / 188.6 / 188.6 | 11.1 | 3.82 |
| two_blocks | 1 | 30 | – | 70.4 / 92.7 / 92.7 | 27.5 | 2.03 |
| two_blocks | 2 | 60 | limit 13.3 % | 96.1 / 277.4 / 277.4 | 20.9 | 3.86 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.9 / 15.3 / 73.8 | 2.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.6 / 10.1 / 54.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 160 | 3200 | 159.8 | – | 7.9 / 32.8 / 103.8 | 2.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.8 / 14.4 / 64.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 64.3 | – | 27800.9 / 57010.5 / 61040.0 | 547.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 27388.7 / 57302.8 / 59879.5 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 74.5 | connection_error 0.0 %, jsonrpc_-32000 0.2 % | 41350.5 / 103238.5 / 106744.6 | 8779.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 36497.7 / 104777.2 / 106763.4 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.3 / 33.3 / 87.4 | 4.4 |
| bomb | bomb | 1 | 20 | 1.1 | http_401 100.0 % | 24.2 / 72.5 / 72.5 | 20.4 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.0 / 23.1 / 66.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.6 / 53.6 / 107.0 | 3.8 |
| bomb | bomb | 3 | 60 | 3.0 | http_401 100.0 % | 21.9 / 86.3 / 86.3 | 25.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.5 / 32.5 / 80.2 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.4 / 27.8 / 72.7 | 3.1 |
| join_bomb | join_bomb | 1 | 20 | 1.1 | http_401 100.0 % | 6.8 / 58.0 / 58.0 | 21.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.5 / 15.9 / 53.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 18.8 / 205.4 / 260.2 | 3.8 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | – | 34.7 / 198.0 / 231.5 | 5.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 10.9 / 83.4 / 162.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 12.5 / 32.1 / 160.9 | 3.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.6 / 19.4 / 89.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 28.9 | – | 4912.2 / 24322.9 / 26446.3 | 651.0 |
| budget | budget | 20 | 400 | 11.6 | – | 4819.1 / 23970.8 / 26376.7 | 640.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4393.1 / 24061.7 / 27035.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 17.1 | connection_error 0.1 % | 16827.3 / 51540.8 / 54975.2 | 3300.1 |
| two_blocks | two_blocks | 20 | 400 | 6.8 | – | 15802.5 / 51684.0 / 52372.0 | 3783.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 14493.5 / 51395.4 / 54582.7 ms.
