# Leastward load tests

How the authorizer behaves when many calls arrive at once: whether calls a token allows get stopped on a busy host or under a CPU quota, what tokens with a hand-written block cost the gateway, and how its latency and capacity hold up. The per-call costs, measured one call at a time on an idle host, are in [overhead](../overhead/README.md).

## What is measured

What bounds an authorization is deterministic: verification accepts only blocks a Leastward compiler writes, the compiler bounds the pattern cost of each block at 10 ms of model (profile, section 5.6), a call whose values would make the token's checks cost more than 21 ms of model is refused before it is evaluated (section 7.5), and the authorizer stops after 100,000 Datalog steps. The time limit (`AUTHORIZER_MAX_TIME`, 200 ms; the gateway's `authorizer_max_time_ms`), measured in wall time, is a safety net: a call stopped there is answered as a busy server (HTTP 503), not refused. Two levels:

- **Core level** (`leastward_load.core_load`): `decide_call` (the listing authorization, then the call's) in 1 to 24 threads at once, no network, on the token as `verify_token` returns it; for a token verification refuses, `verify_token` itself. Next to busy background processes (`--burners`), or inside a CPU quota (`systemd-run --user --scope -p CPUQuota=<n>%`, the CFS quota behind `docker --cpus` and Kubernetes `limits.cpu`). Per call: wall time, the thread's CPU time, and the decision.
- **Service level** (`leastward_load.service_load`): the reference gateway (`lw-gateway`) in front of a stub MCP server that answers at once, both local processes, the gateway pinned to one CPU and optionally under a quota. The gateway keeps its token cache (on by default), so each client class's token is verified once; `--no-token-cache` turns it off. Client classes send `tools/call` at fixed rates on a fixed schedule (open loop: a request never waits for earlier answers, and latency runs from its scheduled time, so time queued behind a busy event loop counts). A probe requests the gateway's protected resource metadata every 10 ms: it needs no token, so its latency is the time a request waits for the event loop.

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
taskset -c 1-5,7-11 uv run python -m leastward_load.service_load --gateway-cpus 0 \
    --client light:200 --no-token-cache --duration 20
```

`--max-time-ms` sets the time limit (default 200). In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

From the run of 2026-12-17 on the development laptop, on the authorizer that accepts only blocks a Leastward compiler writes, prices each call before evaluating it, and answers a time-limit stop as a busy server, with the gateway's token cache (on by default); the light runs are repeated without it. The runs before (2026-11-27 to 2026-12-15) are in the history of `results/laptop/`.

1. **Compiled tokens are not refused on a busy host.** Every call of the compiled cases is allowed at 1 to 12 threads, idle or next to one busy process per logical CPU. The time limit is reached only past the host's capacity: `two_blocks` from 24 threads on 12 logical CPUs next to busy processes (0.7 % of calls; none idle), or with more threads than a CPU quota allows (43 % of `two_blocks` calls from 2 threads under 50 % of a CPU, 78 % from 4 threads under 100 %; 13–20 % in the run of 2026-12-15: the share swings with the quota's scheduling). Those calls get the busy answer (HTTP 503), to retry, not a refusal telling the agent to send fewer items.
2. **Tokens with a hand-written block cost a verification, not an authorization.** `bomb` and `join_bomb` are refused at verification (`unrecognized_lw_block`, HTTP 401) before anything evaluates them: 8 ms for `bomb` (the time to print its one check of 3000 expressions and refuse it), 1.3 ms for `join_bomb`, against tens of seconds and a million steps if evaluated. A refused token is not cached, so each of its requests pays that verification again. Next to them, `light` clients at 50/s keep a p99 latency of 29–45 ms (26 ms alone).
3. **The token cache takes verification out of the queue.** `two_blocks` at 20/s next to `light` at 50/s now keeps `light` calls within 80 ms at p99 (205 ms on 2026-12-15): `two_blocks` tokens were read back on every request, and now once. Under a 50 % quota, `budget` clients next to `light` are served (p99 0.36 s, against 24–52 s before); `two_blocks` clients still put the gateway behind (p99 38–39 s): their authorizations alone exceed half a CPU.
4. **The gateway's capacity**, pinned to one CPU with `light` tokens, is between 200 and 250 calls per second, with or without the cache: both serve 200/s and saturate at 250/s. The cache saves the `light` token's verification (about 0.9 ms) out of about 4 to 5 ms of work per request (HTTP, JSON-RPC, validation, forwarding), so at 200/s it shows in the latency (p99 16 ms with the cache, 60 ms without), not in the capacity. Tokens of many tools, whose verification takes 4 to 26 ms ([overhead](../overhead/README.md), "Token cache"), gain far more.

`light` tokens are allowed on every call, also under the quotas. What remains is the queue behind tokens near the processing-time budget, whose authorizations the cache does not shorten.

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; commit `03465f5`, the load tests' own changes (the `--no-token-cache` runs) not yet committed. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision"); the shares of refusals vary more near their thresholds.

Printed by `uv run python -m leastward_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.6 / 0.7 / 0.7 | 0.6 | 1.00 |
| light | 2 | 60 | – | 0.6 / 0.7 / 0.7 | 0.6 | 1.00 |
| light | 4 | 120 | – | 0.6 / 0.9 / 0.9 | 0.6 | 1.00 |
| light | 8 | 240 | – | 0.9 / 1.0 / 1.0 | 0.9 | 1.01 |
| light | 12 | 360 | – | 0.9 / 1.5 / 1.7 | 0.9 | 1.06 |
| light | 24 | 720 | – | 1.9 / 6.4 / 10.1 | 0.9 | 2.58 |
| half | 1 | 30 | – | 4.6 / 4.8 / 4.8 | 4.6 | 1.00 |
| half | 2 | 60 | – | 4.4 / 4.9 / 4.9 | 4.4 | 1.00 |
| half | 4 | 120 | – | 4.3 / 4.4 / 4.5 | 4.3 | 1.00 |
| half | 8 | 240 | – | 6.0 / 9.8 / 10.2 | 6.0 | 1.00 |
| half | 12 | 360 | – | 9.0 / 14.2 / 16.7 | 9.0 | 1.04 |
| half | 24 | 720 | – | 16.7 / 44.5 / 58.4 | 9.0 | 2.12 |
| budget | 1 | 30 | – | 8.8 / 11.2 / 11.2 | 8.8 | 1.01 |
| budget | 2 | 60 | – | 7.9 / 8.2 / 8.2 | 7.9 | 1.00 |
| budget | 4 | 120 | – | 9.0 / 10.0 / 10.8 | 9.0 | 1.00 |
| budget | 8 | 240 | – | 9.8 / 17.8 / 17.9 | 9.8 | 1.00 |
| budget | 12 | 360 | – | 17.7 / 30.1 / 35.2 | 17.5 | 1.06 |
| budget | 24 | 720 | – | 34.8 / 71.6 / 108.9 | 17.8 | 1.94 |
| two_blocks | 1 | 30 | – | 14.4 / 18.8 / 18.8 | 14.4 | 1.00 |
| two_blocks | 2 | 60 | – | 15.7 / 22.4 / 22.4 | 15.7 | 1.00 |
| two_blocks | 4 | 120 | – | 17.0 / 17.5 / 17.5 | 17.0 | 1.00 |
| two_blocks | 8 | 240 | – | 19.3 / 35.2 / 35.6 | 19.3 | 1.00 |
| two_blocks | 12 | 360 | – | 35.2 / 49.1 / 61.1 | 35.0 | 1.02 |
| two_blocks | 24 | 720 | – | 70.9 / 145.8 / 170.5 | 35.3 | 1.94 |
| bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 8.2 / 12.3 / 12.3 | 8.2 | 1.00 |
| bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 9.6 / 12.0 / 12.0 | 9.6 | 1.00 |
| bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 10.4 / 14.0 / 14.0 | 10.4 | 1.00 |
| bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 12.6 / 21.9 / 22.9 | 12.6 | 1.00 |
| bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 23.2 / 29.8 / 35.2 | 22.8 | 1.03 |
| bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 48.0 / 182.8 / 222.6 | 23.9 | 2.02 |
| join_bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 1.3 / 1.6 / 1.6 | 1.3 | 1.02 |
| join_bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 1.3 / 2.3 / 2.3 | 1.3 | 1.00 |
| join_bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 1.6 / 2.5 / 2.5 | 1.6 | 1.01 |
| join_bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 2.2 / 3.1 / 3.2 | 2.2 | 1.01 |
| join_bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 2.7 / 8.0 / 10.4 | 2.5 | 1.21 |
| join_bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 4.1 / 16.1 / 22.5 | 2.0 | 2.23 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 200:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.0 / 4.0 / 4.0 | 1.0 | 1.21 |
| light | 2 | 60 | – | 1.0 / 7.0 / 7.0 | 1.0 | 1.98 |
| light | 4 | 120 | – | 1.0 / 9.8 / 11.0 | 1.0 | 2.75 |
| light | 8 | 240 | – | 3.0 / 23.4 / 25.0 | 1.0 | 4.76 |
| light | 12 | 360 | – | 4.9 / 33.5 / 41.1 | 1.0 | 6.40 |
| light | 24 | 720 | – | 1.5 / 98.5 / 175.3 | 1.0 | 15.41 |
| half | 1 | 30 | – | 9.0 / 18.1 / 18.1 | 8.8 | 1.17 |
| half | 2 | 60 | – | 14.5 / 28.9 / 28.9 | 9.0 | 1.71 |
| half | 4 | 120 | – | 18.1 / 35.6 / 49.0 | 9.0 | 2.06 |
| half | 8 | 240 | – | 18.9 / 38.0 / 38.4 | 9.0 | 2.18 |
| half | 12 | 360 | – | 26.9 / 54.6 / 65.4 | 9.4 | 2.87 |
| half | 24 | 720 | – | 43.2 / 115.4 / 139.0 | 9.7 | 4.90 |
| budget | 1 | 30 | – | 16.9 / 36.0 / 36.0 | 16.8 | 1.27 |
| budget | 2 | 60 | – | 17.9 / 41.0 / 41.0 | 17.1 | 1.31 |
| budget | 4 | 120 | – | 35.3 / 56.5 / 61.5 | 18.0 | 1.84 |
| budget | 8 | 240 | – | 37.1 / 61.0 / 74.9 | 18.3 | 2.01 |
| budget | 12 | 360 | – | 37.5 / 73.7 / 80.2 | 17.9 | 2.14 |
| budget | 24 | 720 | – | 60.8 / 110.4 / 137.7 | 18.8 | 3.31 |
| two_blocks | 1 | 30 | – | 34.4 / 56.7 / 56.7 | 34.0 | 1.04 |
| two_blocks | 2 | 60 | – | 34.3 / 76.1 / 76.1 | 34.0 | 1.29 |
| two_blocks | 4 | 120 | – | 44.0 / 107.3 / 113.3 | 37.8 | 1.51 |
| two_blocks | 8 | 240 | – | 70.3 / 124.3 / 130.9 | 36.1 | 1.86 |
| two_blocks | 12 | 360 | – | 75.6 / 161.5 / 190.6 | 36.5 | 2.13 |
| two_blocks | 24 | 720 | limit 0.7 % | 115.8 / 203.2 / 237.6 | 37.6 | 3.01 |
| bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 18.9 / 50.9 / 50.9 | 18.8 | 1.30 |
| bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 19.0 / 62.5 / 62.5 | 18.8 | 1.23 |
| bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 20.7 / 54.3 / 56.9 | 19.9 | 1.39 |
| bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 40.6 / 65.9 / 69.3 | 20.7 | 1.80 |
| bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 45.7 / 79.3 / 85.6 | 21.3 | 2.24 |
| bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 75.4 / 182.3 / 210.1 | 22.2 | 3.51 |
| join_bomb | 1 | 30 | unrecognized_lw_block 100.0 % | 2.3 / 5.3 / 5.3 | 2.3 | 1.30 |
| join_bomb | 2 | 60 | unrecognized_lw_block 100.0 % | 2.3 / 5.6 / 5.6 | 2.3 | 1.22 |
| join_bomb | 4 | 120 | unrecognized_lw_block 100.0 % | 5.2 / 10.5 / 10.9 | 2.3 | 2.02 |
| join_bomb | 8 | 240 | unrecognized_lw_block 100.0 % | 5.5 / 27.3 / 29.2 | 2.4 | 2.87 |
| join_bomb | 12 | 360 | unrecognized_lw_block 100.0 % | 8.3 / 42.4 / 55.6 | 2.4 | 4.18 |
| join_bomb | 24 | 720 | unrecognized_lw_block 100.0 % | 11.4 / 94.6 / 124.1 | 2.4 | 8.09 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.5 / 0.6 / 0.6 | 0.5 | 1.00 |
| light | 2 | 60 | – | 0.5 / 13.9 / 13.9 | 0.5 | 1.28 |
| light | 4 | 120 | – | 1.6 / 77.5 / 79.1 | 1.5 | 2.93 |
| budget | 1 | 30 | – | 7.9 / 14.4 / 14.4 | 7.9 | 1.03 |
| budget | 2 | 60 | – | 14.4 / 72.5 / 72.5 | 12.1 | 1.95 |
| budget | 4 | 120 | – | 109.9 / 194.5 / 195.2 | 35.8 | 3.93 |
| two_blocks | 1 | 30 | – | 16.5 / 52.0 / 52.0 | 16.5 | 1.00 |
| two_blocks | 2 | 60 | – | 35.9 / 94.0 / 94.0 | 27.6 | 1.89 |
| two_blocks | 4 | 120 | limit 77.5 % | 210.2 / 291.6 / 291.7 | 60.4 | 3.95 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.3 / 2.5 / 2.5 | 1.3 | 1.00 |
| light | 2 | 60 | – | 2.3 / 80.1 / 80.1 | 2.3 | 3.65 |
| budget | 1 | 30 | – | 19.0 / 87.2 / 87.2 | 15.9 | 2.00 |
| budget | 2 | 60 | – | 110.4 / 192.0 / 192.0 | 36.5 | 3.91 |
| two_blocks | 1 | 30 | – | 74.3 / 108.8 / 108.8 | 27.9 | 2.03 |
| two_blocks | 2 | 60 | limit 43.3 % | 194.6 / 290.4 / 290.4 | 47.6 | 3.93 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.1 / 26.3 / 95.3 | 4.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.8 / 17.3 / 75.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 160 | 3200 | 159.7 | – | 6.1 / 28.1 / 127.1 | 4.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.1 / 15.7 / 96.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 199.9 | – | 5.7 / 15.8 / 90.3 | 1.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.6 / 8.2 / 64.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 250 | 5000 | 67.3 | – | 36904.4 / 69181.0 / 73522.0 | 224.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 35857.5 / 69180.3 / 73168.2 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 300 | 6000 | 65.7 | – | 45053.2 / 85462.4 / 89858.7 | 221.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 44224.2 / 85633.0 / 90259.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 83.1 | – | 54466.3 / 93308.8 / 95633.3 | 16861.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 49524.9 / 92131.3 / 95454.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 800 | 16000 | 49.0 | timeout 27.3 % | 190551.6 / 233175.3 / 237029.3 | 89487.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 109561.3 / 233515.3 / 236090.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache False:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 160 | 3200 | 159.8 | – | 6.6 / 22.9 / 127.2 | 1.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.2 / 8.1 / 77.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache False:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 199.9 | – | 7.9 / 59.8 / 166.3 | 2.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.8 / 20.0 / 143.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache False:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 250 | 5000 | 68.6 | – | 33137.9 / 66235.8 / 70890.5 | 760.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 33085.8 / 66924.2 / 70763.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache False:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 300 | 6000 | 59.6 | – | 57347.8 / 96177.2 / 100229.1 | 552.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 56823.0 / 96393.2 / 99904.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache False:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 76.9 | – | 54793.7 / 100194.0 / 103548.5 | 11172.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 30878.4 / 100488.7 / 102551.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 8.9 / 35.8 / 113.9 | 5.0 |
| bomb | bomb | 1 | 20 | 1.1 | http_401 100.0 % | 24.9 / 101.3 / 101.3 | 48.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.6 / 25.9 / 95.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.3 / 44.5 / 120.3 | 5.5 |
| bomb | bomb | 3 | 60 | 3.0 | http_401 100.0 % | 24.2 / 108.0 / 108.0 | 49.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5.1 / 30.7 / 101.2 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.2 / 29.0 / 103.2 | 4.1 |
| join_bomb | join_bomb | 1 | 20 | 1.1 | http_401 100.0 % | 8.9 / 89.9 / 89.9 | 49.6 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.6 / 17.6 / 82.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, gateway_cpus 0, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 16.3 / 79.7 / 151.0 | 3.3 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | – | 30.8 / 83.2 / 140.3 | 3.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 8.8 / 48.4 / 89.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.5 / 27.4 / 100.5 | 4.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.3 / 16.9 / 81.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 22.4 / 364.2 / 660.3 | 7.6 |
| budget | budget | 20 | 400 | 20.0 | – | 31.0 / 375.4 / 558.3 | 6.6 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 12.2 / 158.4 / 544.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000, token_cache True:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 21.2 | connection_error 0.6 % | 13417.1 / 37920.2 / 40207.4 | 4776.5 |
| two_blocks | two_blocks | 20 | 400 | 8.5 | connection_error 0.5 % | 18657.6 / 39268.8 / 39981.4 | 4399.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 12051.0 / 39025.8 / 41399.0 ms.
