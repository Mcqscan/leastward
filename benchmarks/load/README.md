# Leastward load tests

How the authorizer behaves when many calls arrive at once: whether calls a token allows get refused on a busy host or under a CPU quota, and how the gateway's latency and capacity hold up. The per-call costs, measured one call at a time on an idle host, are in [overhead](../overhead/README.md).

## What is measured

The authorizer stops each evaluation at a time limit (`AUTHORIZER_MAX_TIME`, 20 ms; the gateway's `authorizer_max_time_ms`), measured in wall time. The compiler bounds the estimated pattern cost of each block at about 10 ms (profile, section 5.6), so a token it writes stays below the limit on an idle host. Two levels:

- **Core level** (`leastward_load.core_load`): `decide_call` (the listing authorization, then the call's) in 1 to 24 threads at once, no network. Next to busy background processes (`--burners`), or inside a CPU quota (`systemd-run --user --scope -p CPUQuota=<n>%`, the CFS quota behind `docker --cpus` and Kubernetes `limits.cpu`). Per call: wall time, the thread's CPU time, and the decision.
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

Every case is sent in the compressed form and fits one 8 KB header line. The core level runs the compiled cases unless `--cases` names others; the tables below predate the last two, which `scripts/run_all.sh` now runs at the service level next to `light`.

Outcomes: `allowed`; `limit`, refused for the time limit ("the call is too large for the token's checks (time limit reached); send fewer items per call"); `unknown_tool`, the gateway's JSON-RPC error `Unknown tool: send`; `jsonrpc_<code>`, `http_<status>`, `timeout`.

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

`--max-time-ms` sets the time limit. In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

From three runs of the suite on the development laptop, 2026-11-27, 2026-11-30 and 2026-12-01; ranges span the three. The tables below are the last run's, the first one's are in the history of `results/laptop/`.

1. **Compiled tokens are refused on a busy host.** With one busy process per logical CPU, a block at the processing-time budget is refused for the time limit on 43–70 % of calls from one thread and on 89–95 % from 8 threads; a block at half that budget on 32–78 % of the calls from 12 threads, and on up to 20 % from one. Idle, refusals for `budget` start at 8 to 12 threads (3–17 %) and reach 66–74 % at 24.
2. **CPU quotas refuse them without any other load.** Inside a quota of 50 % of a CPU, a single thread gets `budget` refused on 17–40 % of calls; with two threads, 35–88 %. The quota pauses the process once it has spent its share of the 100 ms period, and a pause in the middle of an authorization counts against the limit. Containers with a CPU limit are the common deployment.
3. **Two compiled blocks reach the limit with no load.** Each block of `two_blocks` passes the compiler; together they take 14–21 ms alone, at the limit: on an idle host they are refused on up to 47 % of calls from a single thread, and on 37–57 % from 8 threads; next to busy processes, on every call. The compiler's processing-time budget is per block; nothing bounds the sum.
4. **The refusals mislead the agent.** A `limit` refusal tells the agent to send fewer items, when the call was within its token and the host was busy; an agent following it retries smaller calls that would have passed.
5. **The gateway's capacity**, pinned to one CPU with `light` tokens, is about 200 calls per second: two runs served 200 per second with a median of 6 ms, the other saturated at about 105 per second; at 400 per second it saturates (and so does the driver). With realistic tokens under a 50 % quota (`light` at 50/s, `budget` at 20/s), the gateway is at the edge of its quota: in the first two runs the p99 latency reached 0.35–1.6 s and 5–7 % of `budget` calls were refused; in the last it fell behind (p99 15 s, 11 % refused).

`light` tokens are not refused in any run without a quota, and only on 0.2–3.3 % of calls under one: typical tokens authorize in about a millisecond. The problems are the tokens near the processing-time budget.

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; commit `7e5959c`. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision"); the shares of refusals vary more near their thresholds.

Printed by `uv run python -m leastward_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 0.8 / 0.8 | 0.7 | 1.00 |
| light | 2 | 60 | – | 0.6 / 0.8 / 0.8 | 0.6 | 1.00 |
| light | 4 | 120 | – | 0.6 / 0.7 / 0.8 | 0.6 | 1.00 |
| light | 8 | 240 | – | 0.9 / 1.0 / 1.0 | 0.9 | 1.01 |
| light | 12 | 360 | – | 1.0 / 1.6 / 1.9 | 0.9 | 1.07 |
| light | 24 | 720 | – | 1.9 / 7.2 / 11.6 | 0.9 | 2.54 |
| half | 1 | 30 | – | 4.8 / 5.4 / 5.4 | 4.8 | 1.00 |
| half | 2 | 60 | – | 4.7 / 5.3 / 5.3 | 4.7 | 1.00 |
| half | 4 | 120 | – | 4.6 / 6.0 / 6.5 | 4.6 | 1.00 |
| half | 8 | 240 | – | 5.2 / 9.0 / 9.0 | 5.2 | 1.00 |
| half | 12 | 360 | limit 0.3 % | 9.4 / 18.9 / 21.8 | 9.4 | 1.09 |
| half | 24 | 720 | limit 10.4 % | 18.8 / 47.0 / 60.3 | 9.4 | 2.17 |
| budget | 1 | 30 | – | 10.3 / 11.7 / 11.7 | 10.3 | 1.00 |
| budget | 2 | 60 | – | 9.3 / 13.3 / 13.3 | 9.3 | 1.00 |
| budget | 4 | 120 | – | 9.9 / 17.3 / 17.3 | 9.9 | 1.00 |
| budget | 8 | 240 | limit 3.3 % | 16.7 / 29.6 / 37.1 | 16.4 | 1.04 |
| budget | 12 | 360 | limit 6.4 % | 18.6 / 26.5 / 29.4 | 18.4 | 1.03 |
| budget | 24 | 720 | limit 74.0 % | 28.9 / 60.7 / 69.0 | 13.1 | 2.11 |
| two_blocks | 1 | 30 | – | 16.4 / 17.5 / 17.5 | 16.4 | 1.00 |
| two_blocks | 2 | 60 | – | 17.6 / 20.5 / 20.5 | 17.6 | 1.00 |
| two_blocks | 4 | 120 | limit 3.3 % | 18.1 / 22.0 / 22.2 | 18.1 | 1.00 |
| two_blocks | 8 | 240 | limit 56.7 % | 21.5 / 24.2 / 24.3 | 21.5 | 1.00 |
| two_blocks | 12 | 360 | limit 100.0 % | 25.0 / 32.6 / 36.2 | 24.8 | 1.05 |
| two_blocks | 24 | 720 | limit 99.4 % | 29.8 / 51.1 / 58.7 | 13.5 | 2.01 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 20:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.3 / 5.2 / 5.2 | 1.2 | 1.84 |
| light | 2 | 60 | – | 1.2 / 6.8 / 6.8 | 1.2 | 1.89 |
| light | 4 | 120 | – | 1.3 / 9.2 / 10.0 | 1.3 | 2.26 |
| light | 8 | 240 | – | 4.2 / 16.0 / 20.9 | 1.3 | 3.70 |
| light | 12 | 360 | – | 6.4 / 25.7 / 40.1 | 1.3 | 5.68 |
| light | 24 | 720 | – | 13.9 / 79.1 / 112.7 | 1.4 | 13.60 |
| half | 1 | 30 | limit 20.0 % | 19.8 / 23.6 / 23.6 | 10.8 | 1.63 |
| half | 2 | 60 | limit 21.7 % | 19.8 / 25.1 / 25.1 | 10.9 | 1.59 |
| half | 4 | 120 | limit 30.8 % | 20.3 / 27.0 / 27.0 | 11.3 | 1.64 |
| half | 8 | 240 | limit 53.3 % | 23.3 / 36.2 / 38.7 | 11.3 | 2.06 |
| half | 12 | 360 | limit 77.5 % | 25.4 / 43.1 / 49.9 | 11.4 | 2.41 |
| half | 24 | 720 | limit 88.3 % | 35.8 / 81.2 / 124.6 | 8.9 | 3.91 |
| budget | 1 | 30 | limit 43.3 % | 21.3 / 27.8 / 27.8 | 20.8 | 1.05 |
| budget | 2 | 60 | limit 61.7 % | 21.7 / 34.3 / 34.3 | 20.7 | 1.27 |
| budget | 4 | 120 | limit 65.8 % | 26.5 / 32.8 / 33.2 | 14.6 | 1.47 |
| budget | 8 | 240 | limit 94.6 % | 30.1 / 44.3 / 44.4 | 14.9 | 1.93 |
| budget | 12 | 360 | limit 97.8 % | 33.2 / 64.4 / 84.0 | 15.0 | 2.64 |
| budget | 24 | 720 | limit 99.4 % | 43.0 / 91.9 / 105.8 | 9.0 | 3.84 |
| two_blocks | 1 | 30 | limit 100.0 % | 27.6 / 28.1 / 28.1 | 27.5 | 1.02 |
| two_blocks | 2 | 60 | limit 100.0 % | 27.9 / 35.3 / 35.3 | 21.3 | 1.38 |
| two_blocks | 4 | 120 | limit 100.0 % | 30.2 / 37.9 / 37.9 | 16.1 | 1.52 |
| two_blocks | 8 | 240 | limit 100.0 % | 31.0 / 61.7 / 68.1 | 15.5 | 2.16 |
| two_blocks | 12 | 360 | limit 100.0 % | 32.9 / 62.8 / 81.2 | 15.7 | 2.25 |
| two_blocks | 24 | 720 | limit 100.0 % | 44.4 / 95.7 / 141.9 | 9.9 | 3.72 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.6 / 1.3 / 1.3 | 0.6 | 1.02 |
| light | 2 | 60 | – | 0.7 / 0.8 / 0.8 | 0.7 | 1.00 |
| light | 4 | 120 | – | 0.7 / 70.9 / 71.0 | 0.7 | 3.42 |
| budget | 1 | 30 | – | 11.4 / 17.2 / 17.2 | 11.3 | 1.03 |
| budget | 2 | 60 | limit 16.7 % | 8.9 / 64.5 / 64.5 | 8.8 | 1.82 |
| budget | 4 | 120 | limit 37.5 % | 10.7 / 88.9 / 95.4 | 9.6 | 3.88 |
| two_blocks | 1 | 30 | limit 86.7 % | 23.3 / 26.4 / 26.4 | 23.2 | 1.01 |
| two_blocks | 2 | 60 | limit 50.0 % | 21.0 / 68.4 / 68.4 | 17.8 | 1.96 |
| two_blocks | 4 | 120 | limit 60.0 % | 78.5 / 101.0 / 101.0 | 17.8 | 3.67 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | limit 3.3 % | 0.7 / 54.3 / 54.3 | 0.7 | 3.66 |
| light | 2 | 60 | – | 0.7 / 70.7 / 70.7 | 0.7 | 2.66 |
| budget | 1 | 30 | limit 16.7 % | 10.8 / 62.9 / 62.9 | 10.5 | 1.96 |
| budget | 2 | 60 | limit 35.0 % | 10.3 / 94.9 / 94.9 | 9.5 | 4.00 |
| two_blocks | 1 | 30 | limit 70.0 % | 21.8 / 67.1 / 67.1 | 19.8 | 2.01 |
| two_blocks | 2 | 60 | limit 50.0 % | 19.4 / 84.4 / 84.4 | 17.0 | 3.88 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.1 / 22.2 / 39.3 | 3.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.3 / 15.6 / 25.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 199.9 | – | 5.8 / 20.3 / 79.1 | 1.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.5 / 8.8 / 39.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 47.1 | – | 105932.7 / 165180.1 / 169262.2 | 2719.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 105064.7 / 165235.5 / 168283.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 15.7 / 55.0 / 90.6 | 3.2 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | limit 32.5 % | 31.5 / 46.3 / 54.7 | 3.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 9.5 / 38.5 / 55.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.8 / 27.4 / 71.8 | 3.6 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.5 / 17.2 / 62.4 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 32.0 | limit 0.3 % | 447.1 / 15389.4 / 18447.4 | 242.7 |
| budget | budget | 20 | 400 | 12.7 | limit 10.8 % | 440.1 / 15612.0 / 16397.3 | 238.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 120.4 / 15502.6 / 17540.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 24.3 | limit 0.8 % | 15806.7 / 32683.0 / 33991.6 | 5962.6 |
| two_blocks | two_blocks | 20 | 400 | 9.7 | limit 37.8 % | 12519.9 / 33224.2 / 33646.7 | 5297.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 6604.3 / 33034.4 / 34131.9 ms.
