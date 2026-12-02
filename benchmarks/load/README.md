# Leastward load tests

How the authorizer behaves when many calls arrive at once: whether calls a token allows get refused on a busy host or under a CPU quota, and how much one token holder can cost the other clients of a gateway. The per-call costs, measured one call at a time on an idle host, are in [overhead](../overhead/README.md).

## What is measured

Before Biscuit evaluates anything, the authorizer estimates what the authorization costs from the token's statements and the call's facts, and refuses one past a fixed processing-time budget (profile, section 7.7): a token holding a rule or a pattern outside the compiler's grammars, or past that budget whatever the call, is rejected (`too_costly`, HTTP 401 at the gateway); a call past it is denied (`cost`, "the call is too large for the token's checks; send fewer items per call"). Behind it, a time limit (`AUTHORIZER_MAX_TIME`, 200 ms; the gateway's `authorizer_max_time_ms`), measured in wall time, is a safety net: a stop there is answered as a server error ("the server is too busy to authorize this call; try again later", HTTP 503 at the gateway). The compiler bounds the estimated pattern cost of each block at about 10 ms (section 5.6). Two levels:

- **Core level** (`leastward_load.core_load`): `decide_call` (the listing authorization, then the call's) in 1 to 24 threads at once, no network, on one parsed token (its estimate is read once). Next to busy background processes (`--burners`), or inside a CPU quota (`systemd-run --user --scope -p CPUQuota=<n>%`, the CFS quota behind `docker --cpus` and Kubernetes `limits.cpu`). Per call: wall time, the thread's CPU time, and the decision.
- **Service level** (`leastward_load.service_load`): the reference gateway (`lw-gateway`) in front of a stub MCP server that answers at once, both local processes, the gateway pinned to one CPU and optionally under a quota. Client classes send `tools/call` at fixed rates on a fixed schedule (open loop: a request never waits for earlier answers, and latency runs from its scheduled time, so time queued behind a busy event loop counts). A probe requests the gateway's protected resource metadata every 10 ms: it needs no token, so its latency is the time a request waits for the event loop. The gateway reads each request's token anew.

Token cases (`leastward_load.cases`), one tool `send(to, cc, bcc)` with email checks on the three arrays:

| Case | Token | Call |
|---|---|---|
| `light` | one email check per array | one address per array |
| `half` | arrays bounded at half the compiler's processing-time budget of a block | arrays full |
| `budget` | arrays bounded at that budget | arrays full |
| `two_blocks` | `budget`, plus the same policy appended as an attenuation | arrays full |
| `bomb` | `light`, plus a hand-written block: one check of 3000 `"user@foo.com".matches(pattern)` | one address per array |
| `join_bomb` | `light`, plus a hand-written block: 100 facts `a(0)` to `a(99)` and `check if a($x), a($y), a($z), $x < 0` | one address per array |

Every case is sent in the compressed form and fits one 8 KB header line (`bomb`: 1.8 KB compressed, 122 KB decompressed). Appending a block needs no key: any holder of a token can turn it into `two_blocks`, `bomb` or `join_bomb`.

Outcomes: `allowed`; `cost`, the call denied past the processing-time budget; `too_costly`, the token rejected; `limit`, stopped at the time limit; at the service level the same names, `refused` (another tool error), `unknown_tool`, `http_<status>` (`http_401` for a rejected token), `jsonrpc_<code>`, `connection_error`, `timeout`.

## How to run

```bash
cd benchmarks/load
uv sync
uv run pytest                                   # quick checks, about 5 s
scripts/run_all.sh laptop                       # the whole suite, about 9 min, results/laptop/
uv run python -m leastward_load.report results/laptop/*.json
```

Single runs:

```bash
uv run python -m leastward_load.core_load --cases budget,two_blocks --threads 1,4,12 --burners 12
systemd-run --user --scope -p CPUQuota=50% uv run python -m leastward_load.core_load --cases budget
taskset -c 1-5,7-11 uv run python -m leastward_load.service_load --gateway-cpus 0 \
    --client light:50 --client bomb:1 --cpu-quota 50 --duration 20
```

`--bomb-size` sets the matches in `bomb`'s check, `--join-size` the facts `join_bomb` joins, `--max-time-ms` the time limit. In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

From the suite on the development laptop, 2026-12-01, with the cost estimate and a time limit of 200 ms; the tables below. Before the estimate (two runs, 2026-11-27 and 2026-11-30, time limit 20 ms; tables in the history of this file and of `results/laptop/`), a hand-written check ran to its end whatever the limit (`bomb` 110–160 ms of CPU per call, `join_bomb` 450–600 ms, a five-way join of 40 facts in a 1 KB token 82 s), one `bomb` call per second raised the other clients' p99 latency from 26 ms to 310–320 ms and one `join_bomb` call per second saturated the gateway; and tokens the compiler wrote were refused for the time limit on a busy host (`budget`: 43–93 % of calls next to busy processes) or under a CPU quota (37–88 % at 50 % of a CPU), with a text telling the agent to send fewer items.

1. **Hand-written blocks are rejected before any check runs.** `bomb` and `join_bomb` are `too_costly` on every call, at the core level and at the gateway (401). A parsed token is read once; the gateway reads each request's token anew: 0.6 ms for `join_bomb`, about 7 ms for `bomb` (122 KB decompressed, near the 128 KiB cap), parsing included. One `bomb` call per second, or three, or one `join_bomb` call per second, leave the `light` clients' p99 latency at 30–47 ms, as without them.
2. **Compiled tokens are no longer refused for load.** No `light`, `half` or `budget` call is refused in any run: next to one busy process per logical CPU, or inside a quota of 50 % of a CPU. The margin is the safety net's: the slowest `budget` calls take 150–175 ms next to busy processes at 24 threads, and up to 190–196 ms in a quota with more threads than the quota's CPU share; past 200 ms, they would be answered as a server error, not as a decision on the token.
3. **Two blocks filled to their bounds are denied for cost.** Each block of `two_blocks` passes the compiler, and a call filling both to their item bounds is past the processing-time budget of an authorization (twice a block's): denied with `cost` on every call, in about 1 ms, at once and the same way on every host, with a text that says to send fewer items, which then pass (vector `cost/two_blocks_fewer_items`).
4. **Refusing early used to shed load; now the gateway queues.** With `light` at 50/s and `budget` at 20/s under a quota of 50 % of a CPU, the gateway needs about as much CPU as the quota gives: before, 5–7 % of `budget` calls stopped at 20 ms and the p99 latency reached 0.35–1.6 s; now every call is decided in full, and the gateway falls behind (p99 28–29 s, half of the calls served in the run). Rate limiting is the deployment's.
5. **The gateway's capacity**, pinned to one CPU with `light` tokens, is about 60 to 150 calls per second: at 200 per second, runs served 62, 87 and 146 per second (the estimate adds about 0.4 ms per request to the gateway's work: 0.35 ms to read a small token, 0.05 ms to estimate the call); at 400 per second it saturates (and so does the driver).

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; the commit that adds these results. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision").

Printed by `uv run python -m leastward_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 200, bomb_size 3000, join_size 100:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.3 / 5.4 / 5.4 | 1.1 | 1.87 |
| light | 2 | 60 | – | 1.4 / 6.5 / 6.5 | 1.3 | 1.92 |
| light | 4 | 120 | – | 1.5 / 11.1 / 11.4 | 1.4 | 2.32 |
| light | 8 | 240 | – | 4.8 / 29.6 / 35.6 | 1.4 | 4.76 |
| light | 12 | 360 | – | 5.8 / 45.2 / 66.9 | 1.5 | 7.12 |
| light | 24 | 720 | – | 12.4 / 106.7 / 151.8 | 1.5 | 14.22 |
| half | 1 | 30 | – | 10.1 / 24.0 / 24.0 | 10.0 | 1.32 |
| half | 2 | 60 | – | 10.3 / 25.8 / 25.8 | 10.0 | 1.16 |
| half | 4 | 120 | – | 19.1 / 25.3 / 26.6 | 10.1 | 1.69 |
| half | 8 | 240 | – | 27.9 / 45.7 / 47.2 | 10.5 | 2.49 |
| half | 12 | 360 | – | 29.8 / 57.8 / 75.1 | 10.6 | 2.97 |
| half | 24 | 720 | – | 42.5 / 89.1 / 140.9 | 10.8 | 4.13 |
| budget | 1 | 30 | – | 20.0 / 44.2 / 44.2 | 19.8 | 1.27 |
| budget | 2 | 60 | – | 37.8 / 61.0 / 61.0 | 19.8 | 1.69 |
| budget | 4 | 120 | – | 23.4 / 62.4 / 63.6 | 20.1 | 1.56 |
| budget | 8 | 240 | – | 48.6 / 91.5 / 121.5 | 21.1 | 2.36 |
| budget | 12 | 360 | – | 46.0 / 96.5 / 101.6 | 21.0 | 2.33 |
| budget | 24 | 720 | – | 78.3 / 153.0 / 173.6 | 21.2 | 3.73 |
| two_blocks | 1 | 30 | cost 100.0 % | 5.0 / 6.2 / 6.2 | 2.1 | 1.76 |
| two_blocks | 2 | 60 | cost 100.0 % | 5.0 / 8.6 / 8.6 | 2.1 | 2.05 |
| two_blocks | 4 | 120 | cost 100.0 % | 5.3 / 14.1 / 16.2 | 2.2 | 2.66 |
| two_blocks | 8 | 240 | cost 100.0 % | 7.8 / 28.0 / 29.6 | 2.2 | 4.09 |
| two_blocks | 12 | 360 | cost 100.0 % | 13.4 / 49.0 / 60.2 | 2.2 | 6.85 |
| two_blocks | 24 | 720 | cost 100.0 % | 21.8 / 98.8 / 195.0 | 2.2 | 11.79 |
| bomb | 1 | 30 | too_costly 100.0 % | 0.0 / 36.7 / 36.7 | 0.0 | 2.12 |
| bomb | 2 | 60 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 1.00 |
| bomb | 4 | 120 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 1.00 |
| bomb | 8 | 240 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 1.00 |
| bomb | 12 | 360 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 1.00 |
| bomb | 24 | 720 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 0.99 |
| join_bomb | 1 | 30 | too_costly 100.0 % | 0.0 / 1.2 / 1.2 | 0.0 | 1.00 |
| join_bomb | 2 | 60 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| join_bomb | 4 | 120 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 1.00 |
| join_bomb | 8 | 240 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 0.99 |
| join_bomb | 12 | 360 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 1.00 |
| join_bomb | 24 | 720 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 1.00 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, bomb_size 3000, join_size 100:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.8 / 1.7 / 1.7 | 0.8 | 1.00 |
| light | 2 | 60 | – | 0.8 / 1.0 / 1.0 | 0.8 | 1.00 |
| light | 4 | 120 | – | 0.8 / 1.1 / 1.1 | 0.8 | 1.00 |
| light | 8 | 240 | – | 1.1 / 1.3 / 1.3 | 1.1 | 1.01 |
| light | 12 | 360 | – | 1.1 / 2.2 / 2.6 | 1.1 | 1.07 |
| light | 24 | 720 | – | 2.4 / 8.7 / 15.4 | 1.2 | 2.51 |
| half | 1 | 30 | – | 4.8 / 5.1 / 5.1 | 4.8 | 1.00 |
| half | 2 | 60 | – | 4.8 / 5.5 / 5.5 | 4.8 | 1.00 |
| half | 4 | 120 | – | 4.9 / 8.6 / 8.7 | 4.9 | 1.00 |
| half | 8 | 240 | – | 8.1 / 9.8 / 9.9 | 8.1 | 1.00 |
| half | 12 | 360 | – | 10.4 / 23.9 / 25.7 | 10.2 | 1.16 |
| half | 24 | 720 | – | 21.5 / 52.3 / 57.4 | 10.3 | 2.25 |
| budget | 1 | 30 | – | 9.3 / 10.2 / 10.2 | 9.3 | 1.00 |
| budget | 2 | 60 | – | 10.5 / 16.7 / 16.7 | 10.5 | 1.01 |
| budget | 4 | 120 | – | 10.5 / 14.3 / 15.6 | 10.5 | 1.00 |
| budget | 8 | 240 | – | 18.1 / 21.7 / 22.1 | 17.9 | 1.01 |
| budget | 12 | 360 | – | 20.7 / 41.9 / 45.3 | 20.5 | 1.10 |
| budget | 24 | 720 | – | 39.9 / 85.6 / 110.5 | 20.5 | 1.96 |
| two_blocks | 1 | 30 | cost 100.0 % | 1.0 / 1.5 / 1.5 | 1.0 | 1.00 |
| two_blocks | 2 | 60 | cost 100.0 % | 0.9 / 1.0 / 1.0 | 0.9 | 1.00 |
| two_blocks | 4 | 120 | cost 100.0 % | 0.9 / 1.0 / 1.0 | 0.9 | 1.00 |
| two_blocks | 8 | 240 | cost 100.0 % | 1.6 / 2.0 / 2.0 | 1.6 | 1.02 |
| two_blocks | 12 | 360 | cost 100.0 % | 2.0 / 4.0 / 5.7 | 1.8 | 1.18 |
| two_blocks | 24 | 720 | cost 100.0 % | 4.7 / 12.9 / 15.7 | 1.9 | 2.65 |
| bomb | 1 | 30 | too_costly 100.0 % | 0.0 / 9.1 / 9.1 | 0.0 | 1.01 |
| bomb | 2 | 60 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| bomb | 4 | 120 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| bomb | 8 | 240 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| bomb | 12 | 360 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| bomb | 24 | 720 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| join_bomb | 1 | 30 | too_costly 100.0 % | 0.0 / 0.7 / 0.7 | 0.0 | 1.00 |
| join_bomb | 2 | 60 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 1.02 |
| join_bomb | 4 | 120 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| join_bomb | 8 | 240 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| join_bomb | 12 | 360 | too_costly 100.0 % | 0.0 / 0.0 / 0.0 | 0.0 | 0.99 |
| join_bomb | 24 | 720 | too_costly 100.0 % | 0.0 / 0.0 / 0.1 | 0.0 | 0.99 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, bomb_size 3000, join_size 100, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 1.7 / 1.7 | 0.7 | 1.00 |
| light | 2 | 60 | – | 0.7 / 5.6 / 5.6 | 0.7 | 1.11 |
| light | 4 | 120 | – | 1.1 / 64.0 / 64.2 | 1.1 | 2.60 |
| budget | 1 | 30 | – | 9.1 / 48.8 / 48.8 | 9.1 | 1.14 |
| budget | 2 | 60 | – | 10.7 / 84.1 / 84.1 | 10.6 | 1.86 |
| budget | 4 | 120 | – | 93.4 / 192.7 / 196.4 | 19.8 | 3.93 |
| two_blocks | 1 | 30 | cost 100.0 % | 1.2 / 1.7 / 1.7 | 1.1 | 1.02 |
| two_blocks | 2 | 60 | cost 100.0 % | 1.3 / 32.7 / 32.7 | 1.3 | 1.31 |
| two_blocks | 4 | 120 | cost 100.0 % | 1.9 / 79.5 / 80.2 | 1.9 | 3.27 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 200, bomb_size 3000, join_size 100, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.3 / 55.6 / 55.6 | 1.3 | 2.41 |
| light | 2 | 60 | – | 0.8 / 57.5 / 57.5 | 0.8 | 2.15 |
| budget | 1 | 30 | – | 10.5 / 79.6 / 79.6 | 10.3 | 1.99 |
| budget | 2 | 60 | – | 83.5 / 190.4 / 190.4 | 10.9 | 3.83 |
| two_blocks | 1 | 30 | cost 100.0 % | 1.1 / 69.8 / 69.8 | 1.1 | 3.11 |
| two_blocks | 2 | 60 | cost 100.0 % | 1.1 / 63.5 / 63.5 | 1.1 | 1.91 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 146.2 | – | 141.7 / 11896.6 / 15403.5 | 60.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 123.5 / 11661.8 / 15213.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 50.7 | connection_error 0.0 % | 100572.8 / 152785.2 / 157454.9 | 6345.4 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 94666.2 / 153256.9 / 156658.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 8.6 / 29.6 / 91.3 | 3.1 |
| bomb | bomb | 1 | 20 | 1.1 | http_401 100.0 % | 18.0 / 74.8 / 74.8 | 50.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.3 / 19.5 / 67.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.2 / 45.1 / 57.3 | 5.0 |
| bomb | bomb | 3 | 60 | 3.0 | http_401 100.0 % | 19.1 / 47.3 / 47.3 | 22.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.3 / 23.4 / 40.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 24.9 | connection_error 0.1 % | 5818.4 / 28125.4 / 29765.0 | 4877.6 |
| budget | budget | 20 | 400 | 10.0 | – | 5321.5 / 29155.8 / 30501.7 | 4594.4 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5819.1 / 28892.3 / 31423.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.2 / 30.4 / 74.6 | 4.6 |
| join_bomb | join_bomb | 1 | 20 | 1.1 | http_401 100.0 % | 10.6 / 64.2 / 64.2 | 49.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5.5 / 19.7 / 62.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 49.9 | – | 8.9 / 29.2 / 44.2 | 3.8 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.0 / 18.9 / 41.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.8 / 30.2 / 43.9 | 4.0 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5.4 / 19.6 / 35.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.0 / 40.2 / 48.4 | 5.3 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | cost 100.0 % | 8.7 / 30.1 / 38.1 | 4.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5.5 / 25.8 / 37.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 200, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.1 / 66.7 / 111.3 | 5.7 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | cost 100.0 % | 9.6 / 43.3 / 51.0 | 5.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 5.7 / 36.7 / 64.1 ms.
