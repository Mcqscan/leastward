# AgentDiet load tests

How the authorizer behaves when many calls arrive at once: whether calls a token allows get refused on a busy host or under a CPU quota, and how much one token holder can cost the other clients of a gateway. The per-call costs, measured one call at a time on an idle host, are in [overhead](../overhead/README.md).

## What is measured

The authorizer stops each evaluation at a time limit (`AUTHORIZER_MAX_TIME`, 20 ms; the gateway's `authorizer_max_time_ms`), measured in wall time. The compiler bounds the estimated pattern cost of each block at about 10 ms (profile, section 5.6), so a token it writes stays below the limit on an idle host. Two levels:

- **Core level** (`agentdiet_load.core_load`): `decide_call` (the listing authorization, then the call's) in 1 to 24 threads at once, no network. Next to busy background processes (`--burners`), or inside a CPU quota (`systemd-run --user --scope -p CPUQuota=<n>%`, the CFS quota behind `docker --cpus` and Kubernetes `limits.cpu`). Per call: wall time, the thread's CPU time, and the decision.
- **Service level** (`agentdiet_load.service_load`): the reference gateway (`ad-gateway`) in front of a stub MCP server that answers at once, both local processes, the gateway pinned to one CPU and optionally under a quota. Client classes send `tools/call` at fixed rates on a fixed schedule (open loop: a request never waits for earlier answers, and latency runs from its scheduled time, so time queued behind a busy event loop counts). A probe requests the gateway's protected resource metadata every 10 ms: it needs no token, so its latency is the time a request waits for the event loop.

Token cases (`agentdiet_load.cases`), one tool `send(to, cc, bcc)` with email checks on the three arrays:

| Case | Token | Call |
|---|---|---|
| `light` | one email check per array | one address per array |
| `half` | arrays bounded at half the compiler's cost budget | arrays full |
| `budget` | arrays bounded at the cost budget | arrays full |
| `two_blocks` | `budget`, plus the same policy appended as an attenuation | arrays full |
| `bomb` | `light`, plus a hand-written block: one check of 3000 `"user@foo.com".matches(pattern)` | one address per array |
| `join_bomb` | `light`, plus a hand-written block: 100 facts `a(0)` to `a(99)` and `check if a($x), a($y), a($z), $x < 0` | one address per array |

Every case is sent in the compressed form and fits one 8 KB header line (`bomb`: 1.8 KB). Appending a block needs no key: any holder of a token can turn it into `two_blocks`, `bomb` or `join_bomb`.

Outcomes: `allowed`; `limit`, refused for the time limit ("the call is too large for the token's checks (time limit reached); send fewer items per call"); `unknown_tool`, the gateway's JSON-RPC error `Unknown tool: send` (`decide_call` reports a listing authorization stopped at the limit as a tool the token does not list); `jsonrpc_<code>`, `http_<status>`, `timeout`.

## How to run

```bash
cd benchmarks/load
uv sync
uv run pytest                                   # quick checks, about 5 s
scripts/run_all.sh laptop                       # the whole suite, about 9 min, results/laptop/
uv run python -m agentdiet_load.report results/laptop/*.json
```

Single runs:

```bash
uv run python -m agentdiet_load.core_load --cases budget,two_blocks --threads 1,4,12 --burners 12
systemd-run --user --scope -p CPUQuota=50% uv run python -m agentdiet_load.core_load --cases budget
taskset -c 1-5,7-11 uv run python -m agentdiet_load.service_load --gateway-cpus 0 \
    --client light:50 --client bomb:1 --cpu-quota 50 --duration 20
```

`--bomb-size` sets the matches in `bomb`'s check, `--join-size` the facts `join_bomb` joins, `--max-time-ms` the time limit. In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

From two runs of the suite on the development laptop, 2026-11-27 and 2026-11-30; ranges span both. The tables below are the second run's; the first run's are in the history of `results/laptop/`.

1. **The time limit does not bound a hand-written block.** biscuit-auth 6.0.0 reads the clock after each round of rule applications and between checks, never inside one check's join or one expression: a check runs to its end, then the authorization is refused, after the cost is paid. `bomb` costs 110–160 ms of CPU per call against a limit of 20 ms; with 20 000 matches, still within one header line (7 KB compressed), 650 ms. `join_bomb` (1.1 KB) costs 450–600 ms; a five-way join of 40 facts, in a 1 KB token, 82 s.
2. **One holder can stall the gateway.** The gateway authorizes on its single event loop. One `bomb` call per second raises the other clients' p99 latency from 26 ms to 310–320 ms; three per second, or one `join_bomb` call per second, take the gateway past saturation: the `light` clients' median latency goes from 10 ms to 10–16 s, and less than half of their calls are served.
3. **Compiled tokens are refused on a busy host.** With one busy process per logical CPU, a block at the cost budget is refused for the time limit on 43–70 % of calls from one thread and on 89–93 % from 8 threads; a block at half the budget on 32–72 % of the calls from 12 threads. Idle, refusals start at 12 threads for `budget` (3–17 %) and reach 66–70 % at 24.
4. **CPU quotas refuse them without any other load.** Inside a quota of 50 % of a CPU, a single thread gets `budget` refused on 37–40 % of calls; with two threads, 70–88 %. The quota pauses the process once it has spent its share of the 100 ms period, and a pause in the middle of an authorization counts against the limit. Containers with a CPU limit are the common deployment.
5. **Two compiled blocks reach the limit with no load.** Each block of `two_blocks` passes the compiler; together they take 14–21 ms alone, at the limit: on an idle host they are refused on up to 47 % of calls from a single thread, and on 37–54 % from 8 threads; next to busy processes, on every call. The compiler's budget is per block; nothing bounds the sum.
6. **The refusals mislead the agent.** A `limit` refusal tells the agent to send fewer items, when the call was within its token and the host was busy; an agent following it retries smaller calls that would have passed. A listing stopped at the limit reaches the agent as `Unknown tool`.
7. **The gateway's capacity**, pinned to one CPU with `light` tokens, is about 200 calls per second: one run served 200 per second with a median of 6 ms, the other saturated at about 105 per second; at 400 per second it saturates (and so does the driver). With realistic tokens under a 50 % quota (`light` at 50/s, `budget` at 20/s), the p99 latency reaches 0.35–1.6 s and 5–7 % of `budget` calls are refused.

`light` tokens are not refused in any run without a quota, and only on 0.2–1.7 % of calls under one: typical tokens authorize in about a millisecond. The problems are the tokens near the budget, and the holders who append blocks.

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; commit `6c29bcf`. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision"); the shares of refusals vary more near their thresholds.

Printed by `uv run python -m agentdiet_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000, join_size 100:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.6 / 0.8 / 0.8 | 0.6 | 1.00 |
| light | 2 | 60 | – | 0.6 / 0.7 / 0.7 | 0.6 | 1.00 |
| light | 4 | 120 | – | 0.6 / 0.8 / 0.9 | 0.6 | 1.00 |
| light | 8 | 240 | – | 0.9 / 1.0 / 1.0 | 0.9 | 1.01 |
| light | 12 | 360 | – | 1.0 / 2.0 / 2.4 | 0.9 | 1.09 |
| light | 24 | 720 | – | 1.8 / 6.3 / 8.1 | 0.9 | 2.40 |
| half | 1 | 30 | – | 4.7 / 8.0 / 8.0 | 4.7 | 1.00 |
| half | 2 | 60 | – | 4.8 / 6.2 / 6.2 | 4.8 | 1.00 |
| half | 4 | 120 | – | 5.3 / 10.1 / 10.7 | 5.3 | 1.00 |
| half | 8 | 240 | – | 5.9 / 9.5 / 10.4 | 5.9 | 1.01 |
| half | 12 | 360 | limit 0.6 % | 8.7 / 19.5 / 26.2 | 8.4 | 1.18 |
| half | 24 | 720 | limit 7.1 % | 18.0 / 47.8 / 68.4 | 8.3 | 2.43 |
| budget | 1 | 30 | – | 9.2 / 10.3 / 10.3 | 9.2 | 1.00 |
| budget | 2 | 60 | – | 9.3 / 16.1 / 16.1 | 9.3 | 1.00 |
| budget | 4 | 120 | – | 8.4 / 16.0 / 16.0 | 8.3 | 1.00 |
| budget | 8 | 240 | – | 10.2 / 16.7 / 17.0 | 10.2 | 1.00 |
| budget | 12 | 360 | limit 17.2 % | 16.7 / 34.4 / 36.1 | 16.4 | 1.16 |
| budget | 24 | 720 | limit 66.1 % | 28.3 / 63.3 / 101.6 | 15.0 | 2.12 |
| two_blocks | 1 | 30 | limit 46.7 % | 20.7 / 24.7 / 24.7 | 20.7 | 1.00 |
| two_blocks | 2 | 60 | limit 8.3 % | 16.0 / 24.2 / 24.2 | 15.9 | 1.01 |
| two_blocks | 4 | 120 | limit 0.8 % | 15.0 / 18.7 / 24.7 | 15.0 | 1.00 |
| two_blocks | 8 | 240 | limit 54.2 % | 21.4 / 26.5 / 26.7 | 21.4 | 1.00 |
| two_blocks | 12 | 360 | limit 100.0 % | 22.4 / 26.6 / 47.2 | 22.2 | 1.03 |
| two_blocks | 24 | 720 | limit 99.4 % | 30.3 / 55.1 / 68.0 | 16.5 | 1.99 |
| bomb | 1 | 30 | unknown_tool 100.0 % | 112.5 / 156.3 / 156.3 | 112.5 | 1.00 |
| bomb | 2 | 60 | unknown_tool 100.0 % | 120.9 / 135.6 / 135.6 | 120.9 | 1.00 |
| bomb | 4 | 120 | unknown_tool 100.0 % | 134.3 / 146.2 / 146.6 | 134.3 | 1.00 |
| bomb | 8 | 240 | unknown_tool 100.0 % | 143.1 / 261.9 / 262.4 | 143.1 | 1.00 |
| bomb | 12 | 360 | unknown_tool 100.0 % | 280.5 / 397.0 / 538.0 | 274.5 | 1.05 |
| bomb | 24 | 720 | unknown_tool 100.0 % | 569.0 / 1113.1 / 1264.3 | 283.9 | 2.02 |
| join_bomb | 1 | 30 | unknown_tool 100.0 % | 446.7 / 507.6 / 507.6 | 446.6 | 1.00 |
| join_bomb | 2 | 60 | unknown_tool 100.0 % | 521.9 / 594.3 / 594.3 | 521.9 | 1.00 |
| join_bomb | 4 | 120 | unknown_tool 100.0 % | 550.2 / 588.8 / 591.7 | 550.2 | 1.00 |
| join_bomb | 8 | 240 | unknown_tool 100.0 % | 611.0 / 1312.4 / 1313.8 | 610.9 | 1.00 |
| join_bomb | 12 | 360 | unknown_tool 100.0 % | 1405.6 / 1452.9 / 1537.6 | 1387.4 | 1.01 |
| join_bomb | 24 | 720 | unknown_tool 100.0 % | 2914.0 / 4318.7 / 4508.2 | 1446.0 | 1.99 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 20, bomb_size 3000, join_size 100:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 1.0 / 4.1 / 4.1 | 1.0 | 1.61 |
| light | 2 | 60 | – | 1.1 / 9.0 / 9.0 | 1.1 | 1.98 |
| light | 4 | 120 | – | 1.2 / 12.0 / 12.6 | 1.2 | 2.73 |
| light | 8 | 240 | – | 2.3 / 12.7 / 16.3 | 1.2 | 3.11 |
| light | 12 | 360 | – | 5.8 / 33.7 / 47.0 | 1.2 | 6.02 |
| light | 24 | 720 | – | 11.7 / 48.1 / 80.3 | 1.3 | 11.17 |
| half | 1 | 30 | – | 10.0 / 10.3 / 10.3 | 10.0 | 1.00 |
| half | 2 | 60 | limit 10.0 % | 13.5 / 24.5 / 24.5 | 10.0 | 1.49 |
| half | 4 | 120 | limit 1.7 % | 10.0 / 25.9 / 26.5 | 10.0 | 1.18 |
| half | 8 | 240 | limit 53.3 % | 22.7 / 38.7 / 41.8 | 10.6 | 2.25 |
| half | 12 | 360 | limit 72.2 % | 27.1 / 53.0 / 66.0 | 10.2 | 2.88 |
| half | 24 | 720 | limit 91.4 % | 34.3 / 89.3 / 121.1 | 8.0 | 4.26 |
| budget | 1 | 30 | limit 43.3 % | 19.8 / 29.3 / 29.3 | 19.0 | 1.36 |
| budget | 2 | 60 | limit 46.7 % | 19.9 / 29.3 / 29.3 | 19.0 | 1.34 |
| budget | 4 | 120 | limit 69.2 % | 25.2 / 29.9 / 30.7 | 13.5 | 1.57 |
| budget | 8 | 240 | limit 89.2 % | 28.1 / 45.4 / 47.4 | 13.9 | 1.95 |
| budget | 12 | 360 | limit 94.4 % | 29.7 / 49.4 / 54.0 | 14.3 | 2.20 |
| budget | 24 | 720 | limit 98.9 % | 40.1 / 87.9 / 101.0 | 13.3 | 3.76 |
| two_blocks | 1 | 30 | limit 100.0 % | 25.4 / 31.4 / 31.4 | 25.2 | 1.17 |
| two_blocks | 2 | 60 | limit 100.0 % | 25.7 / 30.8 / 30.8 | 25.2 | 1.18 |
| two_blocks | 4 | 120 | limit 100.0 % | 26.8 / 33.7 / 33.8 | 25.1 | 1.32 |
| two_blocks | 8 | 240 | limit 100.0 % | 28.3 / 44.2 / 44.2 | 14.9 | 1.62 |
| two_blocks | 12 | 360 | limit 100.0 % | 30.6 / 54.2 / 56.8 | 14.4 | 2.33 |
| two_blocks | 24 | 720 | limit 100.0 % | 41.9 / 77.6 / 116.1 | 14.5 | 3.37 |
| bomb | 1 | 30 | unknown_tool 100.0 % | 307.9 / 419.2 / 419.2 | 293.5 | 1.10 |
| bomb | 2 | 60 | unknown_tool 100.0 % | 330.9 / 471.3 / 471.3 | 293.3 | 1.16 |
| bomb | 4 | 120 | unknown_tool 100.0 % | 371.8 / 670.5 / 676.3 | 302.8 | 1.29 |
| bomb | 8 | 240 | unknown_tool 100.0 % | 481.2 / 899.4 / 968.1 | 317.2 | 1.64 |
| bomb | 12 | 360 | unknown_tool 100.0 % | 631.9 / 1320.7 / 1420.4 | 332.0 | 1.93 |
| bomb | 24 | 720 | unknown_tool 100.0 % | 1038.2 / 1949.6 / 2211.5 | 346.0 | 2.90 |
| join_bomb | 1 | 30 | unknown_tool 100.0 % | 1595.0 / 2076.0 / 2076.0 | 1346.5 | 1.21 |
| join_bomb | 2 | 60 | unknown_tool 100.0 % | 1631.6 / 2363.7 / 2363.7 | 1381.4 | 1.22 |
| join_bomb | 4 | 120 | unknown_tool 100.0 % | 1780.7 / 2608.3 / 2711.3 | 1430.2 | 1.27 |
| join_bomb | 8 | 240 | unknown_tool 100.0 % | 2505.9 / 4046.2 / 4511.5 | 1513.6 | 1.67 |
| join_bomb | 12 | 360 | unknown_tool 100.0 % | 3130.2 / 5341.0 / 5752.6 | 1563.1 | 2.03 |
| join_bomb | 24 | 720 | unknown_tool 100.0 % | 4793.2 / 6972.5 / 7815.4 | 1543.3 | 2.92 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000, join_size 100, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.6 / 0.8 / 0.8 | 0.6 | 1.00 |
| light | 2 | 60 | – | 0.6 / 0.8 / 0.8 | 0.6 | 1.00 |
| light | 4 | 120 | – | 2.1 / 77.7 / 78.0 | 2.1 | 3.15 |
| budget | 1 | 30 | limit 6.7 % | 8.7 / 36.5 / 36.5 | 8.7 | 1.11 |
| budget | 2 | 60 | limit 23.3 % | 11.4 / 69.9 / 69.9 | 10.2 | 1.89 |
| budget | 4 | 120 | limit 91.7 % | 99.2 / 176.8 / 177.1 | 24.8 | 3.87 |
| two_blocks | 1 | 30 | limit 13.3 % | 17.7 / 24.4 / 24.4 | 17.6 | 1.01 |
| two_blocks | 2 | 60 | limit 80.0 % | 26.0 / 76.1 / 76.1 | 22.0 | 1.86 |
| two_blocks | 4 | 120 | limit 99.2 % | 101.1 / 173.7 / 179.5 | 26.6 | 3.91 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000, join_size 100, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 1.0 / 1.0 | 0.7 | 1.00 |
| light | 2 | 60 | limit 1.7 % | 2.4 / 78.0 / 78.0 | 2.4 | 2.20 |
| budget | 1 | 30 | limit 40.0 % | 20.6 / 63.3 / 63.3 | 15.0 | 1.97 |
| budget | 2 | 60 | limit 88.3 % | 98.9 / 110.7 / 110.7 | 25.7 | 3.91 |
| two_blocks | 1 | 30 | limit 96.7 % | 26.9 / 76.6 / 76.6 | 24.8 | 1.98 |
| two_blocks | 2 | 60 | limit 93.3 %, unknown_tool 1.7 % | 99.8 / 109.2 / 109.2 | 26.2 | 3.94 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.3 / 25.9 / 71.9 | 3.6 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.7 / 16.4 / 62.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 106.3 | – | 1819.1 / 25531.9 / 28419.7 | 207.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 2001.2 / 25923.8 / 29659.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 59.4 | connection_error 0.0 % | 83214.0 / 129685.4 / 134133.7 | 1926.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 76551.1 / 129741.1 / 133690.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.9 / 317.4 / 365.6 | 7.3 |
| bomb | bomb | 1 | 20 | 1.0 | unknown_tool 100.0 % | 271.7 / 313.4 / 313.4 | 4.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 8.2 / 270.7 / 308.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 20.5 | connection_error 0.1 %, jsonrpc_-32000 0.1 % | 10652.5 / 39809.0 / 44770.1 | 4698.8 |
| bomb | bomb | 3 | 60 | 1.2 | connection_error 3.3 %, unknown_tool 96.7 % | 9456.2 / 40693.3 / 40693.3 | 5229.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 17009.3 / 38054.1 / 45319.1 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 20.4 | – | 16016.1 / 39287.6 / 46815.7 | 7055.0 |
| join_bomb | join_bomb | 1 | 20 | 0.4 | unknown_tool 100.0 % | 13433.5 / 36562.8 / 36562.8 | 7026.9 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 13168.9 / 40126.6 / 45593.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 14.1 / 53.3 / 91.9 | 3.3 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | limit 13.5 % | 30.7 / 46.6 / 63.4 | 3.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 8.0 / 43.0 / 54.8 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.8 / 22.9 / 37.8 | 3.0 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.2 / 15.9 / 33.0 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | limit 0.3 % | 13.8 / 366.5 / 657.0 | 5.3 |
| budget | budget | 20 | 400 | 20.0 | limit 6.8 % | 24.8 / 354.7 / 472.4 | 5.0 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 8.5 / 126.7 / 252.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, join_size 100, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 19.7 | connection_error 0.1 %, limit 0.6 %, unknown_tool 0.1 % | 8373.7 / 41098.9 / 44117.6 | 2487.4 |
| two_blocks | two_blocks | 20 | 400 | 7.9 | limit 25.8 % | 11469.3 / 39067.5 / 42787.5 | 2757.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 13669.4 / 41632.5 / 44050.3 ms.
