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

Every case is sent in the compressed form and fits one 8 KB header line (`bomb`: 1.8 KB). Appending a block needs no key: any holder of a token can turn it into `two_blocks` or `bomb`.

Outcomes: `allowed`; `limit`, refused for the time limit ("the call is too large for the token's checks (time limit reached); send fewer items per call"); `unknown_tool`, the gateway's JSON-RPC error `Unknown tool: send` (`decide_call` reports a listing authorization stopped at the limit as a tool the token does not list); `jsonrpc_<code>`, `http_<status>`, `timeout`.

## How to run

```bash
cd benchmarks/load
uv sync
uv run pytest                                   # quick checks, about 5 s
scripts/run_all.sh laptop                       # the whole suite, about 6 min, results/laptop/
uv run python -m agentdiet_load.report results/laptop/*.json
```

Single runs:

```bash
uv run python -m agentdiet_load.core_load --cases budget,two_blocks --threads 1,4,12 --burners 12
systemd-run --user --scope -p CPUQuota=50% uv run python -m agentdiet_load.core_load --cases budget
taskset -c 1-5,7-11 uv run python -m agentdiet_load.service_load --gateway-cpus 0 \
    --client light:50 --client bomb:1 --cpu-quota 50 --duration 20
```

`--bomb-size` sets the matches in `bomb`'s check, `--max-time-ms` the time limit. In service runs, keep the driver off the gateway's CPU and its hyper-thread sibling, and check the driver's own lateness (`Driver late p99`): when it is not small next to the latencies, the driver was the bottleneck and the run says nothing about the gateway.

## Findings

1. **The time limit does not bound a hand-written check.** biscuit-auth 6.0.0 reads the clock between evaluation steps, never inside one expression: a check runs to its end, then the authorization is refused. `bomb` costs 110–160 ms of CPU per call against a limit of 20 ms; with 20 000 matches, still within one header line (7 KB compressed), 650 ms. The call is refused, after the cost is paid.
2. **One holder can stall the gateway.** The gateway authorizes on its single event loop. One `bomb` call per second raises the other clients' p99 latency from 26 ms to 312 ms; three per second take the gateway past saturation: the `light` clients' median latency goes from 10 ms to 10 s, and their throughput halves.
3. **Compiled tokens are refused on a busy host.** With one busy process per logical CPU, a block at the cost budget is refused for the time limit on 37–70 % of calls from one thread and on 93–99 % from 8 threads; a block at half the budget on a third of the calls from 12 threads. Idle, refusals start at 12 threads for `budget` (3 %) and reach 70 % at 24.
4. **CPU quotas refuse them without any other load.** Inside a quota of 50 % of a CPU, a single thread gets `budget` refused on 37 % of calls; with two threads, 70 %. The quota pauses the process once it has spent its share of the 100 ms period, and a pause in the middle of an authorization counts against the limit. Containers with a CPU limit are the common deployment.
5. **Two compiled blocks reach the limit with no load.** Each block of `two_blocks` passes the compiler; together they take 14–20 ms alone and are refused on 37 % of calls from 8 threads on an idle host, 100 % next to busy processes. The compiler's budget is per block; nothing bounds the sum.
6. **The refusals mislead the agent.** A `limit` refusal tells the agent to send fewer items, when the call was within its token and the host was busy; an agent following it retries smaller calls that would have passed. A listing stopped at the limit reaches the agent as `Unknown tool`.
7. **The gateway's capacity**, pinned to one CPU with `light` tokens: 200 calls per second served with a median of 6 ms; at 400 per second it saturates (and so does the driver). With realistic tokens under a 50 % quota (`light` at 50/s, `budget` at 20/s), the p99 latency reaches 1.6 s and 5 % of `budget` calls are refused.

`light` tokens are not refused in any run without a quota, and only on 0.2–1.7 % of calls under one: typical tokens authorize in about a millisecond. The problems are the tokens near the budget, and the holders who append blocks.

## Results

Development laptop: Intel Core i7-10750H (6 cores, 12 threads), 16 GB, Ubuntu 24.04, Python 3.11, `powersave` governor with turbo; the commit `cd877db` with the run script and the report's quota display not yet committed. Frequency scaling makes single timings vary by about 20 % between runs (see [overhead](../overhead/README.md), "Precision"); the shares of refusals vary more near their thresholds.

Printed by `uv run python -m agentdiet_load.report` from `results/laptop/`, in the order of `scripts/run_all.sh`:

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 0.8 / 0.8 | 0.7 | 1.00 |
| light | 2 | 60 | – | 0.7 / 1.0 / 1.0 | 0.7 | 1.00 |
| light | 4 | 120 | – | 0.8 / 1.1 / 1.2 | 0.8 | 1.01 |
| light | 8 | 240 | – | 0.6 / 1.0 / 1.1 | 0.6 | 1.01 |
| light | 12 | 360 | – | 1.0 / 1.5 / 2.1 | 0.9 | 1.08 |
| light | 24 | 720 | – | 1.8 / 6.7 / 7.8 | 0.9 | 2.42 |
| half | 1 | 30 | – | 4.6 / 5.1 / 5.1 | 4.6 | 1.00 |
| half | 2 | 60 | – | 4.6 / 5.1 / 5.1 | 4.6 | 1.00 |
| half | 4 | 120 | – | 4.6 / 5.1 / 5.4 | 4.6 | 1.00 |
| half | 8 | 240 | – | 4.8 / 8.4 / 8.6 | 4.8 | 1.00 |
| half | 12 | 360 | – | 8.0 / 17.2 / 18.2 | 8.0 | 1.12 |
| half | 24 | 720 | limit 0.3 % | 16.0 / 41.9 / 56.6 | 7.8 | 2.31 |
| budget | 1 | 30 | – | 7.6 / 8.3 / 8.3 | 7.6 | 1.00 |
| budget | 2 | 60 | – | 7.5 / 8.3 / 8.3 | 7.4 | 1.00 |
| budget | 4 | 120 | – | 8.1 / 9.8 / 9.9 | 8.0 | 1.00 |
| budget | 8 | 240 | – | 9.4 / 15.5 / 15.6 | 9.4 | 1.00 |
| budget | 12 | 360 | limit 3.1 % | 16.0 / 28.9 / 35.0 | 15.9 | 1.05 |
| budget | 24 | 720 | limit 70.1 % | 28.4 / 61.7 / 70.9 | 13.9 | 2.17 |
| two_blocks | 1 | 30 | – | 14.3 / 14.9 / 14.9 | 14.3 | 1.00 |
| two_blocks | 2 | 60 | – | 14.7 / 15.7 / 15.7 | 14.7 | 1.00 |
| two_blocks | 4 | 120 | – | 16.0 / 17.3 / 17.8 | 16.0 | 1.00 |
| two_blocks | 8 | 240 | limit 36.7 % | 17.2 / 25.6 / 25.7 | 17.2 | 1.00 |
| two_blocks | 12 | 360 | limit 98.6 % | 22.4 / 29.7 / 31.1 | 21.6 | 1.04 |
| two_blocks | 24 | 720 | limit 99.4 % | 30.8 / 57.0 / 72.4 | 12.9 | 2.12 |
| bomb | 1 | 30 | unknown_tool 100.0 % | 112.8 / 163.6 / 163.6 | 112.8 | 1.00 |
| bomb | 2 | 60 | unknown_tool 100.0 % | 119.1 / 123.9 / 123.9 | 119.1 | 1.00 |
| bomb | 4 | 120 | unknown_tool 100.0 % | 128.4 / 148.0 / 149.5 | 128.4 | 1.00 |
| bomb | 8 | 240 | unknown_tool 100.0 % | 136.0 / 252.3 / 252.4 | 136.0 | 1.00 |
| bomb | 12 | 360 | unknown_tool 100.0 % | 264.4 / 344.5 / 388.8 | 261.7 | 1.02 |
| bomb | 24 | 720 | unknown_tool 100.0 % | 559.2 / 805.5 / 820.1 | 267.7 | 1.97 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 12, max_time_ms 20, bomb_size 3000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.9 / 4.9 / 4.9 | 0.9 | 1.73 |
| light | 2 | 60 | – | 0.9 / 8.1 / 8.1 | 0.9 | 1.81 |
| light | 4 | 120 | – | 1.0 / 12.5 / 12.5 | 1.0 | 2.80 |
| light | 8 | 240 | – | 2.7 / 16.7 / 20.9 | 1.0 | 4.55 |
| light | 12 | 360 | – | 4.7 / 24.2 / 25.3 | 1.0 | 6.29 |
| light | 24 | 720 | – | 9.7 / 67.9 / 95.4 | 1.0 | 13.49 |
| half | 1 | 30 | – | 8.4 / 19.5 / 19.5 | 8.3 | 1.37 |
| half | 2 | 60 | – | 8.4 / 20.1 / 20.1 | 8.3 | 1.22 |
| half | 4 | 120 | limit 0.8 % | 16.7 / 24.3 / 34.7 | 8.4 | 1.86 |
| half | 8 | 240 | limit 1.7 % | 17.5 / 26.4 / 29.1 | 8.5 | 1.94 |
| half | 12 | 360 | limit 32.5 % | 21.1 / 44.8 / 48.1 | 8.8 | 2.61 |
| half | 24 | 720 | limit 57.1 % | 32.0 / 88.7 / 115.4 | 8.7 | 4.27 |
| budget | 1 | 30 | limit 70.0 % | 23.2 / 33.1 / 33.1 | 15.8 | 1.65 |
| budget | 2 | 60 | limit 36.7 % | 16.0 / 32.2 / 32.2 | 15.9 | 1.33 |
| budget | 4 | 120 | limit 46.7 % | 19.3 / 34.4 / 35.5 | 16.0 | 1.43 |
| budget | 8 | 240 | limit 93.3 % | 24.0 / 35.4 / 36.0 | 12.0 | 1.92 |
| budget | 12 | 360 | limit 98.9 % | 27.8 / 41.6 / 46.0 | 12.0 | 2.24 |
| budget | 24 | 720 | limit 98.6 % | 37.6 / 81.4 / 104.7 | 11.6 | 3.84 |
| two_blocks | 1 | 30 | limit 100.0 % | 26.1 / 28.1 / 28.1 | 26.1 | 1.01 |
| two_blocks | 2 | 60 | limit 100.0 % | 26.1 / 36.5 / 36.5 | 25.9 | 1.21 |
| two_blocks | 4 | 120 | limit 100.0 % | 24.8 / 36.3 / 36.7 | 12.8 | 1.88 |
| two_blocks | 8 | 240 | limit 100.0 % | 25.0 / 37.9 / 38.6 | 12.6 | 1.90 |
| two_blocks | 12 | 360 | limit 100.0 % | 30.9 / 53.7 / 61.2 | 12.3 | 2.41 |
| two_blocks | 24 | 720 | limit 100.0 % | 39.9 / 90.8 / 158.0 | 12.2 | 3.68 |
| bomb | 1 | 30 | unknown_tool 100.0 % | 255.5 / 468.8 / 468.8 | 247.0 | 1.14 |
| bomb | 2 | 60 | unknown_tool 100.0 % | 278.6 / 415.8 / 415.8 | 247.9 | 1.16 |
| bomb | 4 | 120 | unknown_tool 100.0 % | 318.1 / 526.2 / 551.5 | 256.8 | 1.28 |
| bomb | 8 | 240 | unknown_tool 100.0 % | 405.0 / 670.3 / 685.5 | 265.0 | 1.58 |
| bomb | 12 | 360 | unknown_tool 100.0 % | 559.5 / 753.3 / 784.5 | 272.1 | 1.87 |
| bomb | 24 | 720 | unknown_tool 100.0 % | 877.1 / 1177.5 / 1222.6 | 284.4 | 2.79 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000, cgroup cpu.max 100000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.5 / 0.6 / 0.6 | 0.5 | 1.00 |
| light | 2 | 60 | – | 0.5 / 0.6 / 0.6 | 0.5 | 1.00 |
| light | 4 | 120 | – | 1.8 / 75.4 / 77.3 | 1.8 | 2.92 |
| budget | 1 | 30 | limit 6.7 % | 7.7 / 49.5 / 49.5 | 7.7 | 1.14 |
| budget | 2 | 60 | limit 21.7 % | 13.9 / 62.7 / 62.7 | 10.3 | 1.82 |
| budget | 4 | 120 | limit 95.8 %, unknown_tool 0.8 % | 99.5 / 174.8 / 175.1 | 25.5 | 3.87 |
| two_blocks | 1 | 30 | – | 15.5 / 20.7 / 20.7 | 15.5 | 1.00 |
| two_blocks | 2 | 60 | limit 81.7 % | 26.3 / 81.4 / 81.4 | 21.9 | 1.81 |
| two_blocks | 4 | 120 | limit 100.0 % | 100.0 / 175.5 / 176.4 | 26.6 | 3.90 |

Core level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz, 12 CPUs), calls 30, burners 0, max_time_ms 20, bomb_size 3000, cgroup cpu.max 50000 100000:

| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) | CPU p50 (ms) | Wall / CPU |
|---|---|---|---|---|---|---|
| light | 1 | 30 | – | 0.7 / 0.9 / 0.9 | 0.7 | 1.00 |
| light | 2 | 60 | limit 1.7 % | 2.4 / 79.0 / 79.0 | 2.4 | 2.87 |
| budget | 1 | 30 | limit 36.7 % | 19.7 / 71.5 / 71.5 | 15.8 | 1.73 |
| budget | 2 | 60 | limit 70.0 % | 86.4 / 103.2 / 103.2 | 14.2 | 3.99 |
| two_blocks | 1 | 30 | limit 90.0 % | 26.8 / 81.6 / 81.6 | 24.5 | 1.95 |
| two_blocks | 2 | 60 | limit 96.7 % | 100.9 / 107.2 / 107.2 | 26.5 | 3.92 |

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.4 / 25.6 / 71.6 | 3.5 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.5 / 16.6 / 62.6 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 200 | 4000 | 199.9 | – | 5.6 / 24.2 / 73.5 | 2.0 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 3.8 / 11.0 / 41.2 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 400 | 8000 | 60.8 | – | 77617.3 / 126741.1 / 131205.3 | 1611.2 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 74701.2 / 125530.2 / 129719.0 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 10.9 / 312.2 / 346.4 | 8.3 |
| bomb | bomb | 1 | 20 | 1.0 | unknown_tool 100.0 % | 273.6 / 323.3 / 323.3 | 10.4 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 8.2 / 267.8 / 291.4 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 28.0 | jsonrpc_-32000 0.1 % | 9966.3 / 23905.5 / 29035.1 | 3672.0 |
| bomb | bomb | 3 | 60 | 1.7 | unknown_tool 100.0 % | 6640.7 / 27649.9 / 27649.9 | 4986.0 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 6461.6 / 23754.8 / 28714.3 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, gateway_cpus 0:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 13.5 / 48.4 / 92.2 | 2.8 |
| two_blocks | two_blocks | 20 | 400 | 20.0 | limit 7.5 % | 30.6 / 44.3 / 64.4 | 3.3 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 7.8 / 39.0 / 55.7 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 50.0 | – | 9.9 / 23.4 / 71.4 | 3.7 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 4.5 / 16.7 / 65.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 47.2 | limit 0.2 % | 23.3 / 1602.6 / 2664.4 | 53.1 |
| budget | budget | 20 | 400 | 19.0 | limit 5.2 % | 28.5 / 1536.4 / 2359.5 | 60.4 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 16.3 / 1642.7 / 2520.9 ms.

Service level, laptop (Intel(R) Core(TM) i7-10750H CPU @ 2.60GHz), duration 20.0, max_time_ms 20, bomb_size 3000, cpu_quota 50, gateway_cpus 0, gateway_cpu_max 50000 100000:

| Client | Case | Rate (/s) | Sent | Done (/s) | Refused | Latency p50 / p99 / max (ms) | Driver late p99 (ms) |
|---|---|---|---|---|---|---|---|
| light | light | 50 | 1000 | 22.3 | limit 0.7 % | 10274.0 / 35509.4 / 37484.3 | 2360.3 |
| two_blocks | two_blocks | 20 | 400 | 8.9 | limit 26.0 %, unknown_tool 0.2 % | 8743.9 / 34550.2 / 37383.0 | 2806.1 |

Event-loop probe: 2000 requests, latency p50 / p99 / max 11269.2 / 35230.2 / 37761.2 ms.
