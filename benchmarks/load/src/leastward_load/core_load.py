"""Core-level load test: `decide_call` in parallel threads on a loaded host.

Intention:
    Measure, without network or event loop, how often the core refuses a
    call its token allows once the host is busy, and how far wall time
    drifts from CPU time: for each token case (`cases.py`) and thread
    count, run `decide_call` concurrently, optionally next to busy
    background processes, and report refusals for the time limit and
    latency percentiles.

Implementation details:
    - each case is built once and verified once (`Biscuit.from_base64`
      with the root key); threads share the verified token, as a server's
      requests would share the work, and call `decide_call` the way the
      gateway does (listing, then the call's authorization).
    - all threads of a run start together (`threading.Barrier`); each does
      `--calls` calls and records wall time (`perf_counter`), its own CPU
      time (`thread_time`, which includes the core's Rust code: it runs on
      the calling thread, without the GIL) and the denial cause (`None`
      allowed, `limit` the time limit, `cost` past the processing-time
      budget), or `too_costly` for a token the cost estimate rejects.
    - `--burners` busy processes run for the whole test (`machine.burners`);
      CPU quotas and pinning come from outside: `systemd-run --user
      --scope -p CPUQuota=...`, `taskset -c ...`, recorded in the metadata.
    - results: one JSON file (`--output`) with the metadata and one row per
      case and thread count, and the table (`report.format_core`) printed.

Usage tips:
    uv run python -m leastward_load.core_load --threads 1,6,12,24 --calls 50
    uv run python -m leastward_load.core_load --cases budget,two_blocks --burners 12
    systemd-run --user --scope -p CPUQuota=100% \\
        uv run python -m leastward_load.core_load --cases budget --threads 1,2,4
"""

import argparse
import json
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

from leastward.biscuit import Biscuit, KeyPair
from leastward.resource_server import resource_server as rs

from leastward_load import machine, report
from leastward_load.cases import (
    CASE_NAME_LIST,
    DEFAULT_BOMB_SIZE,
    DEFAULT_JOIN_SIZE,
    SCHEMA,
    SERVER_NAME,
    TOOL_NAME,
    build_case,
)

RESOURCE_URI = "http://127.0.0.1:8400/mail/mcp"


def run_threads(token, arguments_dict, thread_count, call_count, max_time):
    """Run `decide_call` in `thread_count` threads at once.

    Returns:
        list[tuple[float, float, str | None]]: Wall seconds, CPU seconds
        and denial cause of every call.
    """
    barrier = threading.Barrier(thread_count)

    def work():
        barrier.wait()
        sample_list = []
        for _ in range(call_count):
            wall_start = time.perf_counter()
            cpu_start = time.thread_time()
            try:
                cause = rs.decide_call(token, SERVER_NAME, TOOL_NAME, arguments_dict, SCHEMA,
                                       RESOURCE_URI, max_time).cause
            # a token the cost estimate refuses, before any check runs
            except rs.TokenError as error:
                cause = error.rejection_class
            sample_list.append((time.perf_counter() - wall_start,
                                time.thread_time() - cpu_start, cause))
        return sample_list

    with ThreadPoolExecutor(thread_count) as executor:
        future_list = [executor.submit(work) for _ in range(thread_count)]
        return [sample for future in future_list for sample in future.result()]


def summarise(case_name, thread_count, sample_list):
    """Return the row of one case and thread count."""
    wall_list = [wall for wall, _, _ in sample_list]
    cpu_list = [cpu for _, cpu, _ in sample_list]
    outcome_counter = Counter("allowed" if cause is None else cause
                              for _, _, cause in sample_list)
    return {
        "case": case_name,
        "threads": thread_count,
        "calls": len(sample_list),
        "outcomes": dict(outcome_counter),
        "wall": report.get_percentiles(wall_list),
        "cpu": report.get_percentiles(cpu_list),
        "wall_cpu_ratio": sum(wall_list) / max(sum(cpu_list), 1e-9),
    }


def run(case_name_list, thread_count_list, call_count, burner_count, max_time_ms, bomb_size,
        join_size=DEFAULT_JOIN_SIZE):
    """Run every case at every thread count; return the rows."""
    key_pair = KeyPair()
    max_time = timedelta(milliseconds=max_time_ms)
    row_list = []
    with machine.burners(burner_count):
        for case_name in case_name_list:
            case = build_case(case_name, key_pair, bomb_size=bomb_size, join_size=join_size)
            token = Biscuit.from_base64(case.token.to_base64(), key_pair.public_key)
            for thread_count in thread_count_list:
                sample_list = run_threads(token, case.arguments_dict, thread_count, call_count,
                                          max_time)
                row_list.append(summarise(case_name, thread_count, sample_list))

    return row_list


def _parse_int_list(text):
    return [int(item) for item in text.split(",")]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--cases", default=",".join(CASE_NAME_LIST),
                        help="comma-separated token cases")
    parser.add_argument("--threads", type=_parse_int_list, default=[1, 2, 4, 8, 12, 24],
                        help="comma-separated thread counts")
    parser.add_argument("--calls", type=int, default=50, help="calls per thread")
    parser.add_argument("--burners", type=int, default=0, help="busy background processes")
    parser.add_argument("--max-time-ms", type=int, default=200, help="authorizer time limit")
    parser.add_argument("--bomb-size", type=int, default=DEFAULT_BOMB_SIZE,
                        help="pattern matches in the check of the bomb case")
    parser.add_argument("--join-size", type=int, default=DEFAULT_JOIN_SIZE,
                        help="facts joined by the check of the join_bomb case")
    parser.add_argument("--machine", default="unnamed", help="name of the machine")
    parser.add_argument("--output", type=Path, help="JSON file to write")
    argument_namespace = parser.parse_args()

    case_name_list = argument_namespace.cases.split(",")
    settings_dict = {"cases": case_name_list, "threads": argument_namespace.threads,
                     "calls": argument_namespace.calls, "burners": argument_namespace.burners,
                     "max_time_ms": argument_namespace.max_time_ms,
                     "bomb_size": argument_namespace.bomb_size,
                     "join_size": argument_namespace.join_size}
    metadata_dict = machine.get_metadata(argument_namespace.machine, settings_dict)
    row_list = run(case_name_list, argument_namespace.threads, argument_namespace.calls,
                   argument_namespace.burners, argument_namespace.max_time_ms,
                   argument_namespace.bomb_size, argument_namespace.join_size)
    result_dict = {"metadata": metadata_dict, "rows": row_list}

    if argument_namespace.output is not None:
        argument_namespace.output.parent.mkdir(parents=True, exist_ok=True)
        argument_namespace.output.write_text(json.dumps(result_dict, indent=2) + "\n")
    print(report.format_core(result_dict))


if __name__ == "__main__":
    main()
