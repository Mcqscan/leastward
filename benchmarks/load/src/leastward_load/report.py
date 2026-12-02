"""Statistics and Markdown tables of the load tests.

Intention:
    Summarise the samples of a run into the figures the README publishes,
    and print them as Markdown tables, from a run just made or from the
    JSON files saved in `results/`, so the README's tables stay this
    module's output.

Implementation details:
    - `get_percentiles`: nearest-rank percentiles (50, 95, 99) and the
      maximum of a list of durations, in milliseconds; None for no sample.
    - a core result holds `rows`, one per case and thread count; a service
      result holds `clients`, one per client class, and `probe`; both hold
      `metadata` (`machine.get_metadata`). The kind is read from the keys.
    - outcomes are counted per name (`allowed`, `cost`, `too_costly`,
      `limit`, `refused`, `unknown_tool`, `http_<status>`,
      `jsonrpc_<code>`, `timeout`); the
      tables show the share of each outcome other than `allowed`.

Usage tips:
    uv run python -m leastward_load.report results/*.json
"""

import argparse
import json
import math
from pathlib import Path

PERCENTILE_LIST = [50, 95, 99]


def get_percentiles(duration_list):
    """Return p50, p95, p99 and max of durations in seconds, in milliseconds."""
    if not duration_list:
        return {"p50": None, "p95": None, "p99": None, "max": None}

    ordered_list = sorted(duration_list)
    stats_dict = {}
    for percentile in PERCENTILE_LIST:
        rank = max(1, math.ceil(percentile / 100 * len(ordered_list)))
        stats_dict[f"p{percentile}"] = ordered_list[rank - 1] * 1000
    stats_dict["max"] = ordered_list[-1] * 1000
    return stats_dict


def _format_ms(value):
    return "–" if value is None else f"{value:.1f}"


def _format_share(count, total):
    return "–" if not total else f"{100 * count / total:.1f} %"


def _format_refusals(outcome_dict, total):
    part_list = [f"{name} {_format_share(count, total)}"
                 for name, count in sorted(outcome_dict.items()) if name != "allowed"]
    return ", ".join(part_list) or "–"


def _format_settings(metadata_dict):
    settings_dict = metadata_dict["settings"]
    part_list = [f"{key} {value}" for key, value in settings_dict.items()
                 if key not in {"cases", "threads", "clients"} and value is not None]
    cpu_max = metadata_dict.get("cgroup_cpu_max")
    if cpu_max and not cpu_max.startswith("max"):
        part_list.append(f"cgroup cpu.max {cpu_max}")
    return ", ".join(part_list)


def format_core(result_dict):
    """Return the Markdown table of a core-level result."""
    metadata_dict = result_dict["metadata"]
    line_list = [
        (f"Core level, {metadata_dict['machine']} ({metadata_dict['cpu_model']}, "
         f"{metadata_dict['allowed_cpus']} CPUs), {_format_settings(metadata_dict)}:"),
        "",
        ("| Case | Threads | Calls | Refused | Wall p50 / p99 / max (ms) "
         "| CPU p50 (ms) | Wall / CPU |"),
        "|---|---|---|---|---|---|---|",
    ]
    for row in result_dict["rows"]:
        wall_dict = row["wall"]
        line_list.append(
            f"| {row['case']} | {row['threads']} | {row['calls']} "
            f"| {_format_refusals(row['outcomes'], row['calls'])} "
            f"| {_format_ms(wall_dict['p50'])} / {_format_ms(wall_dict['p99'])} / "
            f"{_format_ms(wall_dict['max'])} | {_format_ms(row['cpu']['p50'])} "
            f"| {row['wall_cpu_ratio']:.2f} |")
    return "\n".join(line_list)


def format_service(result_dict):
    """Return the Markdown table of a service-level result."""
    metadata_dict = result_dict["metadata"]
    probe_dict = result_dict["probe"]
    line_list = [
        (f"Service level, {metadata_dict['machine']} ({metadata_dict['cpu_model']}), "
         f"{_format_settings(metadata_dict)}:"),
        "",
        ("| Client | Case | Rate (/s) | Sent | Done (/s) | Refused "
         "| Latency p50 / p99 / max (ms) | Driver late p99 (ms) |"),
        "|---|---|---|---|---|---|---|---|",
    ]
    for client_dict in result_dict["clients"]:
        latency_dict = client_dict["latency"]
        sent = client_dict["sent"]
        outcome_dict = client_dict["outcomes"]
        line_list.append(
            f"| {client_dict['name']} | {client_dict['case']} | {client_dict['rate']:g} "
            f"| {sent} | {client_dict['throughput']:.1f} "
            f"| {_format_refusals(outcome_dict, sent)} "
            f"| {_format_ms(latency_dict['p50'])} / {_format_ms(latency_dict['p99'])} / "
            f"{_format_ms(latency_dict['max'])} | {_format_ms(client_dict['late']['p99'])} |")
    line_list += [
        "",
        (f"Event-loop probe: {probe_dict['count']} requests, latency p50 / p99 / max "
         f"{_format_ms(probe_dict['latency']['p50'])} / "
         f"{_format_ms(probe_dict['latency']['p99'])} / "
         f"{_format_ms(probe_dict['latency']['max'])} ms."),
    ]
    return "\n".join(line_list)


def format_result(result_dict):
    """Return the Markdown table of a core or service result."""
    return format_core(result_dict) if "rows" in result_dict else format_service(result_dict)


def main():
    parser = argparse.ArgumentParser(description="Print the tables of saved load results.")
    parser.add_argument("path_list", nargs="+", metavar="result.json")
    argument_namespace = parser.parse_args()

    for path in argument_namespace.path_list:
        print(format_result(json.loads(Path(path).read_text())))
        print()


if __name__ == "__main__":
    main()
