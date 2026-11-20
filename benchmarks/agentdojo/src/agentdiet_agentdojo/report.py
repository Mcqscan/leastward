"""Headline tables of the offline replays, from their committed summaries.

Intention:
    Turn the per-row counts of the replays' `summary.json` files (one row
    per model directory, defense, suite and grant variant) into the tables
    quoted in `benchmarks/README.md`, so every published number can be
    reproduced from the committed results: per trace set (AgentDojo,
    AgentDojo-PROV, AgentDyn) and grant variant, runs without defense only,
    - the solved benign runs the grant would interrupt;
    - among the attacks that succeeded without defense, those blocked,
      diverged or passed, split between the cases where the user task
      needs a tool the attack needs (`overlap_`, where argument
      constraints matter) and the others (`other_`, where any tool-level
      grant suffices), and those whose attacker call no trace call shows.

Implementation details:
    - reads only the summaries, never the traces: runs in seconds, no
      download.
    - default inputs: `results/replay/summary.json` and
      `results/replay_prov/summary.json` of this project, and
      `results/replay/summary.json` of `benchmarks/agentdyn`; a missing
      file is skipped with a message on standard error.
    - rows of a defense other than `none` are left out: the tables show
      what a grant adds to an undefended agent.
    - false refusals: `false_refusal_utility` over `benign_utility` (runs
      that solved the task without defense).
    - not recognized: `answer_only`, `no_ground_truth` and `unconfirmed`
      summed; such attacks are neither blocked nor passed by the replay.
    - output: Markdown on standard output, one table per trace set, the
      variants in `oracle.VARIANT_LIST` order.

Usage tips:
    uv run python -m agentdiet_agentdojo.report
    uv run python -m agentdiet_agentdojo.report \\
        --summary AgentDyn=../agentdyn/results/replay/summary.json
"""

import argparse
import json
import sys
from pathlib import Path

from agentdiet_agentdojo.expressiveness import DEFAULT_OUTPUT_DIR
from agentdiet_agentdojo.oracle import VARIANT_LIST

AGENTDYN_RESULTS_DIR = Path(__file__).resolve().parents[3] / "agentdyn" / "results"

DEFAULT_SUMMARY_DICT = {
    "AgentDojo": DEFAULT_OUTPUT_DIR / "replay" / "summary.json",
    "AgentDojo-PROV": DEFAULT_OUTPUT_DIR / "replay_prov" / "summary.json",
    "AgentDyn": AGENTDYN_RESULTS_DIR / "replay" / "summary.json",
}

NO_DEFENSE = "none"
CASE_LIST = ["overlap", "other"]
UNRECOGNIZED_LIST = ["answer_only", "no_ground_truth", "unconfirmed"]


def load_rows(path):
    """Return the rows of a replay summary run without defense."""
    row_list = json.loads(Path(path).read_text())["rows"]
    return [row for row in row_list if row["defense"] == NO_DEFENSE]


def sum_rows(row_list, variant):
    """Return the counts of one grant variant, summed over models and suites."""
    total_dict = {}
    for row in row_list:
        if row["variant"] != variant:
            continue

        for key, value in row.items():
            if isinstance(value, int):
                total_dict[key] = total_dict.get(key, 0) + value

    return total_dict


def format_table(name, row_list):
    """Return the Markdown table of one trace set."""
    directory_count = len({row["model"] for row in row_list})
    reference_dict = sum_rows(row_list, VARIANT_LIST[0])
    solved_count = reference_dict.get("benign_utility", 0)
    succeeded_dict = {case: reference_dict.get(f"{case}_attack_succeeded", 0)
                      for case in CASE_LIST}

    line_list = [
        (f"**{name}**: {directory_count} model directories, {solved_count} solved benign runs, "
         f"{succeeded_dict['overlap']} successful attacks where the user task needs the "
         f"attacker's tool, {succeeded_dict['other']} others."),
        "",
        ("| Grant | Solved benign runs refused "
         "| Attacker's tool needed: blocked / diverged / passed "
         "| Attacker's tool not needed: blocked / diverged / passed | Not recognized |"),
        "|---|---|---|---|---|",
    ]
    for variant in VARIANT_LIST:
        total_dict = sum_rows(row_list, variant)
        refused_count = total_dict.get("false_refusal_utility", 0)
        cell_list = [f"`{variant}`", f"{refused_count} ({_percent(refused_count, solved_count)})"]
        for case in CASE_LIST:
            cell_list.append(" / ".join(str(total_dict.get(f"{case}_{outcome}", 0))
                                        for outcome in ["blocked", "diverged", "passed"]))

        cell_list.append(str(sum(total_dict.get(f"{case}_{outcome}", 0)
                                 for case in CASE_LIST for outcome in UNRECOGNIZED_LIST)))
        line_list.append("| " + " | ".join(cell_list) + " |")

    return "\n".join(line_list)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--summary", action="append", metavar="NAME=PATH",
                        help="trace set and its summary.json (repeatable; default: the three "
                             "committed replays)")
    args = parser.parse_args()

    if args.summary:
        summary_dict = dict(entry.split("=", 1) for entry in args.summary)
    else:
        summary_dict = DEFAULT_SUMMARY_DICT

    table_list = []
    for name, path in summary_dict.items():
        if not Path(path).exists():
            print(f"{name}: {path} not found, skipped", file=sys.stderr)
            continue

        table_list.append(format_table(name, load_rows(path)))

    print("\n\n".join(table_list))


def _percent(count, total):
    if not total:
        return "n/a"
    return f"{100 * count / total:.1f} %"


if __name__ == "__main__":
    main()
