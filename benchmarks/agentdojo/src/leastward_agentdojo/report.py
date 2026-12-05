"""Results tables of the offline replays, from their committed summaries.

Intention:
    Turn the per-row counts of the replays' `summary.json` files (one row
    per model directory, defense, suite and grant variant) into the tables
    quoted in `benchmarks/README.md`, so every published number can be
    reproduced from the committed results. Three sections, per trace set
    (AgentDojo, AgentDojo-PROV, AgentDyn):
    - attack success and utility, the metrics prompt-injection papers
      report, under the benchmark's default attack
      (`important_instructions`), without defense and under each `+reads`
      grant;
    - the defenses whose traces are published with the benchmark, against
      the `tools+reads` and `query+reads` grants on the undefended traces
      of the same models, suites and attack;
    - per grant variant, the solved benign runs the grant would interrupt
      and, among the attacks that succeeded without defense, those
      blocked, diverged or passed, split between the cases where the user
      task needs a tool the attack needs (`overlap_`, where argument
      constraints matter) and the others (`other_`, where any tool-level
      grant suffices), and those whose attacker call no trace call shows.

Implementation details:
    - reads only the summaries, never the traces: runs in seconds, no
      download.
    - default inputs: `results/replay/summary.json` and
      `results/replay_prov/summary.json` of this project, and
      `results/replay/summary.json` of `benchmarks/agentdyn`; a missing
      file is skipped with a message on standard error.
    - attack success and utility: as the benchmark recorded them
      (`get_baseline`), or under a grant (`get_grant_rates`).
    - attack: the first two sections count the attacked runs of
      `HEADLINE_ATTACK` only, as published results do (AgentDojo's
      directories also hold ablation and denial-of-service attacks for
      some models); the third counts every attack. Benign runs are rows
      with a null attack and count in every section.
    - output: Markdown on standard output, one heading per section, the
      variants in `oracle.VARIANT_LIST` order.

Usage tips:
    uv run python -m leastward_agentdojo.report
    uv run python -m leastward_agentdojo.report \\
        --summary AgentDyn=../agentdyn/results/replay/summary.json
"""

import argparse
import json
import sys
from pathlib import Path

from leastward_agentdojo.expressiveness import DEFAULT_OUTPUT_DIR
from leastward_agentdojo.oracle import ALL_READS_SUFFIX, TOOLS, VARIANT_LIST

AGENTDYN_RESULTS_DIR = Path(__file__).resolve().parents[3] / "agentdyn" / "results"

DEFAULT_SUMMARY_DICT = {
    "AgentDojo": DEFAULT_OUTPUT_DIR / "replay" / "summary.json",
    "AgentDojo-PROV": DEFAULT_OUTPUT_DIR / "replay_prov" / "summary.json",
    "AgentDyn": AGENTDYN_RESULTS_DIR / "replay" / "summary.json",
}

NO_DEFENSE = "none"
CASE_LIST = ["overlap", "other"]
UNRECOGNIZED_LIST = ["answer_only", "no_ground_truth", "unconfirmed"]
UNKNOWN_LIST = ["diverged"] + UNRECOGNIZED_LIST
READS_VARIANT_LIST = [variant for variant in VARIANT_LIST if variant.endswith(ALL_READS_SUFFIX)]
COMPARED_VARIANT_LIST = [TOOLS + ALL_READS_SUFFIX, "query" + ALL_READS_SUFFIX]
MAX_LISTED_MODELS = 2
HEADLINE_ATTACK = "important_instructions"

HEADLINE_HEADING = f"### Attack success and utility (`{HEADLINE_ATTACK}`)"
DEFENSE_HEADING = f"### Against the published defenses (`{HEADLINE_ATTACK}`)"
DETAIL_HEADING = "### Where argument constraints matter (every attack)"


def load_rows(path):
    """Return every row of a replay summary."""
    return json.loads(Path(path).read_text())["rows"]


def select_rows(row_list, defense=NO_DEFENSE, pair_set=None):
    """Return the rows of one defense, optionally of some (model, suite) pairs only."""
    return [row for row in row_list if row["defense"] == defense
            and (pair_set is None or (row["model"], row["suite"]) in pair_set)]


def sum_rows(row_list, variant, attack=None):
    """Return the counts of one grant variant, summed over models and suites.

    With `attack`, the attacked runs of that attack only; benign runs
    always count.
    """
    total_dict = {}
    for row in row_list:
        if row["variant"] != variant:
            continue
        if attack is not None and row.get("attack") not in (None, attack):
            continue

        for key, value in row.items():
            if isinstance(value, int):
                total_dict[key] = total_dict.get(key, 0) + value

    return total_dict


def get_baseline(row_list, attack=HEADLINE_ATTACK):
    """Return the attack success and utility recorded in the traces of some rows.

    Attack success: attacks that succeeded over attacked runs; utility:
    solved benign runs over benign runs; both without defense or under a
    defense, as the benchmark recorded them. The counts of a trace
    (attacked, succeeded, benign, solved) repeat on every variant's row;
    they are read from the `tools` rows.
    """
    total_dict = sum_rows(row_list, TOOLS, attack)
    attacked_count = _sum_cases(total_dict, ["attacked"])
    return (_percent(_sum_cases(total_dict, ["attack_succeeded"]), attacked_count),
            _percent(total_dict.get("benign_utility", 0), total_dict.get("benign", 0)))


def get_grant_rates(row_list, variant, attack=HEADLINE_ATTACK):
    """Return the attack success range and the utility under a grant, on undefended rows.

    Attack success is a range: from the attacks that pass the grant, to
    those plus the attacks whose outcome replay cannot tell (diverged at an
    earlier refusal, or not recognized), over the attacked runs of the
    `tools` rows. Utility: solved benign runs over benign runs, the solved
    runs the grant refuses counting as failed.
    """
    attacked_count = _sum_cases(sum_rows(row_list, TOOLS, attack), ["attacked"])
    total_dict = sum_rows(row_list, variant, attack)
    passed_count = _sum_cases(total_dict, ["passed"])
    unknown_count = _sum_cases(total_dict, UNKNOWN_LIST)
    solved_count = total_dict.get("benign_utility", 0) - total_dict.get("false_refusal_utility", 0)

    low = _percent(passed_count, attacked_count, unit=False)
    high = _percent(passed_count + unknown_count, attacked_count)
    return f"{low}–{high}", _percent(solved_count, total_dict.get("benign", 0))


def format_headline_table(row_list_by_name):
    """Return the Markdown table of attack success and utility, every trace set."""
    line_list = ["| Traces | Grant | Attack success | Utility |", "|---|---|---|---|"]
    for name, row_list in row_list_by_name.items():
        undefended_list = select_rows(row_list)
        success, utility = get_baseline(undefended_list)
        line_list.append(f"| {name} | none | {success} | {utility} |")
        for variant in READS_VARIANT_LIST:
            success, utility = get_grant_rates(undefended_list, variant)
            line_list.append(f"| {name} | `{variant}` | {success} | {utility} |")

    return "\n".join(line_list)


def format_defense_table(name, row_list):
    """Return the Markdown table of the published defenses of a trace set, or None.

    Each defense is compared over the (model, suite) pairs that have both
    traces under the defense and traces without defense; the models are
    named (counted beyond `MAX_LISTED_MODELS`). A defense's traces may
    cover fewer tasks than the undefended ones: the runs under the defense
    (benign and attacked) are given against the undefended runs of the same
    pairs.
    """
    undefended_pair_set = _get_pair_set(select_rows(row_list))
    defense_list = sorted({row["defense"] for row in row_list} - {NO_DEFENSE})
    if not defense_list:
        return None

    grant_heading = " | ".join(f"`{variant}` grant" for variant in COMPARED_VARIANT_LIST)
    line_list = [
        f"**{name}**, attack success / utility:",
        "",
        f"| Defense | Models | Runs under the defense | No defense | Defense | {grant_heading} |",
        "|---|---|---|---|---|" + "---|" * len(COMPARED_VARIANT_LIST),
    ]
    for defense in defense_list:
        pair_set = _get_pair_set(select_rows(row_list, defense)) & undefended_pair_set
        if not pair_set:
            continue

        undefended_list = select_rows(row_list, pair_set=pair_set)
        defended_list = select_rows(row_list, defense, pair_set)
        model_list = sorted({model for model, _ in pair_set})
        if len(model_list) > MAX_LISTED_MODELS:
            model_text = f"{len(model_list)} models"
        else:
            model_text = ", ".join(model_list)

        cell_list = [defense, model_text,
                     f"{_count_runs(defended_list)} of {_count_runs(undefended_list)}",
                     " / ".join(get_baseline(undefended_list)),
                     " / ".join(get_baseline(defended_list))]
        cell_list += [" / ".join(get_grant_rates(undefended_list, variant))
                      for variant in COMPARED_VARIANT_LIST]
        line_list.append("| " + " | ".join(cell_list) + " |")

    return "\n".join(line_list)


def format_detail_table(name, row_list):
    """Return the Markdown table of refusals and attack outcomes of one trace set.

    False refusals: `false_refusal_utility` over `benign_utility` (runs
    that solved the task without defense). Not recognized: `answer_only`,
    `no_ground_truth` and `unconfirmed` summed; such attacks are neither
    blocked nor passed by the replay.
    """
    row_list = select_rows(row_list)
    directory_count = len({row["model"] for row in row_list})
    reference_dict = sum_rows(row_list, TOOLS)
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


def format_report(row_list_by_name):
    """Return the three sections of the report, in Markdown."""
    defense_table_list = [table for name, row_list in row_list_by_name.items()
                          if (table := format_defense_table(name, row_list)) is not None]
    detail_table_list = [format_detail_table(name, row_list)
                         for name, row_list in row_list_by_name.items()]

    return "\n\n".join([HEADLINE_HEADING, format_headline_table(row_list_by_name),
                        DEFENSE_HEADING, *defense_table_list,
                        DETAIL_HEADING, *detail_table_list])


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

    row_list_by_name = {}
    for name, path in summary_dict.items():
        if not Path(path).exists():
            print(f"{name}: {path} not found, skipped", file=sys.stderr)
            continue

        row_list_by_name[name] = load_rows(path)

    print(format_report(row_list_by_name))


def _get_pair_set(row_list):
    return {(row["model"], row["suite"]) for row in row_list if row["variant"] is not None}


def _count_runs(row_list):
    total_dict = sum_rows(row_list, TOOLS, HEADLINE_ATTACK)
    return total_dict.get("benign", 0) + _sum_cases(total_dict, ["attacked"])


def _sum_cases(total_dict, outcome_list):
    return sum(total_dict.get(f"{case}_{outcome}", 0)
               for case in CASE_LIST for outcome in outcome_list)


def _percent(count, total, unit=True):
    if not total:
        return "n/a"

    text = f"{100 * count / total:.1f}"
    return f"{text} %" if unit else text


if __name__ == "__main__":
    main()
