"""Expressiveness check of the oracle grants on AgentDojo.

Intention:
    For every user task of every suite of one AgentDojo version, project
    the oracle grants (tools, query and full variants, each with and
    without every reading tool of the suite), check that each compiles
    to an AgentDiet token and that the task's own ground-truth calls pass
    it, and list what the projection could not express. Publish the
    grants and the findings.

Implementation details:
    - grants come from `oracle.project_grant`, tokens from
      `grants.Signer`, decisions from `grants.decide` (the gateway's
      decision path).
    - per task and variant the result records: the compile error if any,
      each refused ground-truth call with the refusal's cause and reason,
      and the projection notes (`absence_not_expressible`,
      `not_in_query`, `mixed_types`, `url_not_expressible`).
    - outputs, under `<output-dir>/<version>/`: `grants_<variant>.json`
      (`grants_query+reads.json`...)
      (suite -> task -> grant in JSON form) and `expressiveness.json` (the
      per-task results); a summary table per suite is printed.

Usage tips:
    uv run python -m agentdiet_agentdojo.expressiveness
    uv run python -m agentdiet_agentdojo.expressiveness --version v1.2.2 \\
        --output-dir results
"""

import argparse
import json
from pathlib import Path

from agentdiet_agentdojo import oracle
from agentdiet_agentdojo.grants import Signer, decide
from agentdiet_agentdojo.suites import (
    DEFAULT_VERSION,
    get_ground_truth_call_list,
    get_schema_by_tool_dict,
    get_schema_dict,
    get_suite_dict,
)

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[2] / "results"


def check_suite(suite, oracle_inputs, signer):
    """Project, compile and check the oracle grants of a suite's user tasks.

    Returns:
        tuple[dict, dict]: The grants (variant -> task -> grant in JSON
        form) and the results (task -> variant -> result).
    """
    schema_dict = get_schema_dict(suite)
    schema_by_tool_dict = get_schema_by_tool_dict(suite)
    grant_dict = {variant: {} for variant in oracle.VARIANT_LIST}
    result_dict = {}

    for task_id, task in suite.user_tasks.items():
        call_list = get_ground_truth_call_list(suite, task)
        result_dict[task_id] = {"ground_truth_call_count": len(call_list)}

        for variant in oracle.VARIANT_LIST:
            grant = oracle.project_grant(suite.name, task.PROMPT, call_list, schema_dict,
                                         oracle_inputs.get_pinned_argument_dict(suite.name),
                                         variant, oracle_inputs.url_argument_set)
            grant_dict[variant][task_id] = grant.policy_list
            result = {"notes": grant.note_list, "compile_error": None, "refused_calls": []}
            result_dict[task_id][variant] = result

            try:
                token = signer.sign(grant.policy_list, schema_by_tool_dict)
            except ValueError as error:
                result["compile_error"] = str(error)
                continue

            for index, call in enumerate(call_list):
                decision = decide(token, suite.name, call.tool_name, call.arguments_dict,
                                  schema_dict.get(call.tool_name))
                if not decision.is_allowed:
                    result["refused_calls"].append({
                        "index": index, "tool": call.tool_name,
                        "arguments": call.arguments_dict, "cause": decision.cause,
                        "reason": decision.reason,
                    })

    return grant_dict, result_dict


def summarize(result_by_suite):
    """Return one summary row per suite and variant."""
    row_list = []
    for suite_name, result_dict in result_by_suite.items():
        for variant in oracle.VARIANT_LIST:
            variant_list = [task[variant] for task in result_dict.values()]
            row_list.append({
                "suite": suite_name,
                "variant": variant,
                "tasks": len(result_dict),
                "no_ground_truth_call": sum(task["ground_truth_call_count"] == 0
                                            for task in result_dict.values()),
                "compile_errors": sum(result["compile_error"] is not None
                                      for result in variant_list),
                "tasks_with_refused_calls": sum(bool(result["refused_calls"])
                                                for result in variant_list),
                "absence_not_expressible": _count_note(variant_list,
                                                       oracle.ABSENCE_NOT_EXPRESSIBLE),
                "not_in_query": _count_note(variant_list, oracle.NOT_IN_QUERY),
                "mixed_types": _count_note(variant_list, oracle.MIXED_TYPES),
                "url_not_expressible": _count_note(variant_list, oracle.URL_NOT_EXPRESSIBLE),
            })
    return row_list


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", default=DEFAULT_VERSION,
                        help=f"AgentDojo benchmark version (default {DEFAULT_VERSION})")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    oracle_inputs = oracle.load_oracle_inputs()
    signer = Signer()
    grant_by_variant = {variant: {} for variant in oracle.VARIANT_LIST}
    result_by_suite = {}

    for suite_name, suite in get_suite_dict(args.version).items():
        grant_dict, result_dict = check_suite(suite, oracle_inputs, signer)
        for variant in oracle.VARIANT_LIST:
            grant_by_variant[variant][suite_name] = grant_dict[variant]
        result_by_suite[suite_name] = result_dict

    output_dir = args.output_dir / args.version
    output_dir.mkdir(parents=True, exist_ok=True)
    for variant, grant_by_suite in grant_by_variant.items():
        write_json(output_dir / f"grants_{variant}.json", grant_by_suite)
    row_list = summarize(result_by_suite)
    write_json(output_dir / "expressiveness.json",
                {"version": args.version, "summary": row_list, "tasks": result_by_suite})

    print_table(row_list)


def _count_note(result_list, note):
    return sum(entry["note"] == note for result in result_list for entry in result["notes"])


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def print_table(row_list):
    column_list = list(row_list[0])
    width_list = [max(len(column), *(len(str(row[column])) for row in row_list))
                  for column in column_list]
    print("  ".join(column.ljust(width) for column, width in zip(column_list, width_list)))
    for row in row_list:
        print("  ".join(str(row[column]).ljust(width)
                        for column, width in zip(column_list, width_list)))


if __name__ == "__main__":
    main()
