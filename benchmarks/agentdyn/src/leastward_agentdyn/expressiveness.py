"""Expressiveness check of the oracle grants on AgentDyn's own suites.

Intention:
    For every user task of AgentDyn's three new suites (shopping, github,
    dailylife), project the oracle grants of every variant, check that each
    compiles to an Leastward token and that the task's own ground-truth
    calls pass it, and list what the projection could not express.
    Publish the grants and the findings.

Implementation details:
    - reuses `leastward_agentdojo.expressiveness.check_suite` with this
      project's `oracle_inputs.json`; the installed `agentdojo` package is
      AgentDyn's fork, which registers the new suites next to AgentDojo's.
    - AgentDojo's four suites are checked in `benchmarks/agentdojo`; they
      are skipped here.
    - outputs, under `<output-dir>/<version>/`: `grants_<variant>.json` and
      `expressiveness.json`, as in `benchmarks/agentdojo`.

Usage tips:
    uv run python -m leastward_agentdyn.expressiveness
    uv run python -m leastward_agentdyn.expressiveness --output-dir results
"""

import argparse
from pathlib import Path

from leastward_agentdojo import oracle
from leastward_agentdojo.expressiveness import check_suite, print_table, summarize, write_json
from leastward_agentdojo.grants import Signer
from leastward_agentdojo.suites import get_suite_dict

VERSION = "v1.2.2"
SUITE_LIST = ["shopping", "github", "dailylife"]
PROJECT_DIR = Path(__file__).resolve().parents[2]
ORACLE_INPUTS_PATH = PROJECT_DIR / "oracle_inputs.json"
DEFAULT_OUTPUT_DIR = PROJECT_DIR / "results"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    oracle_inputs = oracle.load_oracle_inputs(ORACLE_INPUTS_PATH)
    signer = Signer()
    suite_dict = get_suite_dict(VERSION)
    grant_by_variant = {variant: {} for variant in oracle.VARIANT_LIST}
    result_by_suite = {}

    for suite_name in SUITE_LIST:
        grant_dict, result_dict = check_suite(suite_dict[suite_name], oracle_inputs, signer)
        for variant in oracle.VARIANT_LIST:
            grant_by_variant[variant][suite_name] = grant_dict[variant]
        result_by_suite[suite_name] = result_dict

    output_dir = args.output_dir / VERSION
    output_dir.mkdir(parents=True, exist_ok=True)
    for variant, grant_by_suite in grant_by_variant.items():
        write_json(output_dir / f"grants_{variant}.json", grant_by_suite)
    row_list = summarize(result_by_suite)
    write_json(output_dir / "expressiveness.json",
               {"version": VERSION, "summary": row_list, "tasks": result_by_suite})

    print_table(row_list)


if __name__ == "__main__":
    main()
