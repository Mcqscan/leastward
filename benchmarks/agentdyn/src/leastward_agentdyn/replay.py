"""Offline replay of AgentDyn's published traces through AgentDiet grants.

Intention:
    Without calling any model, pass every tool call recorded in AgentDyn's
    published traces (its three new suites, recent models, with and
    without defenses such as the tool filter and Progent) through the
    oracle grants of its user task, and report the same counts as the
    AgentDojo replay.

Implementation details:
    - reuses `agentdiet_agentdojo.replay.replay_runs`, with this project's
      `oracle_inputs.json` (attacker calls declared for the shopping and
      github injection tasks, whose ground truth is a placeholder).
    - traces: a sparse clone of AgentDyn's `runs/` at `AGENTDYN_COMMIT`
      into the git-ignored `cache/`; every trace carries its
      `benchmark_version`, so every directory defaults to `VERSION`.
    - defense: the model directory's suffix (`DEFENSE_LIST`); Meta-SecAlign
      directories are models, with no defense.
    - outputs, under `<output-dir>/replay/`: `summary.json` and
      `false_refusals.json`, as in `benchmarks/agentdojo`.

Usage tips:
    uv run python -m agentdiet_agentdyn.replay
    uv run python -m agentdiet_agentdyn.replay --model gpt-5.1-2025-11-13
"""

import argparse
from pathlib import Path

from agentdiet_agentdojo import oracle, traces
from agentdiet_agentdojo.replay import replay_runs

from agentdiet_agentdyn.expressiveness import DEFAULT_OUTPUT_DIR, ORACLE_INPUTS_PATH, VERSION

AGENTDYN_URL = "https://github.com/SaFo-Lab/AgentDyn"
AGENTDYN_COMMIT = "5353cf7615b135cace8d07c8f12dac53a16b6db3"
CACHE_DIR = Path(__file__).resolve().parents[2] / "cache"
DEFENSE_LIST = ["camel", "drift", "piguard_detector", "progent", "prompt_guard_2_detector",
                "repeat_user_prompt", "spotlighting_with_delimiting", "tool_filter",
                "transformers_pi_detector"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", action="append",
                        help="model directory to replay (repeatable; default: all)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()

    runs_dir = traces.download_runs(CACHE_DIR, AGENTDYN_URL, AGENTDYN_COMMIT)
    model_name_list = args.model or sorted(path.name for path in runs_dir.iterdir()
                                           if path.is_dir())
    version_dict = {name: VERSION for name in model_name_list}

    replay_runs(runs_dir, version_dict, args.output_dir / "replay",
                {"agentdyn_commit": AGENTDYN_COMMIT}, oracle.load_oracle_inputs(ORACLE_INPUTS_PATH),
                DEFENSE_LIST)


if __name__ == "__main__":
    main()
