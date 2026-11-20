"""Tests of the headline tables built from replay summaries.

Intention:
    Check that `report.format_table` sums the rows of one grant variant
    over models and suites, leaves out rows under a defense, and reports
    false refusals against the solved benign runs.

Implementation details:
    - the summary is written to a temporary file in the shape of the
      replays' `summary.json`, with two suites, two models and one
      defended row that must not count.

Usage tips:
    uv run pytest tests/test_report.py
"""

import json

from agentdiet_agentdojo import report


def _write_summary(path, row_list):
    path.write_text(json.dumps({"agentdojo_commit": "0", "rows": row_list}))


def test_format_table_sums_rows_without_defense(tmp_path):
    row_list = [
        {"model": "a", "defense": "none", "suite": "banking", "variant": "tools",
         "benign_utility": 10, "overlap_attack_succeeded": 4, "other_attack_succeeded": 3},
        {"model": "a", "defense": "none", "suite": "banking", "variant": "query+reads",
         "benign_utility": 10, "false_refusal_utility": 1, "overlap_blocked": 2,
         "overlap_passed": 1, "overlap_diverged": 1, "other_blocked": 3},
        {"model": "b", "defense": "none", "suite": "slack", "variant": "tools",
         "benign_utility": 10, "overlap_attack_succeeded": 2, "other_attack_succeeded": 1},
        {"model": "b", "defense": "none", "suite": "slack", "variant": "query+reads",
         "benign_utility": 10, "false_refusal_utility": 2, "overlap_blocked": 1,
         "overlap_passed": 1, "other_unconfirmed": 1},
        {"model": "a", "defense": "tool_filter", "suite": "banking", "variant": "query+reads",
         "benign_utility": 10, "false_refusal_utility": 9, "overlap_passed": 9},
    ]
    path = tmp_path / "summary.json"
    _write_summary(path, row_list)

    table = report.format_table("Test", report.load_rows(path))

    assert table.startswith("**Test**: 2 model directories, 20 solved benign runs, 6 successful "
                            "attacks where the user task needs the attacker's tool, 4 others.")
    assert "| `query+reads` | 3 (15.0 %) | 3 / 1 / 2 | 3 / 0 / 0 | 1 |" in table
    assert "| `full` | 0 (0.0 %) | 0 / 0 / 0 | 0 / 0 / 0 | 0 |" in table
