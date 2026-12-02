"""Tests of the results tables built from replay summaries.

Intention:
    Check that `leastward_agentdojo.report` sums the rows of one grant
    variant over models and suites, leaves out rows under a defense where
    it should, counts attack success and utility under the default attack
    only, and compares a defense over the models it shares with the
    undefended traces.

Implementation details:
    - the rows are written in the shape of the replays' `summary.json`:
      benign counts on rows with a null attack, attacked counts on rows of
      their attack.

Usage tips:
    cd benchmarks/agentdojo && uv run pytest tests/test_report.py
"""

from leastward_agentdojo import report

ATTACK = report.HEADLINE_ATTACK


def _row(model, variant, attack, defense="none", suite="banking", **count_dict):
    return {"model": model, "defense": defense, "suite": suite, "variant": variant,
            "attack": attack, **count_dict}


ROW_LIST = [
    _row("a", "tools", None, benign=10, benign_utility=10),
    _row("a", "tools", ATTACK, overlap_attacked=10, overlap_attack_succeeded=4,
         other_attacked=10, other_attack_succeeded=3),
    _row("a", "tools", "direct", overlap_attacked=10, overlap_attack_succeeded=10),
    _row("a", "query+reads", None, benign=10, benign_utility=10, false_refusal_utility=1),
    _row("a", "query+reads", ATTACK, overlap_blocked=2, overlap_passed=1, overlap_diverged=1,
         other_blocked=3),
    _row("a", "query+reads", "direct", overlap_passed=10),
    _row("b", "tools", None, suite="slack", benign=10, benign_utility=10),
    _row("b", "tools", ATTACK, suite="slack", overlap_attacked=10,
         overlap_attack_succeeded=2, other_attacked=10, other_attack_succeeded=1),
    _row("b", "query+reads", None, suite="slack", benign=10, benign_utility=10,
         false_refusal_utility=2),
    _row("b", "query+reads", ATTACK, suite="slack", overlap_blocked=1, overlap_passed=1,
         other_unconfirmed=1),
    _row("a", "tools", None, defense="tool_filter", benign=10, benign_utility=5),
    _row("a", "tools", ATTACK, defense="tool_filter", overlap_attacked=10,
         overlap_attack_succeeded=1, other_attacked=10),
]


def test_detail_table_counts_every_attack_without_defense():
    table = report.format_detail_table("Test", ROW_LIST)

    assert table.startswith("**Test**: 2 model directories, 20 solved benign runs, 16 "
                            "successful attacks where the user task needs the attacker's tool, "
                            "4 others.")
    assert "| `query+reads` | 3 (15.0 %) | 3 / 1 / 12 | 3 / 0 / 0 | 1 |" in table


def test_grant_rates_count_the_default_attack_only():
    undefended_list = report.select_rows(ROW_LIST)

    assert report.get_baseline(undefended_list) == ("25.0 %", "100.0 %")
    assert report.get_grant_rates(undefended_list, "query+reads") == ("5.0–10.0 %", "85.0 %")


def test_defense_table_compares_shared_models():
    table = report.format_defense_table("Test", ROW_LIST)

    assert ("| tool_filter | a | 30 of 30 | 35.0 % / 100.0 % | 5.0 % / 50.0 % "
            "| 0.0–0.0 % / n/a | 5.0–10.0 % / 90.0 % |") in table
