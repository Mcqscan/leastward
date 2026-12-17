"""Smoke test of the overhead benchmarks and their report.

Runs every measure in quick mode and checks the results and the README tables
rendered from them; no assertion on time.

Implementation details:
    - quick mode: the first two values of each grid, few repeats, a few
      seconds in all. The decisions of each point are checked by the run
      itself (`check_decisions`).
    - the README is rendered into a copy holding the markers, not the
      project's own.

Usage tips:
    cd benchmarks/overhead && uv run pytest tests/test_run.py
"""

import pytest
from leastward_overhead import report
from leastward_overhead.run import (
    MEASURE_LIST,
    get_dictionary_staleness,
    merge_results,
    run_benchmarks,
)


@pytest.fixture(scope="module")
def result():
    return run_benchmarks("test", MEASURE_LIST, is_quick=True)


def test_quick_run_has_every_measure(result):
    assert set(result["measures"]) == set(MEASURE_LIST)
    assert all(result["measures"][name] for name in MEASURE_LIST)
    assert result["metadata"]["versions"]["biscuit_rust"]
    assert result["quick"] is True


def test_quick_run_timings_are_positive(result):
    for row in result["measures"]["constraints"]:
        assert row["compiled"]
        for stats in row["timings"].values():
            assert 0 < stats["min_us"] <= stats["median_us"] <= stats["max_us"]


def test_token_size_grows_with_blocks(result):
    size_list = [row["size"]["bytes"] for row in result["measures"]["verification"]]

    assert size_list == sorted(size_list)
    assert size_list[0] < size_list[-1]


def test_compressed_size_is_smaller(result):
    for row in result["measures"]["verification"] + result["measures"]["compression"]:
        assert row["size"]["compressed_bytes"] < row["size"]["bytes"]
        assert row["size"]["compressed_header_line"] < row["size"]["header_line"]


def test_token_cache_hit_is_faster(result):
    for row in result["measures"]["token_cache"]:
        timing_dict = row["timings"]
        assert timing_dict["hit"]["median_us"] < timing_dict["verify_token"]["median_us"]


def test_recognition_reads_every_statement(result):
    for row in result["measures"]["recognition"]:
        assert row["statements"] >= row["blocks"] >= 1
        assert row["timings"]["read_blocks"]["median_us"] > 0


def test_call_cost_allows_two_blocks_at_the_bound(result):
    row_list = [row for row in result["measures"]["call_cost"]
                if row["kind"] == "blocks" and row["case"] == "email_in_domain"]

    assert [(row["blocks"], row["decision"]) for row in row_list] == [(1, "allowed"),
                                                                      (2, "allowed")]


def test_compression_reports_dictionary_staleness(result):
    staleness = result["dictionary_staleness"]

    assert 0 < staleness["fresh_over_frozen"] < 2
    assert 0 < staleness["small_fresh_over_frozen"] < 2
    assert staleness["small_token"]["count"] <= 2
    assert ({row["grid"] for row in result["measures"]["compression"]}
            == {"blocks", "tools", "agentdojo"})


def test_rerun_replaces_its_measures_only(result):
    rerun = run_benchmarks("test", ["refusal"], is_quick=True)

    merged = merge_results(result, rerun)

    assert merged["measures"]["refusal"] is rerun["measures"]["refusal"]
    assert merged["measures"]["blocks"] is result["measures"]["blocks"]
    assert merged["reruns"][-1]["measures"] == ["refusal"]
    assert merged["cost_model"] == result["cost_model"]


def test_cost_model_covers_every_pattern_type(result):
    type_set = {row["type"] for row in result["cost_model"]["rows"]}

    assert {"email_in_domain", "url_host_in", "path_beneath", "name_prefix"} <= type_set


def test_report_renders_between_the_markers(result, tmp_path):
    readme_path = tmp_path / "README.md"
    readme_path.write_text(f"intro\n\n{report.START_MARKER}\nold\n{report.END_MARKER}\nend\n")

    report.update_readme(report.render_tables(result), readme_path)

    text = readme_path.read_text()
    assert text.startswith("intro\n") and text.endswith(f"{report.END_MARKER}\nend\n")
    assert "old" not in text
    assert "### Verification against blocks" in text
    assert "### Compression (blocks and tools grids, AgentDojo tools)" in text


def test_a_loss_on_a_small_token_alone_makes_the_dictionary_stale():
    def row(grid, count, frozen, fresh):
        return {"grid": grid, "count": count, "fresh_dictionary_bytes": fresh,
                "size": {"compressed_bytes": frozen}}

    # the mean is within 10%, the one-tool token is 15% better fresh
    row_list = [row("tools", 1, 100, 85), row("tools", 64, 1000, 1000),
                row("tools", 256, 4000, 4000), row("blocks", 32, 3000, 3000)]
    staleness = get_dictionary_staleness(row_list)

    assert staleness["fresh_over_frozen"] > 0.9
    assert staleness["small_token"] == {"grid": "tools", "count": 1}
    assert staleness["stale"] is True
    assert get_dictionary_staleness(row_list[1:] + [row("tools", 1, 100, 95)])["stale"] is False
