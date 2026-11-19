"""Smoke test of the overhead benchmarks and their report.

Intention:
    Run every measure in quick mode and check the results have every
    measure, sane values and a cost model; render the README tables from
    them. No assertion on time.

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
from agentdiet_overhead import report
from agentdiet_overhead.run import MEASURE_LIST, merge_results, run_benchmarks


@pytest.fixture(scope="module")
def result():
    return run_benchmarks("test", MEASURE_LIST, is_quick=True)


def test_quick_run_has_every_measure(result):
    assert set(result["measures"]) == set(MEASURE_LIST)
    assert all(result["measures"][name] for name in MEASURE_LIST)
    assert result["metadata"]["versions"]["biscuit_python"]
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


def test_compression_reports_dictionary_staleness(result):
    staleness = result["dictionary_staleness"]

    assert 0 < staleness["fresh_over_frozen"] < 2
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
