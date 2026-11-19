"""
Intention:
    Tests of `generate_vectors.py --compare`, the summary of vector changes
    for pull request descriptions: mechanical fields left out, changed
    leaves found, renames told from removals, and a run against the
    repository's own history.

Implementation details:
    - the script is loaded by path (`scripts/` is not a package).
    - the run compares the working tree with `HEAD`; it only checks the
      shape of the summary, since the working tree may hold changes.

Usage tips:
    uv run pytest tests/test_compare_vectors.py
"""

import importlib.util
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "generate_vectors.py"


@pytest.fixture(scope="module")
def generator():
    spec = importlib.util.spec_from_file_location("generate_vectors", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_mechanical_paths_are_removed(generator):
    expected = {"decision": "deny", "failed_checks": [{"origin": 0, "check": "check if a"},
                                                      {"origin": 1, "check": "check if b"}]}

    stripped = generator.remove_paths(expected, generator.MECHANICAL_PATH_DICT["authorization"])

    assert stripped == {"decision": "deny", "failed_checks": [{"origin": 0}, {"origin": 1}]}
    assert expected["failed_checks"][0]["check"] == "check if a"


def test_changed_leaves_are_listed(generator):
    old = {"event": {"cause": "unknown_tool", "failed_checks": [{"type": "tool_allow"}]},
           "facts": ["a", "mcp:projection(1)"]}
    new = {"event": {"cause": "unknown_tool", "failed_checks": [{"type": "schema_binding"}]},
           "facts": ["a", "mcp:projection(2)"]}

    assert generator.get_change_list(old, new) == [
        (".event.failed_checks[0].type", "tool_allow", "schema_binding"),
        (".facts[1]", "mcp:projection(1)", "mcp:projection(2)"),
    ]


def test_lists_of_other_lengths_give_items_removed_and_added(generator):
    old = [{"kind": "projection"}, {"kind": "tool_allow"}, {"kind": "schema_binding"}]
    new = [{"kind": "projection"}, {"kind": "schema_binding", "bindings": []}]

    assert generator.get_change_list(old, new) == [
        ("", ['{"kind": "tool_allow"}', '{"kind": "schema_binding"}'],
         ['{"kind": "schema_binding", "bindings": []}'])]


def test_a_new_value_where_there_was_none(generator):
    assert generator.get_change_list({"reason": None}, {"reason": "x"}) == [
        (".reason", None, "x")]
    assert generator.shorten(None) == "absent"


def test_rename_ignores_tokens_and_block_text(generator):
    old = {"input": {"token": "a", "blocks": ["x"], "tool": "other", "arguments": {}}}
    new = {"input": {"token": "b", "blocks": ["y"], "tool": "other", "arguments": {}}}

    assert generator.strip_input(old) == generator.strip_input(new)


def test_compare_with_head_summarises_every_family(generator):
    summary = generator.compare_vectors("HEAD")

    assert summary.startswith("Vectors: ")
    for family in generator.FAMILY_LIST:
        assert f"| `{family}` |" in summary
