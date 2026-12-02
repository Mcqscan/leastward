"""
Intention:
    The reference modules of the property tests (`reference_evaluator.py`,
    `reference_grammars.py`) are written from the profile's text and must
    stay independent of the implementation: neither may import `agentdiet`,
    directly or through another test module, or a bug shared by both sides
    would pass the properties.

Implementation details:
    - reads each module's imports with `ast`, follows the imports of other
      test modules (`tests/*.py`) and fails on any `agentdiet` import.

Usage tips:
    uv run pytest tests/test_reference_independence.py
"""

import ast
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REFERENCE_LIST = ["reference_evaluator", "reference_grammars"]


def get_imported_module_list(module_name):
    """Return the top-level names of the modules a test module imports."""
    tree = ast.parse((TESTS_DIR / f"{module_name}.py").read_text(encoding="utf-8"))
    name_list = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            name_list.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            name_list.append(node.module)
    return [name.split(".")[0] for name in name_list]


@pytest.mark.parametrize("module_name", REFERENCE_LIST)
def test_reference_module_does_not_import_the_library(module_name):
    seen_set = set()
    pending_list = [module_name]
    while pending_list:
        name = pending_list.pop()
        if name in seen_set:
            continue

        seen_set.add(name)
        for imported in get_imported_module_list(name):
            assert imported != "agentdiet", f"{name} imports agentdiet"
            if (TESTS_DIR / f"{imported}.py").exists():
                pending_list.append(imported)
