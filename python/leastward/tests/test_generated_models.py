"""
Intention:
    The constraint classes (`leastward.caveats.models`) are generated from
    the core's JSON Schema; fail when the committed module is out of date.

Implementation details:
    - reruns `scripts/generate_models.py --check` (datamodel-code-generator
      and ruff, pinned in the `codegen` group, which `dev` includes).

Usage tips:
    uv run pytest tests/test_generated_models.py
"""

import subprocess
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "generate_models.py"


def test_generated_models_are_up_to_date():
    result = subprocess.run([sys.executable, str(SCRIPT_PATH), "--check"], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, result.stderr
