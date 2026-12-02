"""Generate the constraint classes of `agentdiet.caveats` from the core's JSON Schema.

Intention:
    One constraint model, in the Rust core: its JSON Schema
    (`rust/agentdiet/schema/policy.schema.json`, derived from the Rust
    types) is the source of the Python classes, which are generated, never
    written by hand.

Implementation details:
    - runs datamodel-code-generator, pinned in the `codegen` dependency
      group with ruff (the pre-commit hook's version), with fixed options: pydantic v2 models named after the schema
      titles (`AtMost`, `ToolPolicy`, ...), the JSON form's field names,
      frozen, unknown fields refused, the `type` tag defaulted (keyword
      construction without it), attribute
      docstrings from the schema's descriptions, the discriminated union
      `Constraint` on `type`.
    - every class derives from `agentdiet.caveats.model_base.PolicyModel`,
      which validates and normalises through the core.
    - types replaced by hand-written ones of `model_base`, whose JSON
      Schema keeps the core's keywords and descriptions (the generator would
      put an alias's description in a docstring, out of the JSON Schema):
      paths (`ArgumentPath`), numeric bounds (`Bound`, a `Decimal`), values
      (`Scalar`, which also takes a `datetime`, a date of the core), date
      bounds (`DateBound`, their RFC 3339 text, checked by the compiler as
      the JSON form's are: a parsed `datetime` would lose digits past the
      microsecond and refuse naive text before the compiler can give its
      code).
    - the output is formatted by ruff, its imports sorted with the
      project's configuration, and written to
      `src/agentdiet/caveats/models.py`; `tests/test_generated_models.py`
      reruns it and fails when the committed file is out of date.

Usage tips:
    uv run --group codegen python scripts/generate_models.py           # write
    uv run --group codegen python scripts/generate_models.py --check   # compare
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_DIR.parents[1] / "rust" / "agentdiet" / "schema" / "policy.schema.json"
OUTPUT_PATH = PROJECT_DIR / "src" / "agentdiet" / "caveats" / "models.py"
# pydantic copies field defaults: a list default is not shared
HEADER = ("# ruff: noqa: RUF012\n"
          '"""Constraint classes of the JSON form, generated from the core\'s JSON Schema.\n\n'
          "Do not edit: run `scripts/generate_models.py`.\n"
          '"""')
OPTION_LIST = [
    "--input-file-type", "jsonschema",
    "--output-model-type", "pydantic_v2.BaseModel",
    "--target-python-version", "3.11",
    "--base-class", "agentdiet.caveats.model_base.PolicyModel",
    "--type-overrides", json.dumps({
        "ArgumentPath": "agentdiet.caveats.model_base.ArgumentPath",
        "Bound": "agentdiet.caveats.model_base.Bound",
        "Scalar": "agentdiet.caveats.model_base.Scalar",
        "DateRange.after": "agentdiet.caveats.model_base.DateBound",
        "DateRange.before": "agentdiet.caveats.model_base.DateBound",
    }),
    "--use-title-as-name",
    "--use-schema-description",
    "--use-field-description",
    "--use-attribute-docstrings",
    "--strict-nullable",
    "--infer-union-discriminators",
    "--use-one-literal-as-default",
    "--use-type-alias",
    "--use-annotated",
    "--use-standard-collections",
    "--use-union-operator",
    "--enable-faux-immutability",
    "--extra-fields", "forbid",
    "--disable-timestamp",
    "--use-double-quotes",
    "--use-exact-imports",
    "--formatters", "ruff-format", "ruff-check",
    "--custom-file-header", HEADER,
]


def generate():
    """Return the text of the generated module."""
    with tempfile.TemporaryDirectory() as directory:
        output_path = Path(directory) / "models.py"
        subprocess.run([sys.executable, "-m", "datamodel_code_generator", "--input",
                        str(SCHEMA_PATH), "--output", str(output_path), *OPTION_LIST],
                       check=True, capture_output=True)
        text = output_path.read_text(encoding="utf-8")

    # the generator's ruff runs outside the project: sort the imports as
    # the project's configuration does (first-party `agentdiet` last)
    result = subprocess.run([sys.executable, "-m", "ruff", "check", "--fix-only", "--select", "I",
                             "--stdin-filename", str(OUTPUT_PATH), "-"],
                            input=text, cwd=PROJECT_DIR, check=True, capture_output=True,
                            text=True)
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="fail when the committed module is out of date")
    arguments = parser.parse_args()

    text = generate()
    if arguments.check:
        if OUTPUT_PATH.read_text(encoding="utf-8") != text:
            sys.exit(f"{OUTPUT_PATH} is out of date: run scripts/generate_models.py")
        return
    OUTPUT_PATH.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
