"""Seed the corpora of the fuzz targets from the profile's conformance vectors.

Fuzzing then starts from inputs the core reads in full instead of random bytes
that rarely parse.

Implementation details:
    - targets: the statements of compiled blocks for `decompiler`, the vectors'
      schemas for `schema`, schemas with their arguments for `projection`,
      numbers as decimal text for `decimal`, the rendered blocks of each
      vector's token for `blocks`.
    - reads every `spec/vectors/<family>/<case>.json`; standard library only.
    - statements: every string that holds `check if`, split at `;` followed
      by a line feed, as blocks render; schemas: every `schema` member that
      is an object; projection inputs: `{"schema", "arguments"}` of the
      `projection` family; decimals: every JSON number, as Python writes
      it, and every `max`, `min` and `value` string; blocks: every `blocks`
      member of an input, its blocks joined by `\0` (the input of the
      `blocks` target).
    - each seed is written to `fuzz/corpus/<target>/<sha1 of the seed>`,
      the name libFuzzer gives its own corpus files; existing files stay.

Usage tips:
    python3 rust/leastward/fuzz/seed_corpus.py   (from the repository root)
    then `cargo +nightly fuzz run decompiler` (or `blocks`, ...) in
    `rust/leastward`.
"""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VECTOR_DIR = ROOT / "spec" / "vectors"
CORPUS_DIR = Path(__file__).resolve().parent / "corpus"


def walk(value, visit, key=None):
    """Call `visit(key, value)` on every value under `value`."""
    visit(key, value)
    if isinstance(value, dict):
        for child_key, child in value.items():
            walk(child, visit, child_key)
    elif isinstance(value, list):
        for child in value:
            walk(child, visit, key)


def main():
    seed_by_target = {"decompiler": set(), "schema": set(), "projection": set(), "decimal": set(),
                      "blocks": set()}

    def visit(key, value):
        if isinstance(value, str) and "check if" in value:
            for statement in value.split(";\n"):
                if statement.strip():
                    seed_by_target["decompiler"].add(statement.strip())
        if key == "schema" and isinstance(value, dict):
            seed_by_target["schema"].add(json.dumps(value))
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            seed_by_target["decimal"].add(repr(value))
        if key in ("max", "min", "value") and isinstance(value, str):
            seed_by_target["decimal"].add(value)

    for path in sorted(VECTOR_DIR.glob("*/*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        walk(case, visit)
        case_input = case.get("input", {})
        if isinstance(case_input.get("blocks"), list):
            seed_by_target["blocks"].add("\0".join(case_input["blocks"]))
        if path.parent.name == "projection" and "schema" in case_input:
            seed_by_target["projection"].add(json.dumps(
                {"schema": case_input["schema"], "arguments": case_input.get("arguments", {})}))

    for target, seed_set in seed_by_target.items():
        target_dir = CORPUS_DIR / target
        target_dir.mkdir(parents=True, exist_ok=True)
        for seed in seed_set:
            data = seed.encode("utf-8", "surrogatepass")
            (target_dir / hashlib.sha1(data).hexdigest()).write_bytes(data)
        print(f"{target}: {len(seed_set)} seeds")


if __name__ == "__main__":
    main()
