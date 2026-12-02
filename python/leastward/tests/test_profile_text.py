"""
Intention:
    Keep the profile's text and its vectors in step: every vector case of
    `spec/vectors/` is cited by `spec/profile.md`, and every case the
    profile or `spec/rationale.md` cites exists, so a rule never points at
    a removed case and no case pins behaviour the text does not state.

Implementation details:
    - a citation is a vector name in backticks, `family/case`, with a
      family that is a directory of `spec/vectors/` (other backticked
      paths, e.g. `vectors/VERSION`, are not citations).
    - kept apart from `test_vectors.py`, the conformance runner, which
      reads nothing but the vector files.

Usage tips:
    uv run pytest tests/test_profile_text.py
"""

import re
from pathlib import Path

SPEC_DIR = Path(__file__).resolve().parents[3] / "spec"
VECTOR_DIR = SPEC_DIR / "vectors"
FAMILY_LIST = sorted(path.name for path in VECTOR_DIR.iterdir() if path.is_dir())
CITATION_PATTERN = re.compile(rf"`((?:{'|'.join(FAMILY_LIST)})/[a-z0-9_]+)`")


def get_case_set():
    """Return every vector case as `family/case`."""
    return {f"{family}/{path.stem}" for family in FAMILY_LIST
            for path in (VECTOR_DIR / family).glob("*.json")}


def get_cited_set(file_name):
    """Return the vector cases a file of spec/ cites."""
    return set(CITATION_PATTERN.findall((SPEC_DIR / file_name).read_text(encoding="utf-8")))


def test_every_case_is_cited_by_the_profile():
    assert sorted(get_case_set() - get_cited_set("profile.md")) == []


def test_every_cited_case_exists():
    case_set = get_case_set()
    for file_name in ("profile.md", "rationale.md"):
        assert sorted(get_cited_set(file_name) - case_set) == [], file_name
