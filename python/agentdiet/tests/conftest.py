"""
Intention:
    Shared pytest configuration of the `agentdiet` tests: the Hypothesis
    settings profiles of the property tests.

Implementation details:
    - `default`: 100 examples per property, no deadline (Biscuit
      authorizations vary in time with the host's load), the example
      database on, so a failure found once is tried first on the next run.
    - `long`: 10 000 examples per property, for the long run
      (`.github/workflows/long_properties.yaml`: nightly on the branches
      changed that day, and on release tags). A failure prints a `@reproduce_failure(...)` line: pasted
      over the test, it replays that exact input locally.
    - the profile is chosen by the `HYPOTHESIS_PROFILE` environment
      variable. Property tests take their example count from the profile;
      the few that ask for more in the normal run (`test_grammars.py`,
      `test_listing.py`) ask for `max(300, settings.default.max_examples)`,
      so that the long run still gives them its count.
    - the `differential` marker (pyproject.toml) is excluded by default.

Usage tips:
    uv run pytest
    HYPOTHESIS_PROFILE=long uv run pytest -m "differential or not differential"
"""

import os

from hypothesis import HealthCheck, settings

LONG_PROFILE = "long"

settings.register_profile("default", max_examples=100, deadline=None,
                          suppress_health_check=[HealthCheck.too_slow])
settings.register_profile(LONG_PROFILE, max_examples=10_000, deadline=None, print_blob=True,
                          suppress_health_check=[HealthCheck.too_slow,
                                                 HealthCheck.data_too_large])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))
