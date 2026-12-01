"""Calibration of the cost estimate's parameters (profile section 7.6).

Intention:
    Fit the costs of the authorization estimate on the machine it runs on
    (the reference is GitHub's Ubuntu runner): the time Biscuit takes per
    query (`QUERY_COST`), per fact scanned (`SCAN_COST`), per binding a body
    keeps (`BINDING_COST`), per expression operation (`OP_COST`), per
    character an operation reads (`INPUT_CHARACTER_COST`), per collection
    element it reads (`ELEMENT_COST`), and per pattern evaluation and
    pattern character (`PATTERN_BASE_COST`, `PATTERN_CHARACTER_COST`), each
    times `CALIBRATION_MARGIN`, in hundredths of a microsecond; and report
    them next to the values the core uses.

Implementation details:
    - each grid point is a token whose authority block grants one tool and
      whose appended block holds hand-written checks whose units the
      estimate's formula gives exactly; it is authorized by Biscuit alone
      (`ts.build_authorizer_builder` with `allow if true` and a time limit
      of 10 s), not through `ts.authorize_*`, which would refuse the larger
      points before evaluating them. The time of a point is measured with
      `harness.measure`; the same token without the appended checks is the
      baseline subtracted from it.
    - grids, each fitted after those it depends on (their costs are
      subtracted):
      - `op`: `OP_CHECK_COUNT` checks `reject if -1 > N + 0 + ... + 0`
        with 3 to 131 operations each, no body: a least-squares line of
        the per-check time on the operations gives `OP_COST` (slope) and
        `QUERY_COST` (intercept);
      - `scan`: `check if a(-N)` checks over a block of `SCAN_FACTS` facts
        `a(i)`: one scan level each, of every fact in scope (the block's,
        the authority's `right` fact), no binding;
      - `binding`: `reject if a($x), $x < -N` checks over facts `a(i)`:
        one scan level each and one binding per fact, three operations per
        binding;
      - `input`: `reject if "x...x".contains("yN")` checks, the first
        string of `L` characters;
      - `element`: `reject if {0, ..., E-1}.contains(-N)` checks;
      - `pattern`: `reject if "userN@example.com".matches(P)` checks, `P`
        the email pattern of 1 to 16 domains: a least-squares line of the
        per-check time on `P`'s length gives `PATTERN_CHARACTER_COST`
        (slope) and `PATTERN_BASE_COST` (intercept, less the operations and
        the input's characters).
    - every grid but `op` subtracts its queries (`QUERY_COST`) and
      operations (`OP_COST`) before dividing by its units, and `binding`
      its scans too.
    - fitted costs are rounded up to whole hundredths of a microsecond,
      at least 1.
    - results: one JSON file (`--output`) with the machine metadata, every
      grid point (units, time, per-unit time) and the fitted costs; a table
      printed.

Usage tips:
    uv run python -m agentdiet_overhead.calibration --machine laptop
    uv run python -m agentdiet_overhead.calibration --machine runner \\
        --output results/runner/calibration.json
    uv run python -m agentdiet_overhead.calibration --quick   # smoke run
"""

import argparse
import json
import math
import statistics
from datetime import timedelta
from pathlib import Path

from agentdiet.biscuit import AuthorizationError, BiscuitBuilder, BlockBuilder, KeyPair, Policy
from agentdiet.caveats import caveats as cv
from agentdiet.tool_schema import tool_schema as ts

from agentdiet_overhead.harness import FULL_SETTINGS, QUICK_SETTINGS, get_metadata, measure

CALIBRATION_MARGIN = 1.3
SCAN_FACTS = 2000
MAX_TIME = timedelta(seconds=10)
OP_CHECK_COUNT = 1000
BINDING_CHECK_COUNT = 4
GRID_BY_NAME = {
    "op": [0, 4, 16, 64],
    "scan": [25, 50, 100, 200],
    "binding": [500, 1000, 2000, 4000],
    "input": [1000, 4000, 16000, 32000],
    "element": [100, 1000, 4000, 8000],
    "pattern": [1, 2, 4, 8, 16],
}
# checks per point of the grids whose points vary a size, not a count
SIZED_CHECK_COUNT = 8
CURRENT_COST_BY_NAME = {
    "QUERY_COST": ts.QUERY_COST,
    "SCAN_COST": ts.SCAN_COST,
    "BINDING_COST": ts.BINDING_COST,
    "OP_COST": ts.OP_COST,
    "INPUT_CHARACTER_COST": ts.INPUT_CHARACTER_COST,
    "ELEMENT_COST": ts.ELEMENT_COST,
    "PATTERN_BASE_COST": cv.PATTERN_BASE_COST,
    "PATTERN_CHARACTER_COST": cv.PATTERN_CHARACTER_COST,
}


def _escape(text):
    return text.replace("\\", "\\\\").replace('"', '\\"')


def get_email_pattern(domain_count):
    """Return the email pattern of `domain_count` domains, as the compiler writes it."""
    domain_list = [f"domain{index}.example.com" for index in range(domain_count)]
    return cv.get_pattern(cv.EmailInDomain(path=["x"], domains=domain_list))


def build_block_source(grid_name, size):
    """Return the appended block of a grid point: its checks (and facts)."""
    if grid_name == "op":
        addition = " + 0" * size
        return "".join(f"reject if -1 > {index}{addition};\n"
                       for index in range(OP_CHECK_COUNT))
    if grid_name == "binding":
        fact_text = "".join(f"a({index});" for index in range(size))
        return fact_text + "".join(f"reject if a($x), $x < {-1 - index};\n"
                                   for index in range(BINDING_CHECK_COUNT))
    if grid_name == "scan":
        fact_text = "".join(f"a({index});" for index in range(SCAN_FACTS))
        return fact_text + "".join(f"check if a({-1 - index});\n" for index in range(size))
    if grid_name == "input":
        text = "x" * size
        return "".join(f'reject if "{text}".contains("y{index}");\n'
                       for index in range(SIZED_CHECK_COUNT))
    if grid_name == "element":
        element_text = ", ".join(str(index) for index in range(size))
        return "".join(f"reject if {{{element_text}}}.contains({-1 - index});\n"
                       for index in range(SIZED_CHECK_COUNT))
    pattern = _escape(get_email_pattern(size))
    return "".join(f'reject if "user{index}@example.com".matches("{pattern}");\n'
                   for index in range(SIZED_CHECK_COUNT))


def get_units(grid_name, size):
    """Return a grid point's units of its fitted cost, its operations, queries and scans."""
    if grid_name == "op":
        return 3 + 2 * size, (3 + 2 * size) * OP_CHECK_COUNT, OP_CHECK_COUNT, 0
    if grid_name == "binding":
        # every fact in scope is scanned once and binds once
        scans = BINDING_CHECK_COUNT * (size + 1)
        return (BINDING_CHECK_COUNT * size, 3 * BINDING_CHECK_COUNT * size,
                BINDING_CHECK_COUNT, scans)
    if grid_name == "scan":
        # every fact in scope: the block's and the authority's `right` fact
        return size * (SCAN_FACTS + 1), 0, size, 0
    if grid_name == "input":
        read = sum(size + len(f"y{index}") for index in range(SIZED_CHECK_COUNT))
        return read, 3 * SIZED_CHECK_COUNT, SIZED_CHECK_COUNT, 0
    if grid_name == "element":
        return SIZED_CHECK_COUNT * size, 3 * SIZED_CHECK_COUNT, SIZED_CHECK_COUNT, 0
    return len(get_email_pattern(size)), 3 * SIZED_CHECK_COUNT, SIZED_CHECK_COUNT, 0


def time_authorization(token, settings):
    """Return the median time, in microseconds, of authorizing a token with Biscuit alone."""
    policy_list = [Policy("allow if true")]

    def authorize():
        authorizer = ts.build_authorizer_builder([], policy_list, [], MAX_TIME).build(token)
        try:
            authorizer.authorize()
        except AuthorizationError:
            pass

    return measure(authorize, settings)["median_us"]


def measure_grid(grid_name, size_list, key_pair, settings):
    """Return the points of one grid: size, units, operations and time over the baseline."""
    authority = BiscuitBuilder('right("s", "t");').build(key_pair.private_key)
    baseline = authority
    if grid_name == "scan":
        fact_text = "".join(f"a({index});" for index in range(SCAN_FACTS))
        baseline = authority.append(BlockBuilder(fact_text))
    else:
        baseline = authority.append(BlockBuilder("check if true;"))
    baseline_us = time_authorization(baseline, settings)

    point_list = []
    for size in size_list:
        token = authority.append(BlockBuilder(build_block_source(grid_name, size)))
        units, operations, queries, scans = get_units(grid_name, size)
        point_list.append({"size": size, "units": units, "operations": operations,
                           "queries": queries, "scans": scans,
                           "time_us": time_authorization(token, settings) - baseline_us})
    return point_list


def _round_up(cost_us):
    return max(1, math.ceil(cost_us * 100))


def fit(point_list_by_grid):
    """Return the fitted costs, in hundredths of a microsecond, from the grids' points."""
    # the time per query against its operations: slope per operation,
    # intercept per query
    op_list = point_list_by_grid["op"]
    op_slope, query_intercept = statistics.linear_regression(
        [point["units"] for point in op_list],
        [point["time_us"] / point["queries"] for point in op_list])
    op_us, query_us = max(op_slope, 0), max(query_intercept, 0)

    def per_unit(point_list, scan_us=0.0):
        return statistics.median(
            (point["time_us"] - point["queries"] * query_us - point["operations"] * op_us
             - point["scans"] * scan_us) / point["units"]
            for point in point_list)

    scan_us = per_unit(point_list_by_grid["scan"])
    binding_us = per_unit(point_list_by_grid["binding"], scan_us)
    input_us = per_unit(point_list_by_grid["input"])
    element_us = per_unit(point_list_by_grid["element"])

    # one line through the pattern points: time per check against pattern length
    pattern_list = point_list_by_grid["pattern"]
    check_us_list = [(point["time_us"] - point["queries"] * query_us
                      - point["operations"] * op_us) / SIZED_CHECK_COUNT
                     for point in pattern_list]
    slope, intercept = statistics.linear_regression(
        [point["units"] for point in pattern_list], check_us_list)
    base_us = max(intercept - len("user0@example.com") * input_us, 0)

    us_by_name = {
        "QUERY_COST": query_us,
        "SCAN_COST": scan_us,
        "BINDING_COST": binding_us,
        "OP_COST": op_us,
        "INPUT_CHARACTER_COST": input_us,
        "ELEMENT_COST": element_us,
        "PATTERN_BASE_COST": base_us,
        "PATTERN_CHARACTER_COST": slope,
    }
    return {name: _round_up(value * CALIBRATION_MARGIN) for name, value in us_by_name.items()}


def format_table(fitted_by_name):
    """Return the fitted costs next to the current ones, as a Markdown table."""
    line_list = ["| Cost | Fitted | Current |", "|---|---|---|"]
    for name, value in fitted_by_name.items():
        line_list.append(f"| `{name}` | {value} | {CURRENT_COST_BY_NAME[name]} |")
    return "\n".join(line_list)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--machine", default="unnamed", help="name of the machine")
    parser.add_argument("--quick", action="store_true",
                        help="the first two points of each grid, quick settings")
    parser.add_argument("--output", type=Path, help="JSON file to write")
    argument_namespace = parser.parse_args()

    settings = QUICK_SETTINGS if argument_namespace.quick else FULL_SETTINGS
    key_pair = KeyPair()
    point_list_by_grid = {}
    for grid_name, size_list in GRID_BY_NAME.items():
        if argument_namespace.quick:
            size_list = size_list[:2]
        point_list_by_grid[grid_name] = measure_grid(grid_name, size_list, key_pair, settings)
    fitted_by_name = fit(point_list_by_grid)

    if argument_namespace.output is not None:
        result_dict = {
            "metadata": get_metadata(argument_namespace.machine, settings),
            "margin": CALIBRATION_MARGIN,
            "points": point_list_by_grid,
            "fitted": fitted_by_name,
            "current": CURRENT_COST_BY_NAME,
        }
        argument_namespace.output.parent.mkdir(parents=True, exist_ok=True)
        argument_namespace.output.write_text(json.dumps(result_dict, indent=2) + "\n")
    print(format_table(fitted_by_name))


if __name__ == "__main__":
    main()
