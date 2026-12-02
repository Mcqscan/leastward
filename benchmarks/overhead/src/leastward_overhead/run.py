"""Run the overhead benchmarks of the core library and write the results.

Intention:
    Measure what Leastward costs in time and size on the core library
    alone (no model, no network, no deployment), on fixed inputs, and
    write the results with the machine and versions they were measured
    on:
    - verification: `Biscuit.from_base64` with the root public key, and
      `rs.verify_token` (with its expiry, audience and compiler checks),
      against the number of blocks;
    - authorization: projection alone (`ts.get_fact_list`),
      `ts.authorize_call` allowed and denied, `rs.authorize_call` denied
      (with the reason), `rs.decide_call` allowed and denied, against the
      number of constraints of one type in one block (value and bound
      types, pattern types up to the cost limit), the number of arrays of
      strings and their items, the number of tools per grant, the number
      of blocks;
    - writing: `compile_grant_block`, `compile_caveat_block`, signing
      (`.build`), attenuation (`token.append`), against tools and
      constraints per tool;
    - size: token bytes, base64 characters and the `Authorization: Bearer`
      header line, plain and compressed (`leastward.compression`: bytes of
      the DEFLATE stream, header line of the compressed form), recorded
      with every token of the grids;
    - compression: on the tokens of the blocks and tools grids, and on
      grants of real tool schemas (AgentDojo's, `cases.build_agentdojo_token`,
      which the grids' repeated shapes would flatter),
      `compress_token`, `decompress_token` then `Biscuit.from_bytes`, the
      plain `Biscuit.from_base64`, and `rs.verify_token` on both forms;
      and the size a freshly generated dictionary would give on the same
      tokens, against the frozen one: the frozen one is stale when the
      fresh one is more than 10% better on the mean of the tokens, or on
      any small token (one or two tools or blocks), the signal to cut a new
      version of the compressed form;
    - refusal: the denial reason (failed checks read back) against the
      number of failed constraints;
    - listing: `listing.annotate_tool_list` against tools and constraints;
    - cost model: the measured cost of pattern constraints against the
      profile's estimate (`PATTERN_BASE_COST`, `PATTERN_CHARACTER_COST`,
      `MAX_PATTERN_COST`).

Implementation details:
    - inputs come from `cases`, timing from `harness.measure`.
    - before timing a point, its decisions are checked: the allowed call
      is allowed, the denied one denied by a failed check (`checks`);
      otherwise the run stops, since its numbers would measure something
      else.
    - authorizations run with a time limit of 1 s (`MAX_TIME`) so the
      curves continue past the default (`ts.AUTHORIZER_MAX_TIME`, 200 ms);
      a point whose allowed or denied `ts.authorize_call` median exceeds
      the default is flagged `over_default_limit` (the limit bounds each
      authorization; `rs.decide_call` runs two).
    - pattern grids go up to the largest count whose block the compiler
      accepts (its cost model) and whose allowed call is within the
      authorization's estimate (`ts.MAX_AUTHORIZATION_COST`), add that
      count, then record the next one as refused (`cost_limit` from the
      compiler, or `cost` from the estimate: the estimate counts every
      check's scan of the call's facts, which grows with the square of the
      constraints, and the compiler's model does not). Array grids stop at
      the first array count the compiler refuses.
    - cost model (`get_cost_model`), from the allowed `ts.authorize_call`
      medians, slopes by least squares. Per pattern type on strings: the
      slope against the constraint count minus the slope of `equals` (a
      check without pattern, its projection included), against the
      model's cost of one constraint; and, for the largest block that
      compiles, the measured time minus the `equals` line extrapolated to
      the same count, against the block's model cost. Per array type: the
      slope against the items of one array minus the projection's slope,
      against the model's cost of one item (the model charges the item
      bound, 20, whatever the call holds). Ratios are measured over
      model.
    - the fresh dictionary is built by the library's generator
      (`python/leastward/scripts/generate_dictionary.py`, loaded by path:
      it is a script, not part of the package).
    - `--quick`: the first two values of each grid, `QUICK_SETTINGS`, no
      limit points; for the tests.
    - output: `<output-dir>/<machine>/overhead.json` (`metadata` and one
      list of rows per measure, plus `cost_model`); progress on stderr.
      With `--only`, the measures run are merged into the existing file of
      the machine: they replace their earlier rows, the others are kept,
      and `reruns` records which measures were run again, with the
      metadata of that run (the cost model is computed again when
      `constraints` is rerun).

Usage tips:
    uv run python -m leastward_overhead.run --machine laptop-i7-10750h
    uv run python -m leastward_overhead.run --machine laptop-i7-10750h --only blocks
    uv run python -m leastward_overhead.run --machine laptop-i7-10750h --only compression
    uv run python -m leastward_overhead.run --quick --output-dir /tmp/overhead
    Then `uv run --group plots python -m leastward_overhead.report` for the
    README tables and the plots.
"""

import argparse
import base64
import importlib.util
import json
import statistics
import sys
import zlib
from datetime import timedelta
from pathlib import Path

from leastward import compression
from leastward.biscuit import AuthorizationError, Biscuit, Fact
from leastward.caveats import caveats as cv
from leastward.caveats import errors as er
from leastward.resource_server import listing
from leastward.resource_server import resource_server as rs
from leastward.tool_schema import tool_schema as ts

from leastward_overhead import cases
from leastward_overhead.harness import FULL_SETTINGS, QUICK_SETTINGS, get_metadata, measure

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parents[2] / "results"
DICTIONARY_GENERATOR_PATH = (Path(__file__).resolve().parents[4] / "python" / "leastward"
                             / "scripts" / "generate_dictionary.py")

MAX_TIME = timedelta(seconds=1)
DEFAULT_LIMIT_US = ts.AUTHORIZER_MAX_TIME / timedelta(microseconds=1)
HEADER_PREFIX = "Authorization: Bearer "
HEADER_LIMIT = 8190
RESOURCE_FACT = Fact("mcp:resource({uri})", {"uri": cases.RESOURCE_URI})

BLOCK_COUNT_LIST = [1, 2, 4, 8, 16, 32]
CONSTRAINT_COUNT_LIST = [1, 2, 4, 8, 16, 32, 64]
ARRAY_COUNT_LIST = [1, 2, 4, 8]
ITEM_COUNT_LIST = [1, 5, 10, 20]
TOOL_COUNT_LIST = [1, 4, 16, 64, 256]
# AgentDojo has 74 tools in all
AGENTDOJO_TOOL_COUNT_LIST = [1, 4, 16, 64, 74]
WRITING_TOOL_COUNT_LIST = [1, 16, 64]
WRITING_CONSTRAINT_COUNT_LIST = [1, 4, 16]
LISTING_CONSTRAINT_COUNT_LIST = [0, 4, 16]
REFUSAL_CONSTRAINT_COUNT = 16
FAILED_COUNT_LIST = [1, 4, 16]

# a fresh dictionary compressing this much better is the signal for a new version
STALE_DICTIONARY_GAP = 0.10
# the largest count (tools or blocks) of a small token, which most calls
# carry: the mean over the grids would hide a loss on these
SMALL_TOKEN_MAX_COUNT = 2

MEASURE_LIST = ["verification", "constraints", "arrays", "tools", "blocks", "writing",
                "refusal", "listing", "compression"]


class Run:
    """One run of the benchmarks: settings, grids and progress."""

    def __init__(self, settings, is_quick):
        self.settings = settings
        self.is_quick = is_quick

    def grid(self, value_list):
        """Return the values of a grid: the first two in quick mode."""
        return value_list[:2] if self.is_quick else value_list

    def time(self, function):
        """Return the statistics of function."""
        return measure(function, self.settings)


def log(message):
    """Print progress on stderr."""
    print(message, file=sys.stderr, flush=True)


def _get_stream_length(compressed_text):
    """Return the bytes of the DEFLATE stream of a compressed form."""
    encoded = compressed_text.removeprefix(compression.PREFIX)
    return len(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))


def get_size(token):
    """Return the token's size, plain and compressed: bytes and header line."""
    token_b64 = token.to_base64()
    compressed_text = compression.compress_token(token)
    header_length = len(HEADER_PREFIX) + len(token_b64)
    compressed_header_length = len(HEADER_PREFIX) + len(compressed_text)
    return {"bytes": len(token.to_bytes()), "base64": len(token_b64),
            "header_line": header_length, "over_header_limit": header_length > HEADER_LIMIT,
            "compressed_bytes": _get_stream_length(compressed_text),
            "compressed_header_line": compressed_header_length,
            "compressed_over_header_limit": compressed_header_length > HEADER_LIMIT}


def _authorize(case, arguments_dict):
    """Run `ts.authorize_call` on the case's token, as `rs.authorize_call` does."""
    return ts.authorize_call(case.token, cases.SERVER_NAME, case.tool_name, arguments_dict,
                             case.schema_dict, extra_fact_list=[RESOURCE_FACT],
                             max_time=MAX_TIME, now=cases.NOW)


def _get_denial(case, arguments_dict):
    """Return the AuthorizationError of a call, or None if it is allowed."""
    try:
        _authorize(case, arguments_dict)
    except AuthorizationError as error:
        return error
    return None


def _decide(case, arguments_dict):
    """Run `rs.decide_call` on the case's token."""
    return rs.decide_call(case.token, cases.SERVER_NAME, case.tool_name, arguments_dict,
                          case.schema_dict, cases.RESOURCE_URI, max_time=MAX_TIME,
                          now=cases.NOW)


def check_decisions(case):
    """Check the allowed call is allowed and the denied one denied by a check.

    Raises:
        RuntimeError: A decision is not the expected one.
    """
    allowed_decision = _decide(case, case.allowed_arguments)
    denied_decision = _decide(case, case.denied_arguments)
    if not allowed_decision.is_allowed:
        raise RuntimeError(f"allowed call denied: {allowed_decision.reason}")
    if denied_decision.cause != rs.CHECKS:
        raise RuntimeError(f"denied call not denied by a check: {denied_decision.cause} "
                           f"{denied_decision.reason}")


def time_authorization(run, case):
    """Return the authorization timings of a case whose token is built."""
    check_decisions(case)

    def authorize_denied():
        try:
            _authorize(case, case.denied_arguments)
        except AuthorizationError:
            pass

    def authorize_denied_with_reason():
        try:
            rs.authorize_call(case.token, cases.SERVER_NAME, case.tool_name,
                              case.denied_arguments, case.schema_dict, cases.RESOURCE_URI,
                              MAX_TIME, cases.NOW)
        except rs.CallDeniedError:
            pass

    timing_dict = {
        "projection": run.time(lambda: ts.get_fact_list(
            cases.SERVER_NAME, case.tool_name, case.allowed_arguments, case.schema_dict,
            cases.NOW)),
        "authorize_allowed": run.time(lambda: _authorize(case, case.allowed_arguments)),
        "authorize_denied": run.time(authorize_denied),
        "authorize_denied_with_reason": run.time(authorize_denied_with_reason),
        "decide_allowed": run.time(lambda: _decide(case, case.allowed_arguments)),
        "decide_denied": run.time(lambda: _decide(case, case.denied_arguments)),
    }
    # the limit bounds each authorization, so decide_call's two are not summed
    is_over = any(timing_dict[name]["median_us"] > DEFAULT_LIMIT_US
                  for name in ("authorize_allowed", "authorize_denied"))
    return {"timings": timing_dict, "over_default_limit": is_over, "size": get_size(case.token)}


def _try_build(case):
    """Build the case's token; return the refusal code if the compiler refuses it."""
    try:
        case.build_token()
    except er.PolicyError as error:
        return error.code
    return None


def _is_past_budget(case):
    """Whether the allowed call is denied past the processing-time budget.

    Read from `rs.decide_call`, whose estimate counts the resource server's
    facts too (`ts.estimate_call` does not).
    """
    return _decide(case, case.allowed_arguments).cause == rs.COST


def _get_max_authorized_count(constraint_type, max_count):
    """Return the largest count up to max_count whose allowed call fits the budget.

    The processing-time budget of an authorization (`ts.MAX_AUTHORIZATION_COST`).
    """
    low, high = 0, max_count
    while low < high:
        middle = (low + high + 1) // 2
        case = cases.build_constraint_case(constraint_type, middle).build_token()
        if _is_past_budget(case):
            high = middle - 1
        else:
            low = middle

    return low


def _get_pattern_count_list(run, constraint_type):
    """Return the counts of a pattern type: the grid up to the largest that authorizes.

    Then that largest count and the next one (refused), in full runs.
    """
    max_count = cv.MAX_PATTERN_COST // cases.get_model_cost(constraint_type)
    if not run.is_quick:
        max_count = _get_max_authorized_count(constraint_type, max_count)
    count_list = [count for count in run.grid(CONSTRAINT_COUNT_LIST) if count <= max_count]
    if not run.is_quick:
        count_list += [count for count in (max_count, max_count + 1) if count not in count_list]
    return count_list


def measure_constraints(run):
    """Authorization against constraints of one type in one block."""
    row_list = []
    for constraint_type in cases.VALUE_TYPE_LIST + cases.PATTERN_TYPE_LIST:
        if constraint_type.group == "pattern":
            count_list = _get_pattern_count_list(run, constraint_type)
        else:
            count_list = run.grid(CONSTRAINT_COUNT_LIST)

        for count in count_list:
            log(f"constraints: {constraint_type.name} x {count}")
            row = {"type": constraint_type.name, "group": constraint_type.group,
                   "constraints": count,
                   "model_cost": cases.get_model_cost(constraint_type) * count}
            case = cases.build_constraint_case(constraint_type, count)
            refusal_code = _try_build(case)
            if refusal_code is None and _is_past_budget(case):
                refusal_code = "cost"
            if refusal_code is not None:
                row_list.append({**row, "compiled": False, "error": refusal_code})
                break
            row_list.append({**row, "compiled": True, **time_authorization(run, case)})

    return row_list


def measure_arrays(run):
    """Authorization against arrays of strings (and address lists) and their items."""
    row_list = []
    for constraint_type in cases.ARRAY_TYPE_LIST:
        for array_count in run.grid(ARRAY_COUNT_LIST):
            row = {"type": constraint_type.name, "arrays": array_count,
                   "model_cost": cases.get_model_cost(constraint_type) * array_count}
            refusal_code = _try_build(cases.build_array_case(constraint_type, array_count, 1))
            if refusal_code is not None:
                log(f"arrays: {constraint_type.name} x {array_count}: {refusal_code}")
                row_list.append({**row, "items": None, "compiled": False,
                                 "error": refusal_code})
                break

            for item_count in run.grid(ITEM_COUNT_LIST):
                log(f"arrays: {constraint_type.name} x {array_count}, {item_count} items")
                case = cases.build_array_case(constraint_type, array_count,
                                              item_count).build_token()
                row_list.append({**row, "items": item_count, "compiled": True,
                                 **time_authorization(run, case)})

    return row_list


def measure_tools(run):
    """Authorization against the number of tools of the grant."""
    row_list = []
    for tool_count in run.grid(TOOL_COUNT_LIST):
        log(f"tools: {tool_count}")
        case = cases.build_tools_case(tool_count).build_token()
        row_list.append({"tools": tool_count, **time_authorization(run, case)})
    return row_list


def measure_blocks(run):
    """Authorization against the number of blocks."""
    row_list = []
    for block_count in run.grid(BLOCK_COUNT_LIST):
        log(f"blocks: {block_count}")
        case = cases.build_blocks_case(block_count).build_token()
        row_list.append({"blocks": block_count, **time_authorization(run, case)})
    return row_list


def _get_verification_row(run, block_count):
    """Return the verification row of a token of block_count blocks."""
    public_key = cases.ROOT_KEY_PAIR.public_key
    token = cases.build_blocks_case(block_count).build_token().token
    token_b64 = token.to_base64()
    rs.verify_token(token_b64, cases.ISSUER_BY_KEY_ID_DICT, cases.SERVER_NAME,
                    cases.RESOURCE_URI, cases.NOW)
    return {
        "blocks": block_count,
        "timings": {
            "from_base64": run.time(lambda: Biscuit.from_base64(token_b64, public_key)),
            "verify_token": run.time(lambda: rs.verify_token(
                token_b64, cases.ISSUER_BY_KEY_ID_DICT, cases.SERVER_NAME, cases.RESOURCE_URI,
                cases.NOW)),
        },
        "size": get_size(token),
    }


def measure_verification(run):
    """Verification of a base64 token against the number of blocks."""
    row_list = []
    for block_count in run.grid(BLOCK_COUNT_LIST):
        log(f"verification: {block_count} blocks")
        row_list.append(_get_verification_row(run, block_count))
    return row_list


def _get_writing_row(run, tool_count, constraint_count):
    """Return the writing row of tool_count tools of constraint_count constraints."""
    private_key = cases.ROOT_KEY_PAIR.private_key
    policy_list, schema_by_tool_dict = cases.build_grant_policies(tool_count, constraint_count)
    builder = cases.build_grant_builder(policy_list, schema_by_tool_dict)
    token = builder.build(private_key)
    block = cv.compile_caveat_block(policy_list, schema_by_tool_dict)
    return {
        "tools": tool_count,
        "constraints_per_tool": constraint_count,
        "timings": {
            "compile_grant": run.time(lambda: cv.compile_grant_block(
                policy_list, schema_by_tool_dict, expires_at=cases.EXPIRES_AT,
                user=cases.USER)),
            "compile_caveat": run.time(lambda: cv.compile_caveat_block(
                policy_list, schema_by_tool_dict)),
            "sign": run.time(lambda: builder.build(private_key)),
            "append": run.time(lambda: token.append(block)),
        },
        "size": get_size(token),
        "size_with_caveat": get_size(token.append(block)),
    }


def measure_writing(run):
    """Compiling, signing and appending against tools and constraints per tool."""
    row_list = []
    for tool_count in run.grid(WRITING_TOOL_COUNT_LIST):
        for constraint_count in run.grid(WRITING_CONSTRAINT_COUNT_LIST):
            log(f"writing: {tool_count} tools x {constraint_count} constraints")
            row_list.append(_get_writing_row(run, tool_count, constraint_count))
    return row_list


def _get_refusal_row(run, failed_count):
    """Return the refusal row of a call failing failed_count constraints."""
    case = cases.build_constraint_case(cases.TYPE_BY_NAME["equals"], REFUSAL_CONSTRAINT_COUNT,
                                       failed_count).build_token()
    error = _get_denial(case, case.denied_arguments)
    failed_check_list = rs.get_failed_check_list(error, case.token, cases.SERVER_NAME,
                                                 case.tool_name, case.denied_arguments,
                                                 case.schema_dict)
    if len(failed_check_list) != failed_count:
        raise RuntimeError(f"{len(failed_check_list)} failed checks, not {failed_count}")

    def get_reason():
        return rs.get_denial_reason(error, case.token, cases.SERVER_NAME, case.tool_name,
                                    case.denied_arguments, case.schema_dict)

    return {
        "constraints": REFUSAL_CONSTRAINT_COUNT,
        "failed": failed_count,
        "reason_length": len(get_reason()),
        "timings": {"reason": run.time(get_reason)},
    }


def measure_refusal(run):
    """The denial reason against the number of failed constraints."""
    row_list = []
    for failed_count in run.grid(FAILED_COUNT_LIST):
        log(f"refusal: {failed_count} failed")
        row_list.append(_get_refusal_row(run, failed_count))
    return row_list


def _get_listing_row(run, tool_count, constraint_count):
    """Return the listing row of tool_count tools of constraint_count constraints."""
    policy_list, schema_by_tool_dict = cases.build_grant_policies(tool_count, constraint_count)
    token = cases.build_token(policy_list, schema_by_tool_dict)
    tool_dict_list = [{"name": tool_name, "description": "A tool of the benchmark.",
                       "inputSchema": schema_dict}
                      for (_, tool_name), schema_dict in schema_by_tool_dict.items()]
    return {
        "tools": tool_count,
        "constraints_per_tool": constraint_count,
        "timings": {
            "annotate": run.time(lambda: listing.annotate_tool_list(
                token, cases.SERVER_NAME, tool_dict_list)),
        },
    }


def measure_listing(run):
    """`annotate_tool_list` against tools and constraints per tool."""
    row_list = []
    for tool_count in run.grid(WRITING_TOOL_COUNT_LIST):
        for constraint_count in run.grid(LISTING_CONSTRAINT_COUNT_LIST):
            log(f"listing: {tool_count} tools x {constraint_count} constraints")
            row_list.append(_get_listing_row(run, tool_count, constraint_count))
    return row_list


def load_fresh_dictionary():
    """Return the dictionary the library's generator writes for the current compiler."""
    spec = importlib.util.spec_from_file_location("generate_dictionary",
                                                  DICTIONARY_GENERATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_dictionary()


def _deflate_length(data, dictionary):
    """Return the bytes of the raw DEFLATE stream of data with a dictionary."""
    compressor = zlib.compressobj(compression.COMPRESSION_LEVEL, zlib.DEFLATED, -15,
                                  zdict=dictionary)
    return len(compressor.compress(data) + compressor.flush())


def _get_compression_row(run, grid_name, count, token, fresh_dictionary):
    """Return the compression row of one token of the blocks or tools grid."""
    public_key = cases.ROOT_KEY_PAIR.public_key
    token_b64 = token.to_base64()
    compressed_text = compression.compress_token(token)
    if compression.decompress_token(compressed_text) != token.to_bytes():
        raise RuntimeError("the compressed form does not read back")

    def verify(text):
        return rs.verify_token(text, cases.ISSUER_BY_KEY_ID_DICT, cases.SERVER_NAME,
                               cases.RESOURCE_URI, cases.NOW)

    verify(token_b64)
    verify(compressed_text)
    size_dict = get_size(token)
    fresh_bytes = _deflate_length(token.to_bytes(), fresh_dictionary)
    return {
        "grid": grid_name,
        "count": count,
        "timings": {
            "compress": run.time(lambda: compression.compress_token(token)),
            "decompress_from_bytes": run.time(lambda: Biscuit.from_bytes(
                compression.decompress_token(compressed_text), public_key)),
            "from_base64": run.time(lambda: Biscuit.from_base64(token_b64, public_key)),
            "verify_token_plain": run.time(lambda: verify(token_b64)),
            "verify_token_compressed": run.time(lambda: verify(compressed_text)),
        },
        "size": size_dict,
        "fresh_dictionary_bytes": fresh_bytes,
    }


def measure_compression(run):
    """Compressing and reading the tokens of the blocks and tools grids and of real schemas."""
    fresh_dictionary = load_fresh_dictionary()
    row_list = []
    for grid_name, count_list, build in [
            ("blocks", BLOCK_COUNT_LIST,
             lambda count: cases.build_blocks_case(count).build_token().token),
            ("tools", TOOL_COUNT_LIST,
             lambda count: cases.build_tools_case(count).build_token().token),
            ("agentdojo", AGENTDOJO_TOOL_COUNT_LIST, cases.build_agentdojo_token)]:
        for count in run.grid(count_list):
            log(f"compression: {count} {grid_name}")
            row_list.append(_get_compression_row(run, grid_name, count, build(count),
                                                 fresh_dictionary))
    return row_list


def get_dictionary_staleness(compression_row_list):
    """Return how much better a freshly generated dictionary compresses the grid tokens.

    Returns:
        dict: `fresh_over_frozen`, the geometric mean of the fresh stream's
        bytes over the frozen one's (below 1: the fresh one is better);
        `small_fresh_over_frozen`, the lowest such ratio among the small
        tokens (at most `SMALL_TOKEN_MAX_COUNT` tools or blocks), and
        `small_token`, which one (`grid`, `count`); `stale`, whether the
        fresh one is better by more than `STALE_DICTIONARY_GAP` on the mean
        or on a small token.
    """
    def get_ratio(row):
        return row["fresh_dictionary_bytes"] / row["size"]["compressed_bytes"]

    ratio = statistics.geometric_mean(get_ratio(row) for row in compression_row_list)
    small_row = min((row for row in compression_row_list
                     if row["count"] <= SMALL_TOKEN_MAX_COUNT), key=get_ratio)
    small_ratio = get_ratio(small_row)
    return {"version": compression.VERSION, "fresh_over_frozen": ratio,
            "small_fresh_over_frozen": small_ratio,
            "small_token": {"grid": small_row["grid"], "count": small_row["count"]},
            "stale": min(ratio, small_ratio) < 1 - STALE_DICTIONARY_GAP}


def _get_line(point_list):
    """Return the least-squares (slope, intercept) of (x, y) points, or None for fewer than two."""
    if len(point_list) < 2:
        return None
    mean_x = sum(x for x, _ in point_list) / len(point_list)
    mean_y = sum(y for _, y in point_list) / len(point_list)
    denominator = sum((x - mean_x) ** 2 for x, _ in point_list)
    slope = sum((x - mean_x) * (y - mean_y) for x, y in point_list) / denominator
    return slope, mean_y - slope * mean_x


def _get_points(row_list, x_key, timing_name, **filter_dict):
    """Return (x, median) of the compiled rows matching filter_dict."""
    return [(row[x_key], row["timings"][timing_name]["median_us"]) for row in row_list
            if row["compiled"] and all(row[key] == value for key, value in filter_dict.items())]


def _divide(numerator, denominator):
    """Return numerator / denominator, or None if either is None."""
    return None if numerator is None or denominator is None else numerator / denominator


def get_cost_model(constraint_row_list, array_row_list):
    """Compare the measured cost of patterns with the profile's cost model."""
    baseline_line = _get_line(_get_points(constraint_row_list, "constraints",
                                          "authorize_allowed", type="equals"))
    row_list = []
    for constraint_type in cases.PATTERN_TYPE_LIST:
        point_list = _get_points(constraint_row_list, "constraints", "authorize_allowed",
                                 type=constraint_type.name)
        line = _get_line(point_list)
        if line is None or baseline_line is None:
            continue
        model_us = cases.get_model_cost(constraint_type) / 100
        pattern_slope = line[0] - baseline_line[0]
        largest_count, largest_us = max(point_list)
        largest_pattern_us = largest_us - (baseline_line[1] + baseline_line[0] * largest_count)
        row_list.append({
            "type": constraint_type.name,
            "pattern_length": cases.get_pattern_length(constraint_type),
            "model_us": model_us,
            "slope_us": line[0],
            "pattern_slope_us": pattern_slope,
            "ratio": pattern_slope / model_us,
            "largest_block": {"constraints": largest_count,
                              "model_us": model_us * largest_count,
                              "measured_us": largest_us,
                              "pattern_us": largest_pattern_us,
                              "ratio": largest_pattern_us / (model_us * largest_count)},
        })

    for constraint_type in cases.ARRAY_TYPE_LIST:
        line = _get_line(_get_points(array_row_list, "items", "authorize_allowed",
                                     type=constraint_type.name, arrays=1))
        projection_line = _get_line(_get_points(array_row_list, "items", "projection",
                                                type=constraint_type.name, arrays=1))
        if line is None:
            continue
        model_item_us = cases.get_model_cost(constraint_type) / 100 / cv.DEFAULT_MAX_ITEMS
        if constraint_type.name == "email_list_in_domain":
            # one pattern on one string, whatever its addresses
            model_item_us = None
        item_slope = line[0] - projection_line[0]
        row_list.append({
            "type": constraint_type.name,
            "pattern_length": cases.get_pattern_length(constraint_type),
            "model_item_us": model_item_us,
            "slope_us": line[0],
            "projection_slope_us": projection_line[0],
            "item_slope_us": item_slope,
            "ratio": _divide(item_slope, model_item_us),
        })

    return {"baseline_slope_us": baseline_line and baseline_line[0], "rows": row_list}


MEASURE_FUNCTION_BY_NAME = {
    "verification": measure_verification,
    "constraints": measure_constraints,
    "arrays": measure_arrays,
    "tools": measure_tools,
    "blocks": measure_blocks,
    "writing": measure_writing,
    "refusal": measure_refusal,
    "listing": measure_listing,
    "compression": measure_compression,
}


def run_benchmarks(machine_name, measure_name_list, is_quick=False):
    """Run the measures and return the results."""
    settings = QUICK_SETTINGS if is_quick else FULL_SETTINGS
    run = Run(settings, is_quick)
    result_dict = {"metadata": get_metadata(machine_name, settings), "quick": is_quick,
                   "limits": {"authorizer_max_time_us": DEFAULT_LIMIT_US,
                              "benchmark_max_time_us": MAX_TIME / timedelta(microseconds=1),
                              "header_limit": HEADER_LIMIT,
                              "max_pattern_cost": cv.MAX_PATTERN_COST,
                              "pattern_base_cost": cv.PATTERN_BASE_COST,
                              "pattern_character_cost": cv.PATTERN_CHARACTER_COST,
                              "default_max_items": cv.DEFAULT_MAX_ITEMS},
                   "measures": {}}
    for name in measure_name_list:
        result_dict["measures"][name] = MEASURE_FUNCTION_BY_NAME[name](run)

    add_derived_results(result_dict)
    return result_dict


def add_derived_results(result_dict):
    """Compute the cost model and the dictionary staleness from the measures present."""
    measure_dict = result_dict["measures"]
    if "constraints" in measure_dict:
        result_dict["cost_model"] = get_cost_model(measure_dict["constraints"],
                                                   measure_dict.get("arrays", []))
    if "compression" in measure_dict:
        result_dict["dictionary_staleness"] = get_dictionary_staleness(
            measure_dict["compression"])


def merge_results(old_dict, new_dict):
    """Return old_dict with the measures of new_dict in place of its own.

    `reruns` lists the measures run again, each time with the metadata of
    that run; the derived results are computed again.
    """
    merged_dict = dict(old_dict)
    merged_dict["measures"] = {**old_dict["measures"], **new_dict["measures"]}
    merged_dict["limits"] = {**old_dict["limits"], **new_dict["limits"]}
    merged_dict["reruns"] = [*old_dict.get("reruns", []),
                             {"measures": list(new_dict["measures"]),
                              "metadata": new_dict["metadata"]}]
    add_derived_results(merged_dict)
    return merged_dict


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--machine", default=None,
                        help="short name of the machine, the results' directory")
    parser.add_argument("--quick", action="store_true",
                        help="first two values of each grid, few repeats (smoke run)")
    parser.add_argument("--only", choices=MEASURE_LIST, action="append",
                        help="run only this measure (repeatable)")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args()
    if args.machine is None and not args.quick:
        parser.error("--machine is required for a full run")

    machine_name = args.machine or "quick"
    result_dict = run_benchmarks(machine_name, args.only or MEASURE_LIST, args.quick)
    output_path = args.output_dir / machine_name / "overhead.json"
    if args.only and output_path.exists():
        result_dict = merge_results(json.loads(output_path.read_text()), result_dict)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result_dict, indent=1) + "\n")
    log(f"written: {output_path}")


if __name__ == "__main__":
    main()
