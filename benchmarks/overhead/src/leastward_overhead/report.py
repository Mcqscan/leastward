"""Tables and plots of the overhead benchmarks' results.

Turns one machine's `overhead.json` (written by `run`) into the tables of the
project's README and, optionally, three plots: authorization time against
constraints, against blocks and tools, and token size against blocks and
constraints.

Implementation details:
    - the tables go between markers in the README (`update_readme`), so a
      rerun updates them and leaves the text around them (the conclusions)
      as written.
    - times are medians (`format_time`); the spread (interquartile range)
      is in the JSON. `!` marks a value over its limit: a single
      authorization over the default authorizer limit (the run's
      `ts.AUTHORIZER_MAX_TIME`), a header line over 8190 bytes.
    - sizes are given plain and compressed (`format_sizes`).
    - plots (`--plots`, `write_plots`) need the `plots` dependency group
      (matplotlib).

Usage tips:
    uv run python -m leastward_overhead.report --machine laptop-i7-10750h
    uv run --group plots python -m leastward_overhead.report --machine laptop-i7-10750h --plots
"""

import argparse
import json
from pathlib import Path

from leastward_overhead.run import DEFAULT_OUTPUT_DIR

README_PATH = Path(__file__).resolve().parents[2] / "README.md"
START_MARKER = "<!-- results:start -->"
END_MARKER = "<!-- results:end -->"

AUTHORIZATION_COLUMN_LIST = [
    ("projection", "projection"),
    ("authorize_allowed", "`ts.authorize_call` allowed"),
    ("authorize_denied", "denied"),
    ("authorize_denied_with_reason", "`rs.authorize_call` denied, with reason"),
    ("decide_allowed", "`rs.decide_call` allowed"),
    ("decide_denied", "denied"),
]
TABLE_CONSTRAINT_COUNT = 8

SERIES_COLOR_LIST = ["#2a78d6", "#eb6834"]
INK_COLOR = "#52514e"
GRID_COLOR = "#e4e3df"
LIMIT_COLOR = "#8a8984"


def format_time(stats, limit_us=None):
    """Return a median as µs below 1 ms, else as ms, marked `!` over limit_us."""
    median_us = stats["median_us"]
    text = f"{median_us:.0f} µs" if median_us < 1000 else f"{median_us / 1000:.2f} ms"
    if limit_us is not None and median_us > limit_us:
        text += " !"
    return text


def format_size(size_dict, header_limit, prefix=""):
    """Return a token's size: bytes, and the header line marked over its limit.

    `prefix` "compressed_" gives the compressed form's.
    """
    header_line = size_dict[f"{prefix}header_line"]
    mark = " !" if header_line > header_limit else ""
    return f"{size_dict[f'{prefix}bytes']} B", f"{header_line}{mark}"


def format_sizes(size_dict, header_limit):
    """Return the plain bytes and header line, then the compressed ones.

    The compressed form is `leastward.compression`'s.
    """
    return [*format_size(size_dict, header_limit),
            *format_size(size_dict, header_limit, "compressed_")]


SIZE_HEADER_LIST = ["token", "header line", "compressed", "header line"]


def make_table(header_list, row_list):
    """Return a Markdown table."""
    line_list = ["| " + " | ".join(header_list) + " |",
                 "| " + " | ".join("---" for _ in header_list) + " |"]
    line_list += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in row_list]
    return "\n".join(line_list)


# timings that are one authorization, which the default time limit bounds
SINGLE_AUTHORIZATION_SET = {"authorize_allowed", "authorize_denied",
                            "authorize_denied_with_reason"}


def _authorization_cells(row, limit_us):
    """Return the timing cells of an authorization row, `!` on single authorizations.

    A single authorization (`ts.authorize_call`, `rs.authorize_call`) over
    the default authorizer limit is marked, not `rs.decide_call`, which
    runs two.
    """
    return [format_time(row["timings"][name],
                        limit_us if name in SINGLE_AUTHORIZATION_SET else None)
            for name, _ in AUTHORIZATION_COLUMN_LIST]


def _authorization_headers():
    """Return the headers of the timing cells."""
    return [label for _, label in AUTHORIZATION_COLUMN_LIST]


def render_metadata(result):
    """Return the description of the run: machine, versions, settings.

    Measures run again later (`reruns` of the JSON) are named after it,
    with their commit and date, and their biscuit-rust version when it
    differs.
    """
    metadata = result["metadata"]
    machine = metadata["machine"]
    version_dict = metadata["versions"]
    memory = machine["memory_bytes"]
    memory_text = f"{memory / 2**30:.0f} GiB" if memory else "unknown"
    commit = (metadata["git"]["commit"] or "")[:7]
    dirty_text = " (uncommitted changes)" if metadata["git"]["dirty"] else ""
    settings = metadata["settings"]
    machine_text = (f"Machine `{machine['name']}`: {machine['cpu']}, "
                    f"{machine['logical_cpus']} logical CPUs, {memory_text}, "
                    f"governor `{machine['cpu_governor']}`; {metadata['os']['platform']}; "
                    f"{metadata['python']['implementation']} {metadata['python']['version']}; "
                    f"leastward {version_dict['leastward']} at `{commit}`{dirty_text}, "
                    f"biscuit-rust {version_dict['biscuit_rust']}; {metadata['date']}.")
    rerun_text = "".join(
        f" Rerun at `{(rerun['metadata']['git']['commit'] or '')[:7]}`"
        f"{' (uncommitted changes)' if rerun['metadata']['git']['dirty'] else ''}"
        f"{_get_rerun_biscuit_text(rerun, version_dict)}, "
        f"{rerun['metadata']['date']}: {', '.join(rerun['measures'])}."
        for rerun in result.get("reruns", []))
    machine_text += rerun_text
    limit_ms = result["limits"]["authorizer_max_time_us"] / 1000
    settings_text = (f"Medians of {settings['repeat']} runs of at least "
                     f"{settings['min_time'] * 1000:.0f} ms each, after a warm-up; spreads "
                     "(quartiles, min, max) in the JSON. `!`: one authorization over the default "
                     f"authorizer time limit ({limit_ms:.0f} ms), or a header line over 8190 "
                     "bytes.")
    return f"{machine_text}\n\n{settings_text}"


def _get_rerun_biscuit_text(rerun, version_dict):
    version = rerun["metadata"]["versions"]["biscuit_rust"]
    return "" if version == version_dict["biscuit_rust"] else f" on biscuit-rust {version}"


def render_verification(result):
    header_limit = result["limits"]["header_limit"]
    row_list = []
    for row in result["measures"]["verification"]:
        row_list.append([row["blocks"], *format_sizes(row["size"], header_limit),
                         format_time(row["timings"]["from_base64"]),
                         format_time(row["timings"]["verify_token"])])
    return make_table(["blocks", *SIZE_HEADER_LIST, "`Biscuit.from_base64`",
                       "`rs.verify_token`"], row_list)


def render_constraint_grid(result):
    limit_us = result["limits"]["authorizer_max_time_us"]
    row_list = result["measures"]["constraints"]
    count_list = sorted({row["constraints"] for row in row_list
                         if row["constraints"] <= 64 and row["compiled"]})
    type_list = list(dict.fromkeys(row["type"] for row in row_list))
    table_row_list = []
    for type_name in type_list:
        by_count = {row["constraints"]: row for row in row_list if row["type"] == type_name}
        cell_list = [format_time(by_count[count]["timings"]["authorize_allowed"], limit_us)
                     if count in by_count and by_count[count]["compiled"] else ""
                     for count in count_list]
        largest = max((row for row in by_count.values() if row["compiled"]),
                      key=lambda row: row["constraints"])
        refused = [row for row in by_count.values() if not row["compiled"]]
        if largest["constraints"] in count_list:
            limit_text = ""
        else:
            limit_text = (f"{largest['constraints']}: "
                          f"{format_time(largest['timings']['authorize_allowed'], limit_us)}")
        if refused:
            limit_text += f"; {refused[0]['constraints']}: `{refused[0]['error']}`"
        table_row_list.append([f"`{type_name}`", *cell_list, limit_text])
    return make_table(["type", *[str(count) for count in count_list],
                       "largest compiled; first refused"], table_row_list)


def render_constraint_detail(result):
    limit_us = result["limits"]["authorizer_max_time_us"]
    table_row_list = []
    for row in result["measures"]["constraints"]:
        if row["constraints"] == TABLE_CONSTRAINT_COUNT and row["compiled"]:
            table_row_list.append([f"`{row['type']}`", *_authorization_cells(row, limit_us)])
    return make_table(["type", *_authorization_headers()], table_row_list)


def render_arrays(result):
    limit_us = result["limits"]["authorizer_max_time_us"]
    row_list = result["measures"]["arrays"]
    item_list = sorted({row["items"] for row in row_list if row["items"] is not None})
    table_row_list = []
    for row in row_list:
        if not row["compiled"]:
            table_row_list.append([f"`{row['type']}`", row["arrays"],
                                   f"`{row['error']}`", *[""] * (len(item_list) - 1)])
            continue
        if row["items"] != item_list[0]:
            continue
        cell_list = [format_time(other["timings"]["authorize_allowed"], limit_us)
                     for item_count in item_list for other in row_list
                     if other["type"] == row["type"] and other["arrays"] == row["arrays"]
                     and other["items"] == item_count]
        table_row_list.append([f"`{row['type']}`", row["arrays"], *cell_list])
    return make_table(["type", "arrays", *[f"{count} item{'s' if count > 1 else ''}" for count in item_list]],
                      table_row_list)


def render_scaling(result, measure_name, key):
    limit_us = result["limits"]["authorizer_max_time_us"]
    header_limit = result["limits"]["header_limit"]
    table_row_list = []
    for row in result["measures"][measure_name]:
        table_row_list.append([row[key], *format_sizes(row["size"], header_limit),
                               *_authorization_cells(row, limit_us)])
    return make_table([key, *SIZE_HEADER_LIST, *_authorization_headers()], table_row_list)


def render_writing(result):
    table_row_list = []
    for row in result["measures"]["writing"]:
        timing_dict = row["timings"]
        table_row_list.append([
            row["tools"], row["constraints_per_tool"],
            format_time(timing_dict["compile_grant"]), format_time(timing_dict["compile_caveat"]),
            format_time(timing_dict["sign"]), format_time(timing_dict["append"]),
            f"{row['size']['bytes']} B", f"{row['size']['compressed_bytes']} B",
            f"{row['size_with_caveat']['bytes']} B",
            f"{row['size_with_caveat']['compressed_bytes']} B",
        ])
    return make_table(["tools", "constraints per tool", "`compile_grant_block`",
                       "`compile_caveat_block`", "sign", "append", "token", "compressed",
                       "with the caveat block", "compressed"], table_row_list)


def render_size(result):
    header_limit = result["limits"]["header_limit"]
    row_list = result["measures"]["constraints"]
    type_list = ["equals", "email_in_domain"]
    count_list = sorted({row["constraints"] for row in row_list
                         if row["type"] in type_list and row["compiled"]})
    table_row_list = []
    for count in count_list:
        cell_list = []
        for type_name in type_list:
            match_list = [row for row in row_list if row["type"] == type_name
                          and row["constraints"] == count and row["compiled"]]
            cell_list += (format_sizes(match_list[0]["size"], header_limit) if match_list
                          else ["", "", "", ""])
        table_row_list.append([count, *cell_list])
    return make_table(["constraints", "`equals` token", "header line", "compressed",
                       "header line", "`email_in_domain` token", "header line", "compressed",
                       "header line"], table_row_list)


COMPRESSION_COLUMN_LIST = [
    ("compress", "`compress_token`"),
    ("decompress_from_bytes", "`decompress_token`, `Biscuit.from_bytes`"),
    ("from_base64", "`Biscuit.from_base64` (plain)"),
    ("verify_token_plain", "`rs.verify_token`, plain"),
    ("verify_token_compressed", "compressed"),
]


GRID_LABEL_BY_NAME = {"blocks": "blocks", "tools": "tools", "agentdojo": "AgentDojo tools"}


def render_compression(result):
    header_limit = result["limits"]["header_limit"]
    table_row_list = []
    for row in result["measures"]["compression"]:
        size_dict = row["size"]
        table_row_list.append([
            f"{row['count']} {GRID_LABEL_BY_NAME[row['grid']]}",
            *format_sizes(size_dict, header_limit),
            f"{size_dict['bytes'] / size_dict['compressed_bytes']:.1f}",
            *[format_time(row["timings"][name]) for name, _ in COMPRESSION_COLUMN_LIST],
        ])
    staleness = result["dictionary_staleness"]
    small_token = staleness["small_token"]
    verdict = ("more than 10% better on the mean or on a small token: time to cut a new "
               "version of the compressed form" if staleness["stale"]
               else "within 10% on the mean and on every small token: the frozen dictionary "
                    "is current")
    staleness_text = (f"A dictionary generated now from the current compiler gives "
                      f"{staleness['fresh_over_frozen']:.3f} of the bytes of dictionary "
                      f"{staleness['version']} on these tokens (geometric mean), and "
                      f"{staleness['small_fresh_over_frozen']:.3f} on the small token it "
                      f"compresses best (`{small_token['grid']}` grid, {small_token['count']}; small: "
                      f"at most two tools or blocks): {verdict}.")
    return "\n\n".join([
        make_table(["grid point", *SIZE_HEADER_LIST, "ratio",
                    *[label for _, label in COMPRESSION_COLUMN_LIST]], table_row_list),
        staleness_text,
    ])


def render_recognition(result):
    row_list = []
    for row in result["measures"]["recognition"]:
        timing_dict = row["timings"]
        label = GRID_LABEL_BY_NAME.get(row["grid"], f"`{row['grid']}`")
        row_list.append([f"{row['count']} {label}", row["blocks"], row["statements"],
                         f"{row['size']['bytes']} B",
                         format_time(timing_dict["from_base64"]),
                         format_time(timing_dict["verify_token"]),
                         format_time(timing_dict["read_blocks"]),
                         f"{timing_dict['read_blocks']['median_us'] / row['statements']:.0f} µs"])
    return make_table(["token", "blocks", "statements", "size", "`Biscuit.from_base64`",
                       "`rs.verify_token`", "`read_blocks`", "per statement"], row_list)


def render_token_cache(result):
    row_list = []
    for row in result["measures"]["token_cache"]:
        timing_dict = row["timings"]
        label = GRID_LABEL_BY_NAME.get(row["grid"], f"`{row['grid']}`")
        memory_per_byte = row["memory_per_byte"]
        ratio = timing_dict["verify_token"]["median_us"] / timing_dict["hit"]["median_us"]
        row_list.append([f"{row['count']} {label}", f"{row['size']['bytes']} B",
                         f"{row['size']['compressed_bytes']} B",
                         format_time(timing_dict["verify_token"]),
                         format_time(timing_dict["hit"]),
                         format_time(timing_dict["hit_compressed"]), f"{ratio:.0f}",
                         "n/a" if memory_per_byte is None else f"{memory_per_byte:.1f}"])
    return make_table(["token", "size", "compressed", "`rs.verify_token`", "hit, plain",
                       "hit, compressed", "ratio (plain)", "heap bytes per byte"], row_list)


CALL_COST_KIND_LABEL_BY_NAME = {
    "input": "one string under one check",
    "items": "one array past its item bound (20)",
    "blocks": "the largest string block, repeated in caveat blocks",
}


def render_call_cost(result):
    max_cost_us = result["limits"]["max_authorization_cost"] / 100
    row_list = []
    for row in result["measures"]["call_cost"]:
        model_us = row["model_us"]
        if row["timings"] is None:
            measured_text, ratio = "", ""
            decision_text = f"token refused: `{row['decision']}` ({row['token_bytes']} B)"
        else:
            measured_us = row["timings"]["authorize"]["median_us"]
            measured_text = format_time(row["timings"]["authorize"])
            ratio = _format_ratio(measured_us / model_us) if model_us else ""
            decision_text = row["decision"]
        row_list.append([CALL_COST_KIND_LABEL_BY_NAME[row["kind"]], f"`{row['case']}`",
                         row["blocks"], row["values"], row["bytes"],
                         f"{model_us / 1000:.2f} ms", measured_text, ratio, decision_text])
    intro = (f"The cost the core prices a call at (`MAX_AUTHORIZATION_COST`: "
             f"{max_cost_us / 1000:.0f} ms of model), against `ts.authorize_call`, which "
             "does not price it; `rs.decide_call`'s decision, `cost` past the bound:")
    return "\n\n".join([intro, make_table(
        ["call", "check", "blocks", "values", "bytes", "model", "measured",
         "measured / model", "`rs.decide_call`"], row_list)])


def render_budgets(result):
    row_list = []
    for row in result["measures"]["budgets"]:
        unbudgeted_us = row["timings"]["unbudgeted"]["median_us"]
        budgeted_us = row["timings"]["budgeted"]["median_us"]
        row_list.append([row["blocks"], row["tools"], row["entries"],
                         format_time(row["timings"]["unbudgeted"]),
                         format_time(row["timings"]["budgeted"]),
                         f"{budgeted_us - unbudgeted_us:.0f} µs"])
    return make_table(["blocks", "tools", "budget entries", "without budgets",
                       "with budgets", "difference"], row_list)


def render_refusal(result):
    table_row_list = [[row["failed"], row["reason_length"], format_time(row["timings"]["reason"])]
                      for row in result["measures"]["refusal"]]
    return make_table(["failed constraints (of 16)", "reason characters",
                       "`rs.get_denial_reason`"], table_row_list)


def render_listing(result):
    table_row_list = [[row["tools"], row["constraints_per_tool"],
                       format_time(row["timings"]["annotate"])]
                      for row in result["measures"]["listing"]]
    return make_table(["tools", "constraints per tool", "`annotate_tool_list`"], table_row_list)


def _format_us(value):
    return "" if value is None else f"{value:.1f}"


def _format_ratio(value):
    return "" if value is None else f"{value:.2f}"


def render_cost_model(result):
    cost_model = result["cost_model"]
    string_row_list, array_row_list = [], []
    for row in cost_model["rows"]:
        if "largest_block" in row:
            largest = row["largest_block"]
            string_row_list.append([
                f"`{row['type']}`", row["pattern_length"], _format_us(row["model_us"]),
                _format_us(row["pattern_slope_us"]), _format_ratio(row["ratio"]),
                largest["constraints"], f"{largest['model_us'] / 1000:.2f} ms",
                f"{largest['pattern_us'] / 1000:.2f} ms",
                f"{largest['measured_us'] / 1000:.2f} ms", _format_ratio(largest["ratio"]),
            ])
        else:
            array_row_list.append([
                f"`{row['type']}`", row["pattern_length"], _format_us(row["model_item_us"]),
                _format_us(row["item_slope_us"]), _format_ratio(row["ratio"]),
            ])
    string_intro = ("Patterns on strings; per constraint, beyond a check without pattern "
                    f"(`equals`: {_format_us(cost_model['baseline_slope_us'])} µs per "
                    "constraint):")
    return "\n\n".join([
        string_intro,
        make_table(["type", "pattern characters", "model per constraint (µs)",
                    "measured per constraint (µs)", "measured / model",
                    "largest block (constraints)", "its model cost", "measured pattern part",
                    "measured authorization", "measured / model"], string_row_list),
        "Patterns on the items of one array; per item, beyond the projection of the item:",
        make_table(["type", "pattern characters", "model per item (µs)",
                    "measured per item (µs)", "measured / model"], array_row_list),
    ])


def render_tables(result):
    """Return the Markdown of every table."""
    section_list = [
        ("Run", render_metadata),
        ("Verification against blocks", render_verification),
        ("Authorization against constraints in one block (`ts.authorize_call`, allowed)",
         render_constraint_grid),
        (f"Authorization at {TABLE_CONSTRAINT_COUNT} constraints, every timing",
         render_constraint_detail),
        ("Authorization against arrays of strings and items (`ts.authorize_call`, allowed)",
         render_arrays),
        ("Authorization against tools per grant",
         lambda result: render_scaling(result, "tools", "tools")),
        ("Authorization against blocks",
         lambda result: render_scaling(result, "blocks", "blocks")),
        ("Writing", render_writing),
        ("Token size against constraints", render_size),
        ("Compression (blocks and tools grids, AgentDojo tools)", render_compression),
        ("Recognition of the blocks at verification", render_recognition),
        ("Token cache (`rs.verify_token`, `TokenCache`)", render_token_cache),
        ("Cost of a call", render_call_cost),
        ("Budgets (`rs.authorize_call` with a ledger, allowed)", render_budgets),
        ("Refusal reason", render_refusal),
        ("Listing", render_listing),
        ("Cost model", render_cost_model),
    ]
    part_list = []
    for title, render in section_list:
        part_list += [f"### {title}", "", render(result), ""]
    return "\n".join(part_list)


def update_readme(table_text, readme_path=README_PATH):
    """Replace the README's text between the markers by table_text.

    The markers are `START_MARKER` and `END_MARKER`; the text around them
    is left as written.
    """
    text = readme_path.read_text()
    start = text.index(START_MARKER) + len(START_MARKER)
    end = text.index(END_MARKER)
    readme_path.write_text(text[:start] + "\n\n" + table_text + "\n" + text[end:])


def _style_axes(axes, x_label, y_label):
    """Apply the shared style: log scales, recessive grid and spines."""
    from matplotlib.ticker import FuncFormatter

    axes.set_xscale("log", base=2)
    axes.set_yscale("log")
    plain_formatter = FuncFormatter(lambda value, _: f"{value:g}")
    axes.xaxis.set_major_formatter(plain_formatter)
    axes.yaxis.set_major_formatter(plain_formatter)
    axes.set_xlabel(x_label, color=INK_COLOR)
    axes.set_ylabel(y_label, color=INK_COLOR)
    axes.grid(True, color=GRID_COLOR, linewidth=0.8)
    axes.tick_params(colors=INK_COLOR, labelsize=8)
    for name in ("top", "right"):
        axes.spines[name].set_visible(False)
    for name in ("left", "bottom"):
        axes.spines[name].set_color(GRID_COLOR)


def _draw_limit(axes, value, label):
    """Draw a dashed horizontal limit with its label."""
    axes.axhline(value, color=LIMIT_COLOR, linewidth=1, linestyle="--")
    axes.annotate(label, (0.01, value), xycoords=("axes fraction", "data"),
                  textcoords="offset points", xytext=(0, 3), fontsize=7, color=INK_COLOR)


def _plot_series(axes, point_list, color, label):
    """Plot one series with markers and a direct label at its end."""
    x_list, y_list = zip(*point_list, strict=True)
    axes.plot(x_list, y_list, color=color, linewidth=2, marker="o", markersize=4)
    axes.annotate(label, (x_list[-1], y_list[-1]), textcoords="offset points",
                  xytext=(4, 0), fontsize=8, color=INK_COLOR, va="center")


def write_plots(result, output_dir):
    """Write the three PNG plots next to the JSON.

    Light background, log scales, the time and 8190-byte limits drawn as
    dashed lines. Small multiples for the constraint types (one series per
    panel), two series at most elsewhere, colors in fixed order.
    """
    import matplotlib

    matplotlib.use("Agg")
    from matplotlib import pyplot

    limit_ms = result["limits"]["authorizer_max_time_us"] / 1000
    header_limit = result["limits"]["header_limit"]
    row_list = result["measures"]["constraints"]
    type_list = list(dict.fromkeys(row["type"] for row in row_list))
    column_count = 4
    line_count = -(-len(type_list) // column_count)
    figure, axes_grid = pyplot.subplots(line_count, column_count, sharex=True, sharey=True,
                                        figsize=(12, 2.6 * line_count))
    for axes, type_name in zip(axes_grid.flat, type_list, strict=False):
        point_list = [(row["constraints"], row["timings"]["authorize_allowed"]["median_us"] / 1000)
                      for row in row_list if row["type"] == type_name and row["compiled"]]
        x_list, y_list = zip(*point_list, strict=True)
        axes.plot(x_list, y_list, color=SERIES_COLOR_LIST[0], linewidth=2, marker="o",
                  markersize=4)
        axes.set_title(type_name, fontsize=9, color=INK_COLOR)
        _style_axes(axes, "constraints", "ms")
        _draw_limit(axes, limit_ms, f"{limit_ms:.0f} ms")
        axes.label_outer()
    for axes in list(axes_grid.flat)[len(type_list):]:
        axes.set_visible(False)
    figure.suptitle("ts.authorize_call, allowed call, against constraints of one type",
                    color=INK_COLOR)
    figure.tight_layout()
    figure.savefig(output_dir / "authorization_constraints.png", dpi=120)
    pyplot.close(figure)

    figure, axes_pair = pyplot.subplots(1, 2, figsize=(11, 4), sharey=True)
    for axes, (measure_name, key) in zip(axes_pair, [("blocks", "blocks"),
                                                     ("tools", "tools")], strict=True):
        for color, (timing_name, label) in zip(
                SERIES_COLOR_LIST, [("authorize_allowed", "ts.authorize_call"),
                                    ("decide_allowed", "rs.decide_call")], strict=True):
            _plot_series(axes, [(row[key], row["timings"][timing_name]["median_us"] / 1000)
                                for row in result["measures"][measure_name]], color, label)
        _style_axes(axes, key, "ms, allowed call")
        _draw_limit(axes, limit_ms, f"{limit_ms:.0f} ms (per authorization)")
        axes.legend(["ts.authorize_call", "rs.decide_call"], fontsize=8, frameon=False)
    figure.suptitle("Authorization against blocks and tools per grant", color=INK_COLOR)
    figure.tight_layout()
    figure.savefig(output_dir / "authorization_blocks_tools.png", dpi=120)
    pyplot.close(figure)

    figure, axes_pair = pyplot.subplots(1, 2, figsize=(11, 4), sharey=True)
    form_list = [("header_line", "plain"), ("compressed_header_line", "compressed")]
    for color, (size_key, label) in zip(SERIES_COLOR_LIST, form_list, strict=True):
        _plot_series(axes_pair[0], [(row["blocks"], row["size"][size_key])
                                    for row in result["measures"]["verification"]],
                     color, label)
        _plot_series(axes_pair[1], [(row["constraints"], row["size"][size_key])
                                    for row in row_list
                                    if row["type"] == "equals" and row["compiled"]],
                     color, label)
    _style_axes(axes_pair[0], "blocks", "bytes")
    _style_axes(axes_pair[1], "equals constraints in one block", "bytes")
    for axes in axes_pair:
        _draw_limit(axes, header_limit, "8190 B header line")
    figure.suptitle("Authorization header line (Bearer token) against blocks and constraints",
                    color=INK_COLOR)
    figure.tight_layout()
    figure.savefig(output_dir / "token_size.png", dpi=120)
    pyplot.close(figure)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--machine", required=True, help="the results' directory")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--plots", action="store_true", help="also write the PNG plots")
    parser.add_argument("--readme", type=Path, default=README_PATH)
    args = parser.parse_args()

    result_dir = args.output_dir / args.machine
    result = json.loads((result_dir / "overhead.json").read_text())
    update_readme(render_tables(result), args.readme)
    if args.plots:
        write_plots(result, result_dir)


if __name__ == "__main__":
    main()
