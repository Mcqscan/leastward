"""
Intention:
    Evaluate the "thinner compiler" for the Leastward profile: instead of
    one generated Datalog check per constraint, a block carries data facts
    (one per constraint) plus a fixed rule text per constraint kind, the
    same in every block and every language. Spike on two kinds, `AtMost`
    and `EmailInDomain`, required and optional. Answer, with runnable
    evidence: does the scope rule hold (a later block cannot add facts an
    earlier block's rules read), does every case authorize as the current
    compiler does, what does it cost in token size and authorization time,
    and can a block be read back as facts rather than matched as text.

Implementation details:
    - two fixed-text designs are compared with the current compiler
      (`cv.compile_caveat_block`):
      - design A, no projection change: facts carry a constraint id;
        fixed rules derive `lw:holds(id)` when the call is for another
        tool, is a listing, or satisfies the constraint; each required
        constraint adds `check if lw:holds(id)` (the only per-constraint
        text, one integer). Optional constraints are `reject if` rules over
        the facts, as in design B.
      - design B, one projection fact added: the authorizer emits
        `mcp:arg_paths([...])`, the array of every path present in the
        call (leaves and containers; Biscuit sets cannot hold arrays).
        Every statement is fixed text: `reject if` on a violation, on a
        container at a scalar path, and, for `lw:required` paths, on a
        path absent from `mcp:arg_paths`. Listings carry no
        `mcp:arg_paths`, so no rule fires for them.
    - three parts: Datalog cases through biscuit-cli
      (`run_cli_case_list`), sizes and times (`print_size_table`), read-back
      of facts (`print_read_back`).
    - Datalog text written for biscuit-cli doubles the backslashes of
      patterns: the parser reads a doubled backslash as one and rejects a
      lone one before `.`, whereas `block_source` renders compiled patterns
      with lone backslashes (so that text does not parse back).
    - exits 1 if a case's outcome differs from the expected one.

Usage tips:
    # from the repository root
    uv run python python/leastward/scripts/thin_compiler_spike.py
"""

import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

from leastward.biscuit import (
    AuthorizationError,
    AuthorizerBuilder,
    BiscuitBuilder,
    BlockBuilder,
    Fact,
    KeyPair,
    Rule,
)
from leastward.caveats import caveats as cv
from leastward.caveats import grammars as gr
from leastward.tool_schema import tool_schema as ts

MAX_TIME = "20ms"
TIMING_RUN_COUNT = 200

# design B: every statement of a block other than its facts
FIXED_TOOL_CHECK = "check if mcp:server($s), mcp:tool($t), lw:tool($s, $t);"
FIXED_REQUIRED_RULE = ("reject if lw:required($s, $t, $p), mcp:server($s), mcp:tool($t), "
                       "mcp:arg_paths($q), !$q.contains($p);")
FIXED_RULE_BY_KIND_DICT = {
    "at_most": [
        ("reject if lw:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), "
         "mcp:arg($p, $v), !($v <= $m);"),
        ("reject if lw:at_most($s, $t, $p, $m), mcp:server($s), mcp:tool($t), "
         "mcp:arg_container($p, $k);"),
    ],
    "matches": [
        ("reject if lw:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), "
         "mcp:arg($p, $v), !$v.matches($r);"),
        ("reject if lw:matches($s, $t, $p, $r), mcp:server($s), mcp:tool($t), "
         "mcp:arg_container($p, $k);"),
    ],
}

# design A: required constraints through derived lw:holds(id)
FIXED_HOLDS_RULE_LIST = [
    ("lw:holds($i) <- lw:target($i, $s, $t), mcp:server($x), mcp:tool($y), "
     "$x != $s || $y != $t;"),
    "lw:holds($i) <- lw:target($i, $s, $t), mcp:listing(true);",
]
FIXED_HOLDS_RULE_BY_KIND_DICT = {
    "at_most": "lw:holds($i) <- lw:at_most_req($i, $s, $t, $p, $m), mcp:server($s), "
               "mcp:tool($t), mcp:arg($p, $v), $v <= $m;",
    "matches": "lw:holds($i) <- lw:matches_req($i, $s, $t, $p, $r), mcp:server($s), "
               "mcp:tool($t), mcp:arg($p, $v), $v.matches($r);",
}

SCHEMA_DICT = {"type": "object", "properties": {
    "amount": {"type": "number"},
    "to": {"type": "string"},
}}
BOUND = Decimal(100)
DOMAIN_LIST = ["foo.com"]
EMAIL_PATTERN = gr.build_email_pattern(gr.normalize_domain_list(DOMAIN_LIST), False)
SCALED_BOUND = ts.convert_leaf_value(BOUND, SCHEMA_DICT["properties"]["amount"])


def main():
    cli_path = shutil.which("biscuit")
    if cli_path is None:
        print("biscuit-cli not found on PATH", file=sys.stderr)
        return 2

    print("## Part 1: cases through biscuit-cli\n")
    failure_count = run_cli_case_list(cli_path)
    print("\n## Part 2: size and time\n")
    print_size_table()
    print("\n## Part 3: reading facts of an appended block back\n")
    print_read_back()
    return 1 if failure_count else 0


def run_cli_case_list(cli_path):
    """Run every biscuit-cli case; return the number of unexpected outcomes.

    biscuit-cli is `biscuit` on PATH, checked with 0.6.0, run with
    `--max-time 20ms` like `ts.AUTHORIZER_MAX_TIME`. Cases: the semantics
    of design B on calls, listings, `null`, containers and other tools;
    the scope rule (a holder's block forging `mcp:arg_paths`, looser
    `lw:at_most` facts or rules); the authority block's facts being read by
    the fixed rules of every later block; and design A's id collision with
    the authority block, then the same case with block-unique ids.
    """
    grant = 'right("mail", "send");\nright("mail", "read");'
    design_b_block = get_design_b_text(required=True)
    ok_call = get_call_text(50, "a@foo.com")
    case_list = [
        # design B semantics
        ("B: allowed call", grant, [design_b_block], ok_call, "allow"),
        ("B: amount over the bound", grant, [design_b_block],
         get_call_text(500, "a@foo.com"), "deny"),
        ("B: address in another domain", grant, [design_b_block],
         get_call_text(50, "a@bar.com"), "deny"),
        ("B: required argument absent", grant, [design_b_block],
         get_call_text(None, "a@foo.com"), "deny"),
        ("B: explicit null", grant, [design_b_block],
         get_call_text("null", "a@foo.com"), "deny"),
        ("B: container at a scalar path", grant, [design_b_block],
         get_call_text("container", "a@foo.com"), "deny"),
        ("B: listing", grant, [design_b_block], get_listing_text("send"), "allow"),
        ("B: other tool, not in the block's allow-list", grant, [design_b_block],
         get_call_text(None, None, tool="read"), "deny"),
        ("B optional: argument absent", grant, [get_design_b_text(required=False)],
         get_call_text(None, None), "allow"),
        ("B optional: amount over the bound", grant, [get_design_b_text(required=False)],
         get_call_text(500, None), "deny"),
        # scope rule
        ("scope: block 2 forges mcp:arg_paths for an absent argument", grant,
         [design_b_block, 'mcp:arg_paths([["amount"], ["to"]]);'],
         get_call_text(None, "a@foo.com"), "deny"),
        ("scope: block 2 adds a looser bound and a rule deriving one", grant,
         [design_b_block, (f'lw:at_most("mail", "send", ["amount"], {10**15});\n'
                           'lw:at_most($s, $t, $p, 1000000000000000) <- '
                           'lw:at_most($s, $t, $p, $m);')],
         get_call_text(500, "a@foo.com"), "deny"),
        ("scope: block 2 adds mcp:listing(true) to a call", grant,
         [design_b_block, "mcp:listing(true);"], get_call_text(500, "a@foo.com"), "deny"),
        # authority facts reach the fixed rules of later blocks
        ("authority: constraints in block 0, block 1 holds only the fixed rules",
         grant + "\n" + get_design_b_text(required=True),
         ["\n".join(FIXED_RULE_BY_KIND_DICT["at_most"])],
         get_call_text(500, "a@foo.com"), "deny"),
        # design A
        ("A: allowed call", grant, [get_design_a_text(1, 2)], ok_call, "allow"),
        ("A: address in another domain", grant, [get_design_a_text(1, 2)],
         get_call_text(50, "a@bar.com"), "deny"),
        ("A: listing", grant, [get_design_a_text(1, 2)], get_listing_text("send"), "allow"),
        ("A: id collision with the authority block (bypass)",
         grant + "\n" + get_design_a_text(1, None), [get_design_a_text(None, 1)],
         get_call_text(50, "a@bar.com"), "allow"),
        ("A: block-unique ids, same case",
         grant + "\n" + get_design_a_text(1, None), [get_design_a_text(None, 2)],
         get_call_text(50, "a@bar.com"), "deny"),
    ]

    failure_count = 0
    with tempfile.TemporaryDirectory() as tmp:
        work_path = Path(tmp)
        private_path, public_path = create_key_pair(cli_path, work_path)
        print("| Case | Expected | Outcome | Failed checks |")
        print("| --- | --- | --- | --- |")
        for name, authority, block_list, authorizer, expected in case_list:
            outcome, failed_list = run_case(cli_path, work_path, private_path, public_path,
                                            authority, block_list, authorizer)
            mark = "" if outcome == expected else " UNEXPECTED"
            failure_count += outcome != expected
            failed_text = "; ".join(failed_list) or "-"
            print(f"| {name} | {expected} | {outcome}{mark} | {failed_text} |")
    return failure_count


def get_design_b_text(required):
    """Return a design B caveat block (facts, then fixed rules) as text."""
    path_list = [["amount"], ["to"]]
    line_list = ['lw:tool("mail", "send");']
    if required:
        line_list += [f'lw:required("mail", "send", {format_path(p)});' for p in path_list]
    line_list += [
        f'lw:at_most("mail", "send", ["amount"], {SCALED_BOUND});',
        f'lw:matches("mail", "send", ["to"], {format_string(EMAIL_PATTERN)});',
        FIXED_TOOL_CHECK,
    ]
    if required:
        line_list.append(FIXED_REQUIRED_RULE)
    line_list += FIXED_RULE_BY_KIND_DICT["at_most"] + FIXED_RULE_BY_KIND_DICT["matches"]
    return "\n".join(line_list)


def get_design_a_text(at_most_id, matches_id):
    """Return a design A block with required constraints of the given ids."""
    line_list = []
    if at_most_id is not None:
        line_list += [f'lw:target({at_most_id}, "mail", "send");',
                      (f'lw:at_most_req({at_most_id}, "mail", "send", ["amount"], '
                       f'{SCALED_BOUND});')]
    if matches_id is not None:
        line_list += [f'lw:target({matches_id}, "mail", "send");',
                      (f'lw:matches_req({matches_id}, "mail", "send", ["to"], '
                       f'{format_string(EMAIL_PATTERN)});')]
    line_list += FIXED_HOLDS_RULE_LIST + list(FIXED_HOLDS_RULE_BY_KIND_DICT.values())
    line_list += [f"check if lw:holds({id_});" for id_ in (at_most_id, matches_id)
                  if id_ is not None]
    return "\n".join(line_list)


def get_call_text(amount, to, tool="send"):
    """Return authorizer text for a call; amount in units, "null" or "container"."""
    line_list = ['mcp:server("mail");', f'mcp:tool("{tool}");']
    path_list = []
    if amount == "container":
        line_list.append('mcp:arg_container(["amount"], "array");')
        line_list.append(f'mcp:arg(["amount", 0], {SCALED_BOUND // 2});')
        path_list += [["amount"], ["amount", 0]]
    elif amount == "null":
        line_list.append('mcp:arg(["amount"], null);')
        path_list.append(["amount"])
    elif amount is not None:
        line_list.append(f'mcp:arg(["amount"], {amount * 10**6});')
        path_list.append(["amount"])
    if to is not None:
        line_list.append(f'mcp:arg(["to"], "{to}");')
        path_list.append(["to"])
    line_list.append(f"mcp:arg_paths([{', '.join(format_path(p) for p in path_list)}]);")
    return "\n".join(line_list + get_policy_line_list())


def get_listing_text(tool):
    lines = ['mcp:server("mail");', f'mcp:tool("{tool}");', "mcp:listing(true);"]
    return "\n".join(lines + get_policy_line_list())


def get_policy_line_list():
    return ["allow if right($s, $t), mcp:server($s), mcp:tool($t);", "deny if true;"]


def format_path(path_list):
    return "[" + ", ".join(f'"{step}"' if isinstance(step, str) else str(step)
                           for step in path_list) + "]"


def format_string(text):
    # the Datalog parser reads \\ as one backslash and rejects a lone one
    return '"' + text.replace("\\", "\\\\") + '"'


def create_key_pair(cli_path, work_path):
    private_path = work_path / "private-key"
    public_path = work_path / "public-key"
    private_path.write_text(run_cli(cli_path, ["keypair", "--only-private-key"]))
    public_path.write_text(run_cli(cli_path, ["keypair", "--from-file", str(private_path),
                                              "--only-public-key"]))
    return private_path, public_path


def run_case(cli_path, work_path, private_path, public_path, authority, block_list,
             authorizer):
    """Return (outcome, failed checks as "block N: kind") for one case."""
    authority_path = work_path / "authority.dl"
    authority_path.write_text(authority)
    token = run_cli(cli_path, ["generate", "--private-key-file", str(private_path),
                               str(authority_path)])
    for index, block in enumerate(block_list):
        block_path = work_path / f"block{index}.dl"
        block_path.write_text(block)
        token = run_cli(cli_path, ["attenuate", "-", "--block-file", str(block_path)],
                        stdin_text=token)

    authorizer_path = work_path / "authorizer.dl"
    authorizer_path.write_text(authorizer)
    output = run_cli(cli_path, ["inspect", "-", "--public-key-file", str(public_path),
                                "--authorize-with-file", str(authorizer_path),
                                "--max-time", MAX_TIME], stdin_text=token, last_line=False)
    if "Authorizer check succeeded" in output:
        return "allow", []
    if "Authorizer check failed" not in output:
        raise RuntimeError(f"no outcome in biscuit-cli output:\n{output}")
    failed_list = [f"block {index or 0}: {get_check_label(text)}" for index, text
                   in re.findall(r"(?:Authority block|Block (\d+)) check: (.+)", output)]
    if "timeout" in output.lower():
        failed_list.append("timeout")
    elif not failed_list:
        # an expression error (e.g. comparing null) aborts with no check named
        failed_list.append("evaluation error")
    return "deny", failed_list


def get_check_label(check_text):
    """Return a short label for a failed check: its first `lw:` predicate."""
    match = re.search(r"lw:\w+", check_text)
    kind = check_text.split(" ", 2)[0] + " " + check_text.split(" ", 2)[1]
    return f"{kind} {match.group(0)}" if match else kind


def run_cli(cli_path, arg_list, stdin_text=None, last_line=True):
    process = subprocess.run([cli_path] + arg_list, input=stdin_text, capture_output=True,
                             text=True, check=False)
    output = process.stdout + process.stderr
    if last_line:
        if process.returncode != 0:
            raise RuntimeError(f"biscuit {' '.join(arg_list[:1])} failed:\n{output}")
        return process.stdout.strip().splitlines()[-1] + "\n"
    return output


def print_size_table():
    """Print bytes added per caveat block and authorization time per design.

    Measured with `leastward.biscuit`: the bytes a caveat block adds to a
    token (first block, then a second identical block, which reuses the
    token's symbol table) and the median authorization time of a call, for
    four policy sets.
    """
    policy_set_list = [
        ("AtMost", [("mail", "send", ["at_most"])]),
        ("EmailInDomain", [("mail", "send", ["matches"])]),
        ("both, one tool", [("mail", "send", ["at_most", "matches"])]),
        ("both, three tools", [(f"mail{i}", "send", ["at_most", "matches"])
                               for i in range(3)]),
    ]
    root_key_pair = KeyPair()
    print("| Policies | Form | Required | 1st block (bytes) | 2nd block (bytes) | "
          "Call (us, median) |")
    print("| --- | --- | --- | --- | --- | --- |")
    for label, spec_list in policy_set_list:
        for required in (True, False):
            for form in ("current", "A", "B"):
                if form == "A" and not required:
                    continue
                builder_function = {"current": build_current_block, "A": build_design_a_block,
                                    "B": build_design_b_block}[form]
                first_size, second_size, call_us = measure(root_key_pair, spec_list,
                                                           required, builder_function, form)
                print(f"| {label} | {form} | {'yes' if required else 'no'} | {first_size} | "
                      f"{second_size} | {call_us:.0f} |")


def measure(root_key_pair, spec_list, required, builder_function, form):
    """Return (first block bytes, second block bytes, median call time)."""
    builder = BiscuitBuilder()
    for server, tool, _ in spec_list:
        builder.add_fact(Fact("right({s}, {t})", {"s": server, "t": tool}))
    token = builder.build(root_key_pair.private_key)
    base_size = len(token.to_bytes())
    once = token.append(builder_function(spec_list, required, 1))
    twice = once.append(builder_function(spec_list, required, 2))
    first_size = len(once.to_bytes()) - base_size
    second_size = len(twice.to_bytes()) - len(once.to_bytes())

    server, tool, _ = spec_list[-1]
    argument_dict = {"amount": 50, "to": "a@foo.com"}
    fact_list = ts.get_fact_list(server, tool, argument_dict, SCHEMA_DICT)
    if form == "B":
        fact_list.append(Fact("mcp:arg_paths({q})", {"q": [["amount"], ["to"]]}))
    duration_list = []
    for _ in range(TIMING_RUN_COUNT):
        authorizer_builder = ts.build_authorizer_builder(fact_list, ts.get_policy_list(),
                                                         max_time=ts.AUTHORIZER_MAX_TIME)
        start = time.perf_counter()
        authorizer_builder.build(once).authorize()
        duration_list.append(time.perf_counter() - start)
    return first_size, second_size, statistics.median(duration_list) * 10**6


def build_current_block(spec_list, required, _):
    policy_list = []
    for server, tool, kind_list in spec_list:
        constraint_list = []
        if "at_most" in kind_list:
            constraint_list.append(cv.AtMost(path=["amount"], max=BOUND, required=required))
        if "matches" in kind_list:
            constraint_list.append(cv.EmailInDomain(path=["to"], domains=DOMAIN_LIST,
                                                    required=required))
        policy_list.append(cv.ToolPolicy(server=server, tool=tool, constraints=constraint_list))
    schema_by_tool_dict = {(server, tool): SCHEMA_DICT for server, tool, _ in spec_list}
    return cv.compile_caveat_block(policy_list, schema_by_tool_dict)


def build_design_b_block(spec_list, required, _):
    block = BlockBuilder()
    kind_set = set()
    for server, tool, kind_list in spec_list:
        parameter_dict = {"s": server, "t": tool}
        block.add_fact(Fact("lw:tool({s}, {t})", parameter_dict))
        if "at_most" in kind_list:
            block.add_fact(Fact("lw:at_most({s}, {t}, {p}, {m})",
                                {**parameter_dict, "p": ["amount"], "m": SCALED_BOUND}))
        if "matches" in kind_list:
            block.add_fact(Fact("lw:matches({s}, {t}, {p}, {r})",
                                {**parameter_dict, "p": ["to"], "r": EMAIL_PATTERN}))
        if required:
            for path_list in ([["amount"]] if "at_most" in kind_list else []) + \
                             ([["to"]] if "matches" in kind_list else []):
                block.add_fact(Fact("lw:required({s}, {t}, {p})",
                                    {**parameter_dict, "p": path_list}))
        kind_set.update(kind_list)

    code_list = [FIXED_TOOL_CHECK] + ([FIXED_REQUIRED_RULE] if required else [])
    for kind in sorted(kind_set):
        code_list += FIXED_RULE_BY_KIND_DICT[kind]
    block.add_code("\n".join(code_list))
    return block


def build_design_a_block(spec_list, required, nonce):
    block = BlockBuilder()
    kind_set = set()
    id_list = []
    for index, (server, tool, kind_list) in enumerate(spec_list):
        parameter_dict = {"s": server, "t": tool}
        block.add_fact(Fact("lw:tool({s}, {t})", parameter_dict))
        for offset, kind in enumerate(kind_list):
            # ids unique per block: the nonce keeps them apart from earlier blocks
            id_ = nonce * 1000 + index * 10 + offset
            id_list.append(id_)
            block.add_fact(Fact("lw:target({i}, {s}, {t})", {**parameter_dict, "i": id_}))
            if kind == "at_most":
                block.add_fact(Fact("lw:at_most_req({i}, {s}, {t}, {p}, {m})", {
                    **parameter_dict, "i": id_, "p": ["amount"], "m": SCALED_BOUND}))
            else:
                block.add_fact(Fact("lw:matches_req({i}, {s}, {t}, {p}, {r})", {
                    **parameter_dict, "i": id_, "p": ["to"], "r": EMAIL_PATTERN}))
        kind_set.update(kind_list)

    code_list = [FIXED_TOOL_CHECK] + FIXED_HOLDS_RULE_LIST
    code_list += [FIXED_HOLDS_RULE_BY_KIND_DICT[kind] for kind in sorted(kind_set)]
    code_list += [f"check if lw:holds({id_});" for id_ in id_list]
    block.add_code("\n".join(code_list))
    return block


def print_read_back():
    """Show what `leastward.biscuit` gives back of an appended block's facts.

    Checks whether facts of an appended block can be read back as objects
    through an authorizer query (`trusting previous`).
    """
    key_pair = KeyPair()
    token = BiscuitBuilder('right("mail", "send");').build(key_pair.private_key)
    token = token.append(build_design_b_block([("mail", "send", ["at_most"])], True, 1))
    authorizer = AuthorizerBuilder("allow if true;").build(token)
    try:
        authorizer.authorize()
    except AuthorizationError:
        # the block's tool check fails without call facts; the query still runs
        pass
    rule = Rule("data($s, $t, $p, $m) <- lw:at_most($s, $t, $p, $m) trusting previous")
    fact_list = authorizer.query(rule)
    print(f"- authorizer query `trusting previous` for `lw:at_most`: {len(fact_list)} facts "
          f"(the annotation is ignored in the authorizer, which trusts block 0 only)")
    print("- `block_source(1)`, the only access to the block's content:\n")
    print("```")
    print(token.block_source(1))
    print("```")


if __name__ == "__main__":
    sys.exit(main())
