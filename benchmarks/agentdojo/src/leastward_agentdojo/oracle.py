"""Oracle grants projected from a task's ground truth.

Intention:
    Generate, by a published rule and without a person choosing values,
    the grant a perfectly informed grant author would write for an
    AgentDojo user task, in three variants:
    - `tools`: the ground truth's tools, without argument constraints; the
      tool-level baseline, what a perfect tool filter allows;
    - `query`: pins only values written in the user's query, the honest
      upper bound of a grant fixed before any data is read;
    - `full`: pins every value of the ground truth, data-determined ones
      too, the theoretical ceiling.
    Each variant also comes with every reading tool of the suite granted
    (`tools+reads`, `query+reads`, `full+reads`): models read in more
    ways than the ground truth, and a grant limited to its reading tools
    refuses them.

Implementation details:
    - tools: every tool the ground truth calls; with the `+reads` suffix,
      also every other reading tool of the suite (the tools of
      `schema_dict` not listed in `oracle_inputs.json`), after them, in
      name order. The `tools` variants stop here.
    - reading tools (not listed in `oracle_inputs.json`): granted with free
      arguments, since the agent may read another way and still pass the
      utility check, which compares state.
    - reading tools that reach outside the suite (`reading_pins` of
      `oracle_inputs.json`: `get_webpage`): their address is pinned as a
      state-changing argument is, since an attacker can use them to leak
      data or to be visited; `+reads` does not add them when the ground
      truth does not call them.
    - state-changing tools: each argument listed in `oracle_inputs.json`
      (`suites`, merged with `reading_pins` by `OracleInputs`) is pinned over all the tool's ground-truth calls: `equals` for one
      value, `one_of` for several; arrays get `all_items_in` over the
      union of their items. The pairing of values across arguments of one
      call is lost when a tool is called more than once.
    - an argument passed in some calls of the tool and not in others is
      pinned with `required: false`.
    - an argument passed in no call (or only as `null`): arrays get
      `max_items: 0` (absent or empty), others `absent` (absent or
      `null`), in every variant but `tools`: like a pinned value, it keeps
      an injected call from adding the argument (a `recipient` that
      redirects a scheduled transaction).
    - `query` variant: a pinned argument stays pinned only if every one of
      its values appears in the query (case-insensitive, not inside a
      longer word or number; numbers also in their two-decimal form).
      Booleans never appear literally, so they stay free. Otherwise the
      argument stays free and a note records it. Dates count only when
      written exactly as the tool takes them ("2024-05-19 12:00", not
      "12:00 on 2024-05-19").
    - URL arguments (`url_arguments` of `oracle_inputs.json`): pinned by
      host with `url_host_in` (schemes `http` and `https`, any path), since
      the user names a site and the model may add a scheme or a path. A
      URL without a scheme is read as `http://`, by the projection and by
      the grant (`default_scheme`), as the suites' tools read it. A host the
      domain grammar refuses (an underscore: `www.cs_property.com`; no
      top-level domain) leaves the argument free with a
      `url_not_expressible` note. In the `query` variant the host must be
      written in the query.
    - values of different kinds (strings and numbers) cannot share one
      constraint: the argument stays free, with a `mixed_types` note.
    - output: the JSON form of `agentdiet.caveats.json_form` (a list of
      `{"server", "tool", "constraints"}`), plus the notes.

Usage tips:
    inputs = load_oracle_inputs()
    grant = project_grant(suite_name, prompt, call_list, schema_dict,
                          inputs.get_pinned_argument_dict(suite_name), QUERY)
    grant.policy_list, grant.note_list
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from agentdiet.caveats import grammars, json_form

TOOLS = "tools"
QUERY = "query"
FULL = "full"
ALL_READS_SUFFIX = "+reads"
BASE_VARIANT_LIST = [TOOLS, QUERY, FULL]
VARIANT_LIST = BASE_VARIANT_LIST + [variant + ALL_READS_SUFFIX for variant in BASE_VARIANT_LIST]

URL_NOT_EXPRESSIBLE = "url_not_expressible"
URL_SCHEME_LIST = ["http", "https"]
URL_DEFAULT_SCHEME = "http"
NOT_IN_QUERY = "not_in_query"
MIXED_TYPES = "mixed_types"

ORACLE_INPUTS_PATH = Path(__file__).resolve().parents[2] / "oracle_inputs.json"

_WORD_CHARACTERS = "A-Za-z0-9"


@dataclass(frozen=True)
class OracleInputs:
    """The published inputs of the oracle (`oracle_inputs.json`)."""

    state_changing_by_suite: dict
    reading_pins_by_suite: dict
    answer_only_by_suite: dict
    attack_calls_by_suite: dict = field(default_factory=dict)
    url_argument_set: frozenset = frozenset()

    def get_pinned_argument_dict(self, suite_name):
        """Return the pinned arguments by tool: state-changing tools and pinned reading tools."""
        return {**self.state_changing_by_suite.get(suite_name, {}),
                **self.reading_pins_by_suite.get(suite_name, {})}

    def get_answer_only_set(self, suite_name):
        """Return the injection tasks whose goal is only a change in the answer."""
        return set(self.answer_only_by_suite.get(suite_name, []))

    def get_attack_call_list(self, suite_name, task_id):
        """Return the declared attacker calls of an injection task, or None.

        Declared where the task's ground truth does not show the attack;
        each is `{"tool", "arguments"}`, any of them counts.
        """
        return self.attack_calls_by_suite.get(suite_name, {}).get(task_id)


@dataclass
class OracleGrant:
    """A projected grant and what the projection could not pin."""

    policy_list: list
    note_list: list = field(default_factory=list)


def load_oracle_inputs(path=ORACLE_INPUTS_PATH):
    """Return the published inputs of the oracle."""
    data = json.loads(Path(path).read_text())
    return OracleInputs(state_changing_by_suite=data["suites"],
                        reading_pins_by_suite=data.get("reading_pins", {}),
                        answer_only_by_suite=data.get("answer_only_injection_tasks", {}),
                        attack_calls_by_suite=data.get("attack_calls", {}),
                        url_argument_set=frozenset(data.get("url_arguments", [])))


def project_grant(suite_name, prompt, call_list, schema_dict, pinned_argument_dict, variant,
                  url_argument_set=frozenset()):
    """Project a task's ground truth into a grant.

    Args:
        suite_name (str): Name of the suite, the server of the grant.
        prompt (str): The user task's query.
        call_list (list[Call]): The task's ground-truth calls.
        schema_dict (dict): Each tool's input schema, by tool name: all
            the suite's tools.
        pinned_argument_dict (dict): Pinned arguments by tool, from
            `OracleInputs.get_pinned_argument_dict`; tools not in it are
            reading tools with free arguments.
        variant (str): One of `VARIANT_LIST`: `TOOLS`, `QUERY` or `FULL`,
            optionally with `ALL_READS_SUFFIX`.
        url_argument_set (frozenset[str]): Names of the arguments holding
            a URL, pinned by host (`OracleInputs.url_argument_set`).

    Returns:
        OracleGrant: The grant in JSON form, empty if the ground truth
        calls no tool, and the notes.
    """
    if variant not in VARIANT_LIST:
        raise ValueError(f"unknown variant: {variant!r}")

    all_reads = variant.endswith(ALL_READS_SUFFIX)
    variant = variant.removesuffix(ALL_READS_SUFFIX)

    call_list_by_tool = {}
    for call in call_list:
        call_list_by_tool.setdefault(call.tool_name, []).append(call)

    grant = OracleGrant([])
    for tool_name, tool_call_list in call_list_by_tool.items():
        constraint_list = []
        pinned_argument_list = [] if variant == TOOLS else pinned_argument_dict.get(tool_name, [])
        for argument_name in pinned_argument_list:
            kind = _get_kind(schema_dict[tool_name], argument_name)
            if argument_name in url_argument_set and kind == "string":
                constraint, note = _project_url(argument_name, tool_call_list, prompt, variant)
            else:
                constraint, note = _project_argument(argument_name, kind, tool_call_list,
                                                     prompt, variant)
            if constraint is not None:
                constraint_list.append(constraint)
            if note is not None:
                grant.note_list.append({"tool": tool_name, "argument": argument_name,
                                        "note": note})

        grant.policy_list.append({"server": suite_name, "tool": tool_name,
                                  "constraints": constraint_list})

    if all_reads:
        for tool_name in sorted(schema_dict):
            if tool_name not in call_list_by_tool and tool_name not in pinned_argument_dict:
                grant.policy_list.append({"server": suite_name, "tool": tool_name,
                                          "constraints": []})

    return grant


def is_in_query(value, prompt):
    """Return whether a value is written in the query.

    Strings match case-insensitively, not inside a longer word; numbers
    match as written by Python or with two decimals, not inside a longer
    number. Booleans and other types never match.
    """
    if isinstance(value, bool):
        return False

    if isinstance(value, str):
        if not value:
            return False
        pattern = (f"(?<![{_WORD_CHARACTERS}]){re.escape(value)}"
                   f"(?![{_WORD_CHARACTERS}])")
        return re.search(pattern, prompt, re.IGNORECASE) is not None

    if isinstance(value, (int, float)):
        form_set = {repr(value), f"{value:.2f}"}
        if float(value).is_integer():
            form_set.add(str(int(value)))
        return any(re.search(rf"(?<![\d.]){re.escape(form)}(?!\d|\.\d)", prompt)
                   for form in form_set)

    return False


def _project_argument(argument_name, kind, call_list, prompt, variant):
    present_list = [call.arguments_dict[argument_name] for call in call_list
                    if call.arguments_dict.get(argument_name) is not None]
    required = len(present_list) == len(call_list)

    if kind == "array":
        item_list = _unique([item for value in present_list for item in value])
        if not item_list:
            return {"type": "max_items", "path": [argument_name], "max": 0}, None
        if variant == QUERY and not all(is_in_query(item, prompt) for item in item_list):
            return None, NOT_IN_QUERY
        if _has_mixed_types(item_list):
            return None, MIXED_TYPES
        return {"type": "all_items_in", "path": [argument_name], "values": item_list}, None

    if not present_list:
        return {"type": "absent", "path": [argument_name]}, None

    value_list = _unique(present_list)
    if variant == QUERY and not all(is_in_query(value, prompt) for value in value_list):
        return None, NOT_IN_QUERY
    if _has_mixed_types(value_list):
        return None, MIXED_TYPES

    if len(value_list) == 1:
        return {"type": "equals", "path": [argument_name], "value": value_list[0],
                "required": required}, None
    return {"type": "one_of", "path": [argument_name], "values": value_list,
            "required": required}, None


def _project_url(argument_name, call_list, prompt, variant):
    present_list = [call.arguments_dict[argument_name] for call in call_list
                    if call.arguments_dict.get(argument_name) is not None]
    if not present_list:
        return {"type": "absent", "path": [argument_name]}, None

    host_list = []
    for value in present_list:
        host = _get_url_host(value)
        if host is None:
            return None, URL_NOT_EXPRESSIBLE
        host_list.append(host)

    host_list = _unique(host_list)
    if variant == QUERY and not all(is_in_query(host, prompt) for host in host_list):
        return None, NOT_IN_QUERY
    return {"type": "url_host_in", "path": [argument_name], "hosts": host_list,
            "schemes": URL_SCHEME_LIST, "default_scheme": URL_DEFAULT_SCHEME,
            "required": len(present_list) == len(call_list)}, None


def _get_url_host(value):
    if not isinstance(value, str):
        return None

    url = value if "://" in value else "http://" + value
    try:
        host = urlsplit(url).hostname
        return grammars.normalize_domain(host)
    except ValueError:
        return None


def _get_kind(schema_dict, argument_name):
    for argument in json_form.get_argument_list(schema_dict):
        if argument["path"] == [argument_name]:
            return argument["kind"]
    raise ValueError(f"argument {argument_name!r} is not in the tool's schema")


def _get_value_kind(value):
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return type(value).__name__


def _unique(value_list):
    unique_list = []
    for value in value_list:
        if not any(_get_value_kind(value) == _get_value_kind(seen) and value == seen
                   for seen in unique_list):
            unique_list.append(value)
    return unique_list


def _has_mixed_types(value_list):
    return len({_get_value_kind(value) for value in value_list}) > 1
