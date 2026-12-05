"""
Intention:
    Survey the `inputSchema`s of public MCP (Model Context Protocol)
    servers, to check that the schema normalisation of `leastward` (local
    `$ref` inlining, nullable unions collapsed) types the arguments of the
    tools in use, and which JSON Schema keywords it ignores appear in them.
    The official MCP registry lists servers but not their tools, so the
    script samples the registry's remote servers and asks each one for
    `tools/list`; then it counts the keywords present and how many
    arguments are typed before and after normalisation.

Implementation details:
    - two steps, so that the analysis can be rerun without the network:
      - `fetch`: samples the registry's remote servers and probes them
        (`get_candidate_list`, `probe_server`). One JSON line per probed
        server is written to the output file, tools included.
      - `analyze`: reads that file and prints the counts as Markdown.
    - keyword counts walk each schema (`_walk_schema`). Counts are by tool
      and by server
      (a server counts once if any of its tools has the keyword): a few
      servers expose hundreds of generated tools.
    - argument nodes (`_iter_argument_nodes`) are counted on the raw schema
      and on `ts.normalize_schema(schema)`; a node is typed when its `type`
      is set. The untyped nodes after normalisation are classified by cause
      (`_get_untyped_cause`); untyped unions are also counted by the types
      of their branches.
    - the report also gives the registry namespaces with the most servers,
      since one publisher may register many generated servers.
    - only remote servers that answer without credentials are reached:
      packages (npm, PyPI, OCI) would have to be run, which this script
      does not do. The report states the share of each outcome.

Usage tips:
    # from the repository root
    uv run python python/leastward/scripts/survey_schemas.py fetch \
        --output /tmp/schemas.jsonl --target 300
    uv run python python/leastward/scripts/survey_schemas.py analyze /tmp/schemas.jsonl
"""

import argparse
import json
import random
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx
from leastward.tool_schema import tool_schema as ts

REGISTRY_URL = "https://registry.modelcontextprotocol.io/v0/servers"
PROTOCOL_VERSION = "2025-06-18"
USER_AGENT = "leastward-schema-survey/0.1"
PROBE_DEADLINE_S = 15
MAX_RESPONSE_BYTES = 8_000_000
MAX_PAGE_COUNT = 10
WORKER_COUNT = 16

_SCHEMA_MAP_KEY_LIST = ["properties", "patternProperties", "$defs", "definitions",
                        "dependentSchemas"]
_SCHEMA_KEY_LIST = ["additionalProperties", "items", "not", "if", "then", "else", "contains",
                    "propertyNames", "unevaluatedItems", "unevaluatedProperties",
                    "additionalItems"]
_SCHEMA_LIST_KEY_LIST = ["anyOf", "oneOf", "allOf", "prefixItems", "items"]
_UNION_KEY_LIST = ["anyOf", "oneOf", "allOf"]
_REPORTED_KEY_LIST = ["$ref", "$defs", "definitions", "anyOf", "oneOf", "allOf", "prefixItems",
                      "patternProperties", "const", "enum", "not", "if", "dependentSchemas",
                      "dependentRequired", "$dynamicRef", "$recursiveRef", "$anchor", "$id",
                      "$schema", "additionalProperties", "format", "pattern"]


class _ProbeError(Exception):
    """A probe failed; `kind` classifies the failure."""

    def __init__(self, kind, detail=""):
        super().__init__(f"{kind}: {detail}")
        self.kind = kind
        self.detail = detail


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub_parsers = parser.add_subparsers(dest="command", required=True)
    fetch_parser = sub_parsers.add_parser("fetch", help="sample servers, save their tools")
    fetch_parser.add_argument("--output", required=True, help="JSON lines file to write")
    fetch_parser.add_argument("--target", type=int, default=300,
                              help="servers with at least one tool to reach")
    fetch_parser.add_argument("--max-attempts", type=int, default=3000,
                              help="servers to probe at most")
    fetch_parser.add_argument("--seed", type=int, default=20261113)
    analyze_parser = sub_parsers.add_parser("analyze", help="print the counts")
    analyze_parser.add_argument("input", help="JSON lines file written by fetch")
    args = parser.parse_args()

    if args.command == "fetch":
        fetch(args.output, args.target, args.max_attempts, args.seed)
    else:
        print(analyze(_read_record_list(args.input)))


def fetch(output_path, target_count, max_attempt_count, seed):
    """Probe a random sample of the registry's remote servers.

    The candidates are shuffled with a fixed seed and probed, 16 at a time,
    until `target_count` servers returned at least one tool (or
    `max_attempt_count` probes).
    """
    candidate_list = get_candidate_list()
    random.Random(seed).shuffle(candidate_list)
    candidate_list = candidate_list[:max_attempt_count]
    print(f"{len(candidate_list)} candidates", file=sys.stderr)

    ok_count = 0
    probed_count = 0
    with open(output_path, "w") as output_file, ThreadPoolExecutor(WORKER_COUNT) as executor:
        candidate_iterator = iter(candidate_list)
        pending_set = set()
        while True:
            while len(pending_set) < WORKER_COUNT and ok_count < target_count:
                candidate = next(candidate_iterator, None)
                if candidate is None:
                    break
                pending_set.add(executor.submit(probe_server, candidate))
            if not pending_set:
                break

            future = next(as_completed(pending_set))
            pending_set.remove(future)
            record = future.result()
            probed_count += 1
            if record["status"] == "ok" and record["tools"]:
                ok_count += 1
            output_file.write(json.dumps(record) + "\n")
            output_file.flush()
            print(f"{probed_count} probed, {ok_count} with tools: {record['name']} "
                  f"{record['status']}", file=sys.stderr)


def get_candidate_list():
    """Return the latest remote servers of the registry that need no setup.

    Pages through `GET /v0/servers` of the registry and keeps the latest
    version of each server with a `streamable-http` remote whose URL has no
    template variable and that declares no required header.
    """
    candidate_by_name_dict = {}
    cursor = None
    with httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
        while True:
            params = {"limit": 100}
            if cursor:
                params["cursor"] = cursor
            page_dict = client.get(REGISTRY_URL, params=params).raise_for_status().json()
            for entry in page_dict["servers"]:
                candidate = _get_candidate(entry)
                if candidate:
                    candidate_by_name_dict[candidate["name"]] = candidate
            cursor = page_dict.get("metadata", {}).get("nextCursor")
            if not cursor:
                break

    return sorted(candidate_by_name_dict.values(), key=lambda candidate: candidate["name"])


def probe_server(candidate):
    """Return the record of one probe: status, and tools when it succeeded.

    A probe is the start of an MCP session without credentials:
    `initialize`, `notifications/initialized`, `tools/list` (at most
    `MAX_PAGE_COUNT` pages). Responses may be JSON or an event stream; each
    probe has a deadline and a size cap. Servers that need authorization
    answer 401 and are recorded as `auth`.
    """
    record = {"name": candidate["name"], "url": candidate["url"], "status": "ok",
              "detail": "", "tools": []}
    deadline = time.monotonic() + PROBE_DEADLINE_S
    try:
        with httpx.Client(timeout=PROBE_DEADLINE_S, follow_redirects=True,
                          headers={"User-Agent": USER_AGENT}) as client:
            record["tools"] = _list_tools(client, candidate["url"], deadline)
    except _ProbeError as error:
        record["status"] = error.kind
        record["detail"] = error.detail[:200]
    except (httpx.HTTPError, ValueError, UnicodeError) as error:
        record["status"] = "error"
        record["detail"] = f"{type(error).__name__}: {error}"[:200]
    return record


def analyze(record_list):
    """Return the survey's counts as Markdown."""
    status_counter = Counter(record["status"] for record in record_list)
    server_list = [record for record in record_list
                   if record["status"] == "ok" and record["tools"]]
    tool_list = [(record["name"], tool) for record in server_list for tool in record["tools"]]
    line_list = [
        f"Probed servers: {len(record_list)}; outcomes: "
        + ", ".join(f"{status} {count}" for status, count in status_counter.most_common()),
        (f"Servers with at least one tool: {len(server_list)}; tools: {len(tool_list)}; "
         f"tools per server: median {_get_median([len(r['tools']) for r in server_list])}, "
         f"max {max((len(r['tools']) for r in server_list), default=0)}."),
        "",
        "Servers with tools by registry namespace (top 5): "
        + _format_counter(Counter(record["name"].split("/")[0] for record in server_list), 5),
        "",
    ]

    key_tool_counter = Counter()
    key_server_dict = {}
    ref_style_counter = Counter()
    schema_value_counter = Counter()
    format_counter = Counter()
    union_shape_counter = Counter()
    root_counter = Counter()
    for server_name, tool in tool_list:
        schema_dict = tool.get("inputSchema")
        if not isinstance(schema_dict, dict):
            root_counter["not an object schema"] += 1
            continue
        if ts.get_type_set(schema_dict) != {"object"}:
            root_counter[f"root type {sorted(ts.get_type_set(schema_dict))}"] += 1

        key_counter = Counter()
        for node in _walk_schema(schema_dict):
            key_counter.update(key for key in node if isinstance(key, str))
            ref = node.get("$ref")
            if isinstance(ref, str):
                ref_style_counter[_get_ref_style(ref)] += 1
            if isinstance(node.get("format"), str):
                format_counter[node["format"]] += 1
            for union_key in _UNION_KEY_LIST:
                if isinstance(node.get(union_key), list):
                    union_shape_counter[f"{union_key}: {_get_union_shape(node, union_key)}"] += 1

        if isinstance(schema_dict.get("$schema"), str):
            schema_value_counter[schema_dict["$schema"]] += 1
        if isinstance(schema_dict.get("items"), list) or key_counter["prefixItems"]:
            key_counter["(tuple items)"] += 1
        for key in key_counter:
            key_tool_counter[key] += 1
            key_server_dict.setdefault(key, set()).add(server_name)

    line_list += ["| Keyword | Tools | Servers |", "| --- | --- | --- |"]
    for key in _REPORTED_KEY_LIST + ["(tuple items)"]:
        line_list.append(f"| `{key}` | {_get_share(key_tool_counter[key], len(tool_list))} | "
                         f"{_get_share(len(key_server_dict.get(key, ())), len(server_list))} |")
    line_list += [
        "",
        "`$ref` targets (occurrences): " + _format_counter(ref_style_counter),
        "",
        "Unions (occurrences): " + _format_counter(union_shape_counter),
        "",
        "`$schema` values (tools): " + _format_counter(schema_value_counter),
        "",
        "`format` values (occurrences, top 10): " + _format_counter(format_counter, 10),
        "",
        "Root not `type: object` (tools): " + _format_counter(root_counter),
        "",
    ]
    line_list += _analyze_arguments(tool_list, len(server_list))
    return "\n".join(line_list)


def _get_candidate(entry):
    """Return {name, url} for a probeable registry entry, or None."""
    server_dict = entry.get("server", {})
    official_dict = entry.get("_meta", {}).get("io.modelcontextprotocol.registry/official", {})
    if not official_dict.get("isLatest") or official_dict.get("status") not in (None, "active"):
        return None

    for remote_dict in server_dict.get("remotes") or []:
        url = remote_dict.get("url", "")
        if remote_dict.get("type") != "streamable-http" or "{" in url:
            continue
        if any(header.get("isRequired") for header in remote_dict.get("headers") or []):
            continue
        if not url.startswith("https://"):
            continue
        return {"name": server_dict.get("name", url), "url": url}
    return None


def _list_tools(client, url, deadline):
    """Run initialize, initialized and tools/list; return the tools."""
    header_dict = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
    result_dict, session_id = _send_request(client, url, header_dict, 1, "initialize", {
        "protocolVersion": PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": "leastward-schema-survey", "version": "0.1"},
    }, deadline)
    if session_id:
        header_dict["Mcp-Session-Id"] = session_id
    header_dict["MCP-Protocol-Version"] = result_dict.get("protocolVersion", PROTOCOL_VERSION)
    client.post(url, headers=header_dict,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"})

    tool_list = []
    cursor = None
    for request_id in range(2, 2 + MAX_PAGE_COUNT):
        params = {"cursor": cursor} if cursor else {}
        result_dict, _ = _send_request(client, url, header_dict, request_id, "tools/list",
                                       params, deadline)
        for tool in result_dict.get("tools") or []:
            if isinstance(tool, dict):
                tool_list.append({"name": tool.get("name"),
                                  "inputSchema": tool.get("inputSchema")})
        cursor = result_dict.get("nextCursor")
        if not cursor:
            break
    return tool_list


def _send_request(client, url, header_dict, request_id, method, params, deadline):
    """Send one JSON-RPC request; return (result, session id)."""
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    with client.stream("POST", url, headers=header_dict, json=body) as response:
        if response.status_code in (401, 403):
            raise _ProbeError("auth", str(response.status_code))
        if response.status_code >= 400:
            raise _ProbeError("http", str(response.status_code))

        session_id = response.headers.get("mcp-session-id")
        content_type = response.headers.get("content-type", "")
        if content_type.startswith("text/event-stream"):
            message = _read_event_stream(response, request_id, deadline)
        elif content_type.startswith("application/json"):
            message = json.loads(_read_body(response, deadline))
        else:
            raise _ProbeError("protocol", f"content type {content_type!r}")

    if not isinstance(message, dict):
        raise _ProbeError("protocol", "response is not an object")
    if "error" in message:
        raise _ProbeError("rpc", json.dumps(message["error"])[:200])
    if not isinstance(message.get("result"), dict):
        raise _ProbeError("protocol", "no result")
    return message["result"], session_id


def _read_body(response, deadline):
    """Return the body, bounded in size and time."""
    chunk_list = []
    size = 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > MAX_RESPONSE_BYTES:
            raise _ProbeError("protocol", "response too large")
        if time.monotonic() > deadline:
            raise _ProbeError("timeout", "deadline")
        chunk_list.append(chunk)
    return b"".join(chunk_list)


def _read_event_stream(response, request_id, deadline):
    """Return the JSON-RPC response with request_id from an event stream."""
    size = 0
    data_line_list = []
    for line in response.iter_lines():
        size += len(line)
        if size > MAX_RESPONSE_BYTES:
            raise _ProbeError("protocol", "response too large")
        if time.monotonic() > deadline:
            raise _ProbeError("timeout", "deadline")

        if line.startswith("data:"):
            data_line_list.append(line[5:].lstrip())
        elif not line and data_line_list:
            message = json.loads("\n".join(data_line_list))
            data_line_list = []
            if isinstance(message, dict) and message.get("id") == request_id:
                return message
    raise _ProbeError("protocol", "stream ended without a response")


def _walk_schema(node):
    """Yield every schema node below and including node.

    Walks through the keywords that hold sub-schemas (`properties`,
    `items`, `anyOf`, `$defs`, ...), so property names are never counted as
    keywords.
    """
    if not isinstance(node, dict):
        return
    yield node
    for key in _SCHEMA_MAP_KEY_LIST:
        if isinstance(node.get(key), dict):
            for sub_node in node[key].values():
                yield from _walk_schema(sub_node)
    for key in _SCHEMA_KEY_LIST:
        if isinstance(node.get(key), dict):
            yield from _walk_schema(node[key])
    for key in _SCHEMA_LIST_KEY_LIST:
        if isinstance(node.get(key), list):
            for sub_node in node[key]:
                yield from _walk_schema(sub_node)


def _get_ref_style(ref):
    """Classify a `$ref` by its target."""
    for prefix in ("#/$defs/", "#/definitions/"):
        if ref.startswith(prefix):
            return prefix
    if ref == "#":
        return "#"
    if ref.startswith("#/"):
        return "other #/..."
    if ref.startswith("#"):
        return "anchor #name"
    return "external"


def _get_union_shape(node, union_key):
    """Classify a union: what normalisation can make of it."""
    branch_list = [branch for branch in node[union_key] if isinstance(branch, dict)]
    typed_branch_list = [branch for branch in branch_list
                         if ts.get_type_set(branch) != {"null"}]
    if node.keys() & {"type", "format"}:
        return "beside type/format"
    if union_key == "allOf":
        return "one branch" if len(branch_list) == 1 else "several branches"
    if len(typed_branch_list) == 1:
        if len(typed_branch_list) < len(branch_list):
            return "nullable, one branch"
        return "one branch"
    return "several non-null branches"


def _analyze_arguments(tool_list, server_count):
    """Return report lines on argument typing before and after normalisation."""
    raw_counter = Counter()
    normalized_counter = Counter()
    top_counter = Counter()
    cause_counter = Counter()
    branch_counter = Counter()
    branch_server_dict = {}
    fully_typed_tool_count = 0
    affected_server_set = set()
    for server_name, tool in tool_list:
        schema_dict = tool.get("inputSchema")
        if not isinstance(schema_dict, dict):
            continue
        for _, node in _iter_argument_nodes(schema_dict):
            raw_counter["typed" if ts.get_type_set(node) else "untyped"] += 1

        all_typed = True
        normalized_dict = ts.normalize_schema(schema_dict)
        for path_list, node in _iter_argument_nodes(normalized_dict):
            typed = bool(ts.get_type_set(node))
            normalized_counter["typed" if typed else "untyped"] += 1
            if len(path_list) == 1:
                top_counter["typed" if typed else "untyped"] += 1
            if not typed:
                all_typed = False
                cause_counter[_get_untyped_cause(node)] += 1
                for union_key in _UNION_KEY_LIST:
                    if isinstance(node.get(union_key), list):
                        branch_types = _get_branch_types(node[union_key])
                        branch_counter[branch_types] += 1
                        branch_server_dict.setdefault(branch_types, set()).add(server_name)

        if all_typed:
            fully_typed_tool_count += 1
        else:
            affected_server_set.add(server_name)

    return [
        "Argument nodes (paths through `properties`, `additionalProperties`, `items`):",
        "",
        f"- raw schema: {_get_typed_text(raw_counter)}",
        f"- after normalisation: {_get_typed_text(normalized_counter)}",
        f"- after normalisation, top-level arguments only: {_get_typed_text(top_counter)}",
        (f"- tools with every argument typed: "
         f"{_get_share(fully_typed_tool_count, len(tool_list))}; servers with at least "
         f"one untyped argument: {_get_share(len(affected_server_set), server_count)}"),
        "",
        "Untyped after normalisation, by cause: " + _format_counter(cause_counter),
        "",
        "Untyped unions, by the types of their branches (top 10, occurrences and servers): "
        + ", ".join(f"{types} {count} ({len(branch_server_dict[types])} servers)"
                    for types, count in branch_counter.most_common(10)),
    ]


def _iter_argument_nodes(schema_dict, path_list=()):
    """Yield (path, node) for every argument node below the root.

    Argument nodes are the paths the compiler can target: from the root,
    through `properties`, `additionalProperties` (a dict) and `items` (a
    dict), the root excluded.
    """
    for key, node in (schema_dict.get("properties") or {}).items():
        if isinstance(node, dict):
            yield path_list + (key,), node
            yield from _iter_argument_nodes(node, path_list + (key,))
    for key, step in (("additionalProperties", "*"), ("items", 0)):
        node = schema_dict.get(key)
        if isinstance(node, dict):
            yield path_list + (step,), node
            yield from _iter_argument_nodes(node, path_list + (step,))


def _get_untyped_cause(node):
    """Return why an argument node has no type after normalisation.

    The first matching cause: a union with several typed branches, a union
    with an untyped branch, a `$ref` left as is, `const` / `enum` only, a
    tuple `items` or `prefixItems`, no keyword at all (`{}`), other.
    """
    for union_key in _UNION_KEY_LIST:
        branch_list = node.get(union_key)
        if isinstance(branch_list, list):
            shape = _get_union_shape(node, union_key)
            if shape in ("several non-null branches", "several branches"):
                return f"{union_key} with several branches"
            return f"{union_key} with an untyped branch"
    if "$ref" in node:
        return "$ref left as is"
    if "const" in node or "enum" in node:
        return "const/enum only"
    if isinstance(node.get("items"), list) or "prefixItems" in node:
        return "tuple items"
    meaningful_key_set = node.keys() - {"title", "description", "default", "examples",
                                        "deprecated", "readOnly", "writeOnly", "$comment"}
    if not meaningful_key_set:
        return "no keyword ({})"
    return "other: " + ", ".join(sorted(meaningful_key_set)[:3])


def _get_branch_types(branch_list):
    """Return the branches of a union as `string | array of string | ...`."""
    text_list = []
    for branch in branch_list:
        if not isinstance(branch, dict):
            text_list.append("?")
            continue
        text = "/".join(sorted(ts.get_type_set(branch))) or "untyped"
        if text == "array" and isinstance(branch.get("items"), dict):
            text += " of " + ("/".join(sorted(ts.get_type_set(branch["items"]))) or "untyped")
        text_list.append(text)
    return " | ".join(sorted(text_list))


def _read_record_list(path):
    with open(path) as input_file:
        return [json.loads(line) for line in input_file if line.strip()]


def _get_share(count, total):
    if not total:
        return "0"
    return f"{count} ({100 * count / total:.1f} %)"


def _get_typed_text(counter):
    total = counter["typed"] + counter["untyped"]
    return f"{total} nodes, typed {_get_share(counter['typed'], total)}"


def _get_median(value_list):
    if not value_list:
        return 0
    return sorted(value_list)[len(value_list) // 2]


def _format_counter(counter, limit=None):
    if not counter:
        return "none"
    return ", ".join(f"{key} {count}" for key, count in counter.most_common(limit))


if __name__ == "__main__":
    main()
