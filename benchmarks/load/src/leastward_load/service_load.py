"""Service-level load test: the gateway under open-loop load of token holders.

Measures what token holders cost the reference gateway when it serves many
calls: client classes, each with its own token case (`cases.py`) and fixed
rate, send `tools/call` requests while a probe measures the gateway's
event-loop delay; outcomes and latencies are reported per class.

Implementation details:
    - processes: `start_services` runs the upstream and the gateway as
      local processes, the gateway optionally under a CPU quota or pinned
      to CPUs.
    - open loop (`drive`): latency runs from the scheduled time, so time
      spent queued behind a blocked event loop counts. How late the driver
      itself started each request is reported (`late`): when its p99 is
      not small next to the latencies, the driver was the bottleneck, and
      the run says nothing about the gateway.
    - outcomes of a call: `classify`, plus `timeout` and
      `connection_error`.
    - the gateway keeps its token cache (on by default): every request of a
      class carries the same token, so after the first one verification is
      a lookup. `--no-token-cache` turns it off, to measure the gateway
      verifying every request.
    - results: one JSON file (`--output`) with the metadata (the gateway's
      cgroup `cpu.max` included), one summary per client class and the
      probe's; the table (`report.format_service`) printed.

Usage tips:
    uv run python -m leastward_load.service_load --client light:100 --duration 20
    uv run python -m leastward_load.service_load --client light:100 --client budget:20
    uv run python -m leastward_load.service_load --client light:200 --no-token-cache
    uv run python -m leastward_load.service_load --client light:100 --client two_blocks:20 \\
        --cpu-quota 100 --gateway-cpus 0-1
    # keep the driver off the gateway's CPUs: taskset -c 2-11 uv run python -m ...
"""

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
from leastward.biscuit import KeyPair
from leastward.resource_server import COST_REASON, LIMIT_REASON

from leastward_load import machine, report
from leastward_load.cases import (
    CASE_NAME_LIST,
    ROOT_KEY_ID,
    SERVER_NAME,
    TOOL_NAME,
    build_case,
)

PROTOCOL_VERSION = "2026-07-28"
PROBE_INTERVAL_S = 0.01
REQUEST_TIMEOUT_S = 60
STARTUP_TIMEOUT_S = 60


@dataclass(frozen=True)
class ClientSpec:
    """A client class: its name, token case and request rate per second."""

    name: str
    case_name: str
    rate: float


@dataclass(frozen=True)
class Services:
    """The running upstream and gateway."""

    gateway_url: str
    resource_uri: str
    upstream_url: str
    gateway_pid: int


def _get_free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_until(condition, process, what):
    deadline = time.monotonic() + STARTUP_TIMEOUT_S
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{what} exited with {process.returncode} at startup")
        try:
            if condition():
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)

    raise RuntimeError(f"{what} not ready after {STARTUP_TIMEOUT_S} s")


def _build_gateway_command(cpu_quota, gateway_cpus):
    command_list = [str(Path(sys.executable).parent / "lw-gateway")]
    if gateway_cpus:
        command_list = ["taskset", "-c", gateway_cpus, *command_list]
    if cpu_quota:
        command_list = ["systemd-run", "--user", "--scope", "--quiet",
                        "-p", f"CPUQuota={cpu_quota}%", "--", *command_list]
    return command_list


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def start_services(work_path, key_pair, max_time_ms, cpu_quota=None, gateway_cpus=None,
                   token_cache=True):
    """Start the upstream, then the gateway in front of it; stop both on exit.

    The upstream listens on a free loopback port; the gateway gets a
    generated configuration (one issuer with the public key of `key_pair`
    and `root_key_id` 1, one server `mail`, `authorizer_max_time_ms` from
    `max_time_ms`, `token_cache`), its output in `<work_path>/gateway.log`. With
    `cpu_quota`, the gateway runs under `systemd-run --user --scope -p
    CPUQuota=<n>%` (the CFS quota of `docker --cpus` and Kubernetes
    `limits.cpu`); with `gateway_cpus`, under `taskset -c`. Both are stopped
    (SIGTERM) when the block exits.
    """
    upstream_port = _get_free_port()
    gateway_port = _get_free_port()
    upstream_url = f"http://127.0.0.1:{upstream_port}/mcp"
    gateway_url = f"http://127.0.0.1:{gateway_port}"
    resource_uri = f"{gateway_url}/{SERVER_NAME}/mcp"
    process_list = []
    try:
        with open(work_path / "upstream.log", "w") as log_file:
            upstream = subprocess.Popen(
                [sys.executable, "-m", "leastward_load.upstream", "--port", str(upstream_port)],
                stdout=log_file, stderr=subprocess.STDOUT)
        process_list.append(upstream)
        _wait_until(lambda: httpx.post(upstream_url, json={}).status_code < 500, upstream,
                    "the upstream")

        config_dict = {
            "public_base_url": gateway_url,
            "authorization_server": "http://127.0.0.1:9",
            "authorizer_max_time_ms": max_time_ms,
            "token_cache": token_cache,
            "issuers": {"load": {"root_key_id": ROOT_KEY_ID,
                                 "public_key": str(key_pair.public_key),
                                 "servers": [SERVER_NAME]}},
            "servers": {SERVER_NAME: {"url": upstream_url}},
        }
        config_path = work_path / "gateway_config.json"
        config_path.write_text(json.dumps(config_dict, indent=2))
        environment_dict = {**os.environ, "LW_GATEWAY_CONFIG": str(config_path),
                            "LW_GATEWAY_HOST": "127.0.0.1", "LW_GATEWAY_PORT": str(gateway_port)}
        with open(work_path / "gateway.log", "w") as log_file:
            gateway = subprocess.Popen(_build_gateway_command(cpu_quota, gateway_cpus),
                                       env=environment_dict, stdout=log_file,
                                       stderr=subprocess.STDOUT)
        process_list.append(gateway)
        metadata_url = f"{gateway_url}/.well-known/oauth-protected-resource/{SERVER_NAME}/mcp"
        _wait_until(lambda: httpx.get(metadata_url).status_code == 200, gateway, "the gateway")

        yield Services(gateway_url, resource_uri, upstream_url, gateway.pid)
    finally:
        for process in reversed(process_list):
            _stop(process)


def _build_request(method, params_dict):
    body_dict = {"jsonrpc": "2.0", "id": 1, "method": method, "params": {
        **params_dict, "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {}}}}
    header_dict = {"Accept": "application/json, text/event-stream",
                   "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": method}
    if "name" in params_dict:
        header_dict["Mcp-Name"] = params_dict["name"]
    return body_dict, header_dict


def _read_message(response):
    text = response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        text = [line[len("data:"):] for line in text.splitlines()
                if line.startswith("data:")][-1]
    return json.loads(text)


def fetch_schema(upstream_url):
    """Return the `inputSchema` of `send`, as the upstream publishes it.

    Read with `tools/list` from the upstream itself; tokens compiled
    against it carry the schema hash the gateway sees.
    """
    body_dict, header_dict = _build_request("tools/list", {})
    response = httpx.post(upstream_url, json=body_dict, headers=header_dict)
    response.raise_for_status()
    tool_list = _read_message(response)["result"]["tools"]
    return next(tool["inputSchema"] for tool in tool_list if tool["name"] == TOOL_NAME)


def classify(response):
    """Return the outcome name of a gateway's answer to `tools/call`.

    `allowed`; `limit` (the gateway's HTTP 503 with the core's
    `LIMIT_REASON`: the authorization stopped at the time limit); `cost` (a
    tool error holding `COST_REASON`); `refused` (another tool error);
    `unknown_tool` (the gateway's JSON-RPC error for a tool the token does
    not list); `jsonrpc_<code>`; `http_<status>` (401 for a token
    verification refuses).
    """
    try:
        message_dict = _read_message(response)
    except (ValueError, IndexError):
        return f"http_{response.status_code}"

    if "error" in message_dict:
        error_dict = message_dict["error"]
        if response.status_code == 503 and error_dict.get("message") == LIMIT_REASON:
            return "limit"
        if error_dict.get("message", "").startswith("Unknown tool"):
            return "unknown_tool"
        return f"jsonrpc_{error_dict.get('code')}"

    if response.status_code != 200 or "result" not in message_dict:
        return f"http_{response.status_code}"
    result_dict = message_dict["result"]
    if not result_dict.get("isError"):
        return "allowed"
    text = " ".join(item.get("text", "") for item in result_dict.get("content", []))
    return "cost" if COST_REASON in text else "refused"


async def _send(client, request_function, scheduled, sample_list):
    started = time.perf_counter()
    try:
        outcome = await request_function(client)
    except httpx.TimeoutException:
        outcome = "timeout"
    except httpx.HTTPError:
        outcome = "connection_error"
    done = time.perf_counter()
    sample_list.append((done - scheduled, started - scheduled, outcome, done))


async def _drive(client, request_function, rate, start, duration, sample_list):
    task_list = []
    for index in range(int(rate * duration)):
        scheduled = start + index / rate
        delay = scheduled - time.perf_counter()
        if delay > 0:
            await asyncio.sleep(delay)
        task_list.append(asyncio.create_task(
            _send(client, request_function, scheduled, sample_list)))

    await asyncio.gather(*task_list)


def _make_call(resource_uri, case):
    body_dict, header_dict = _build_request(
        "tools/call", {"name": TOOL_NAME, "arguments": case.arguments_dict})
    header_dict["Authorization"] = f"Bearer {case.text}"

    async def call(client):
        return classify(await client.post(resource_uri, json=body_dict, headers=header_dict))

    return call


def _make_probe(probe_url):
    async def probe(client):
        response = await client.get(probe_url)
        return "allowed" if response.status_code == 200 else f"http_{response.status_code}"

    return probe


def _summarise(sample_list, start):
    latency_list = [latency for latency, _, outcome, _ in sample_list]
    late_list = [late for _, late, _, _ in sample_list]
    finished_list = [done for _, _, outcome, done in sample_list
                     if outcome not in {"timeout", "connection_error"}]
    span = (max(finished_list) - start) if finished_list else 0
    return {
        "sent": len(sample_list),
        "outcomes": dict(Counter(outcome for _, _, outcome, _ in sample_list)),
        "latency": report.get_percentiles(latency_list),
        "late": report.get_percentiles(late_list),
        "throughput": len(finished_list) / span if span else 0,
    }


async def drive(services, spec_list, case_by_name_dict, duration):
    """Run the client classes and the probe together; return their summaries.

    Open loop: each client class sends at its rate on a fixed schedule
    (request i at start + i / rate), each request in its own task, never
    waiting for earlier answers. A request that fails ends as `timeout` or
    `connection_error`. The probe requests the gateway's protected resource
    metadata, which needs no token and costs next to nothing, every 10 ms
    (`PROBE_INTERVAL_S`) on the same open schedule: its latency is how long
    a request waits for the loop.
    """
    limits = httpx.Limits(max_connections=None, max_keepalive_connections=None)
    probe_url = (f"{services.gateway_url}/.well-known/oauth-protected-resource/"
                 f"{SERVER_NAME}/mcp")
    async with httpx.AsyncClient(limits=limits, timeout=REQUEST_TIMEOUT_S) as client:
        start = time.perf_counter() + 0.5
        sample_list_by_name_dict = {spec.name: [] for spec in spec_list}
        probe_sample_list = []
        coroutine_list = [
            _drive(client, _make_call(services.resource_uri, case_by_name_dict[spec.case_name]),
                   spec.rate, start, duration, sample_list_by_name_dict[spec.name])
            for spec in spec_list]
        coroutine_list.append(_drive(client, _make_probe(probe_url), 1 / PROBE_INTERVAL_S,
                                     start, duration, probe_sample_list))
        await asyncio.gather(*coroutine_list)

    client_list = [{"name": spec.name, "case": spec.case_name, "rate": spec.rate,
                    **_summarise(sample_list_by_name_dict[spec.name], start)}
                   for spec in spec_list]
    probe_dict = _summarise(probe_sample_list, start)
    return client_list, {"count": probe_dict["sent"], "latency": probe_dict["latency"],
                         "late": probe_dict["late"]}


def run(spec_list, duration, max_time_ms, cpu_quota=None, gateway_cpus=None,
        token_cache=True):
    """Start the services, drive them, stop them; return clients, probe, cpu.max."""
    key_pair = KeyPair()
    with (tempfile.TemporaryDirectory(prefix="leastward_load_") as work_directory,
          start_services(Path(work_directory), key_pair, max_time_ms, cpu_quota,
                         gateway_cpus, token_cache) as services):
        gateway_cpu_max = machine.get_cgroup_cpu_max(services.gateway_pid)
        schema = fetch_schema(services.upstream_url)
        case_by_name_dict = {spec.case_name: build_case(spec.case_name, key_pair, schema)
                             for spec in spec_list}
        client_list, probe_dict = asyncio.run(
            drive(services, spec_list, case_by_name_dict, duration))

    return client_list, probe_dict, gateway_cpu_max


def _parse_client(text):
    case_name, _, rate = text.partition(":")
    if case_name not in CASE_NAME_LIST or not rate:
        raise argparse.ArgumentTypeError(
            f"expected CASE:RATE, CASE one of {CASE_NAME_LIST}: {text!r}")
    return case_name, float(rate)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--client", type=_parse_client, action="append", required=True,
                        metavar="CASE:RATE", help="a client class; repeat for several")
    parser.add_argument("--duration", type=float, default=20, help="seconds of load")
    parser.add_argument("--max-time-ms", type=int, default=200, help="authorizer time limit")
    parser.add_argument("--cpu-quota", type=int, help="gateway CPU quota, in percent of a CPU")
    parser.add_argument("--gateway-cpus", help="CPU list the gateway is pinned to (taskset)")
    parser.add_argument("--no-token-cache", action="store_true",
                        help="turn the gateway's token cache off")
    parser.add_argument("--machine", default="unnamed", help="name of the machine")
    parser.add_argument("--output", type=Path, help="JSON file to write")
    argument_namespace = parser.parse_args()

    name_counter = Counter()
    spec_list = []
    for case_name, rate in argument_namespace.client:
        name_counter[case_name] += 1
        count = name_counter[case_name]
        name = case_name if count == 1 else f"{case_name}_{count}"
        spec_list.append(ClientSpec(name, case_name, rate))

    client_list, probe_dict, gateway_cpu_max = run(
        spec_list, argument_namespace.duration, argument_namespace.max_time_ms,
        argument_namespace.cpu_quota, argument_namespace.gateway_cpus,
        not argument_namespace.no_token_cache)

    settings_dict = {"clients": [f"{spec.case_name}:{spec.rate:g}" for spec in spec_list],
                     "duration": argument_namespace.duration,
                     "max_time_ms": argument_namespace.max_time_ms,
                     "cpu_quota": argument_namespace.cpu_quota,
                     "gateway_cpus": argument_namespace.gateway_cpus,
                     "gateway_cpu_max": gateway_cpu_max,
                     "token_cache": not argument_namespace.no_token_cache}
    result_dict = {"metadata": machine.get_metadata(argument_namespace.machine, settings_dict),
                   "clients": client_list, "probe": probe_dict}

    if argument_namespace.output is not None:
        argument_namespace.output.parent.mkdir(parents=True, exist_ok=True)
        argument_namespace.output.write_text(json.dumps(result_dict, indent=2) + "\n")
    print(report.format_service(result_dict))


if __name__ == "__main__":
    main()
