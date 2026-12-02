"""
Intention:
    Animated hero of the README, MCP (Model Context Protocol) variant: the
    same story as the functions-mode hero (`hero_demo.py`), told over MCP
    with an embedded-mode server, steps on the left, the real result of each
    on the right, revealed one step at a time so that a VHS recording plays
    as an animation. In about fifteen seconds a visitor sees that:
    1. an MCP server keeps its tool code unchanged and adds Leastward in a
       few lines;
    2. the agent narrows its token for `pay` from `amount` at most 100 to at
       most 20, offline;
    3. with the narrowed token, `tools/list` shows `pay` with the narrowed
       limit, a call with 15 runs, a call with 50 is refused with a readable
       reason that the model receives as a tool result;
    4. a token the agent signs with its own key is refused (HTTP 401).
    Every result on the right comes from real HTTP requests to a real server
    process; nothing is hardcoded, and a message too long for its column is
    wrapped, never shortened.

Implementation details:
    - the server is an MCP SDK `MCPServer` with one tool, `pay`, protected
      by `ServerAuthorization` (no root key id, no resource check), served
      by uvicorn on 127.0.0.1 on a free port in a background thread,
      started once its step ran and stopped at the end. Logging is
      disabled: no boot logs, no audit events on screen.
    - there is no issuer: the operator's root token is compiled in the
      script with the operator's key, labelled on screen as the issuer's job.
    - the holder reads `pay`'s `inputSchema` from `tools/list` with the root
      token (`leastward.holder.fetch_tool_list`) and appends a caveat block
      (`compile_caveat_block`).
    - `STEP_LIST` holds the lines shown on the left; each step is executed
      with `exec` (top-level `await` allowed) in one namespace holding the
      imports, `URL` and `connect`, so the left column is the code that
      runs. Steps inside `async with connect(...)` run one by one under that
      context (the header line is derived from it). The value of a step is
      its assigned name, or its last expression.
    - `connect(token)`: the SDK's `Client` over Streamable HTTP with
      `Authorization: Bearer <token>` (plain base64 text form); an HTTP
      error response is recorded by a response hook, since the SDK raises
      only a generic `MCPError`; the first one recorded is what the screen
      shows for a refused connection (status, reason, `WWW-Authenticate`).
      Any other exception ends the demo with a traceback and a non-zero exit.
    - results: green `✓` (type of the value, or the listing's description and
      the `amount` property of its `inputSchema`, or the tool result's text),
      red `✗` for a tool result with `isError` or an HTTP error; dim for
      labels and comments.
    - with pauses (the default), the screen is cleared, the cursor hidden,
      and the final frame held for `HOLD_SECONDS` before exiting, so the
      shell prompt never enters the recording.

Usage tips:
    .venv/bin/python assets/hero/mcp_hero_demo.py             (animated)
    .venv/bin/python assets/hero/mcp_hero_demo.py --no-pause  (instant, tests)
    vhs assets/hero/mcp_hero_dark.tape && vhs assets/hero/mcp_hero_light.tape
    (from the repository root; both source mcp_hero.tape)
    The test is python/leastward/tests/test_mcp_hero_demo.py.
"""

import ast
import asyncio
import contextlib
import json
import logging
import socket
import sys
import textwrap
import threading
import time

import uvicorn
from leastward.biscuit import KeyPair
from leastward.caveats.caveats import AtMost, ToolPolicy, compile_caveat_block, compile_grant_block
from leastward.holder import fetch_tool_list
from leastward.mcp_server import ServerAuthorization
from leastward.resource_server import TrustedIssuer
from mcp import Client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client
from mcp.server.mcpserver import MCPServer

SERVER_STEP = (
    'lw = ServerAuthorization("payments", URL, "https://issuer.example",\n'
    '    {None: TrustedIssuer("operator", None, operator.public_key,\n'
    '                         frozenset({"payments"}))})\n'
    'mcp = MCPServer("payments", token_verifier=lw.token_verifier,\n'
    "                auth=lw.auth_settings)\n"
    "lw.protect(mcp)\n"
    "\n"
    "@mcp.tool()\n"
    "def pay(amount: int) -> str:\n"
    '    return f"paid {amount}"'
)

# each item is a dim label (str), None for a blank line, or a step: (code,
# name of the token of its `async with connect(...)` block, or None)
STEP_LIST = [
    ("operator = KeyPair()", None),
    None,
    "# the MCP server: its tool code, plus Leastward",
    (SERVER_STEP, None),
    None,
    "# the issuer's job (no issuer in this demo): the operator's root token",
    (('token = compile_grant_block([ToolPolicy(server="payments", tool="pay",\n'
      '    constraints=[AtMost(path=["amount"], max=100)])],\n'
      '    {("payments", "pay"): (await mcp.list_tools())[0].input_schema}\n'
      ").build(operator.private_key)"), None),
    None,
    "# the agent narrows its token to 20, offline",
    ("schema = (await fetch_tool_list(URL, token.to_base64()))[0].input_schema", None),
    (('child = token.append(compile_caveat_block([ToolPolicy(server="payments",\n'
      '    tool="pay", constraints=[AtMost(path=["amount"], max=20)])],\n'
      '    {("payments", "pay"): schema}))'), None),
    None,
    "# the agent calls the server with the narrowed token",
    ("(await fetch_tool_list(URL, child.to_base64()))[0]", None),
    ('await client.call_tool("pay", {"amount": 15})', "child"),
    ('await client.call_tool("pay", {"amount": 50})', "child"),
    None,
    "# a token the agent signs with its own key",
    (('forged = compile_grant_block([ToolPolicy(server="payments", tool="pay")],\n'
      '    {("payments", "pay"): schema}).build(KeyPair().private_key)'), None),
    ('await client.call_tool("pay", {"amount": 10_000})', "forged"),
]

GREEN = "\033[32m"
RED = "\033[31m"
DIM = "\033[2m"
RESET = "\033[0m"

GAP = "  "
RIGHT_WIDTH = 48
STEP_PAUSE_SECONDS = 0.5
RESULT_PAUSE_SECONDS = 0.4
HOLD_SECONDS = 5.0

_http_error_list = []


def _get_left_width():
    width_list = []
    for item in STEP_LIST:
        if isinstance(item, tuple):
            code, context = item
            width_list += [len(line) + 4 * (context is not None) for line in code.splitlines()]
            if context is not None:
                width_list.append(len(_get_context_line(context)))

    return max(width_list)


def _get_context_line(context):
    return f"async with connect({context}) as client:"


@contextlib.asynccontextmanager
async def connect(token):
    """Yield an MCP client of the demo's server sending `token` as Bearer."""
    http_client = create_mcp_http_client(headers={"Authorization": f"Bearer {token.to_base64()}"})

    async def record_http_error(response):
        if response.status_code >= 400:
            _http_error_list.append(response)

    http_client.event_hooks["response"].append(record_http_error)
    async with http_client, Client(streamable_http_client(namespace["URL"],
                                                          http_client=http_client)) as client:
        yield client


def _get_free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


port = _get_free_port()
namespace = {
    "__name__": "__main__",
    "URL": f"http://127.0.0.1:{port}/mcp",
    "AtMost": AtMost,
    "KeyPair": KeyPair,
    "MCPServer": MCPServer,
    "ServerAuthorization": ServerAuthorization,
    "ToolPolicy": ToolPolicy,
    "TrustedIssuer": TrustedIssuer,
    "compile_caveat_block": compile_caveat_block,
    "compile_grant_block": compile_grant_block,
    "connect": connect,
    "fetch_tool_list": fetch_tool_list,
}


async def main():
    pause = "--no-pause" not in sys.argv[1:]
    left_width = _get_left_width()
    server = None

    if pause:
        print("\033[2J\033[H\033[?25l", end="", flush=True)

    try:
        current_context = None
        for item in STEP_LIST:
            if item is None:
                print()
                current_context = None
                continue

            if isinstance(item, str):
                print(f"{DIM}{item}{RESET}", flush=True)
                continue

            code, context = item
            if context is not None and context != current_context:
                await _sleep(pause, STEP_PAUSE_SECONDS)
                print(_get_context_line(context), flush=True)

            current_context = context
            await _run_step(code, context, left_width, pause)
            if code == SERVER_STEP:
                server = _serve(namespace["mcp"])

        if pause:
            await asyncio.sleep(HOLD_SECONDS)
            print("\033[?25h", end="", flush=True)

    finally:
        if server is not None:
            server.should_exit = True


def _serve(mcp):
    """Serve the MCP server on `port` in a background thread, once it listens."""
    config = uvicorn.Config(mcp.streamable_http_app(), host="127.0.0.1", port=port,
                            log_level="critical")
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.02)

    return server


async def _run_step(code, context, left_width, pause):
    indent = "    " if context is not None else ""
    line_list = [indent + line for line in code.splitlines()]
    source = code if context is None else (
        _get_context_line(context) + "\n" + textwrap.indent(code, "    "))

    await _sleep(pause, STEP_PAUSE_SECONDS)
    if pause:
        for line in line_list:
            print(_format_code(line))

        await asyncio.sleep(RESULT_PAUSE_SECONDS)

    _http_error_list.clear()
    try:
        value = await _execute(source)
    except Exception:
        if not _http_error_list:
            raise

        response = _http_error_list[0]
        result_list = _get_red_list(f"HTTP {response.status_code} {response.reason_phrase}", [
            f"WWW-Authenticate: {response.headers.get('www-authenticate')}"])
    else:
        result_list = _describe(value)

    # with pauses, the code rows are printed again with their results
    if pause:
        print(f"\033[{len(line_list)}A", end="")

    for index in range(max(len(line_list), len(result_list))):
        left = line_list[index] if index < len(line_list) else ""
        if index < len(result_list):
            padding = " " * (left_width - len(left))
            print(_format_code(left) + padding + GAP + result_list[index], flush=True)
        else:
            print(_format_code(left), flush=True)


async def _execute(source):
    """Run one step in the namespace and return its value."""
    module = ast.parse(source)
    body = module.body
    while isinstance(body[-1], (ast.With, ast.AsyncWith)):
        body = body[-1].body

    last = body[-1]
    if isinstance(last, ast.Expr):
        body[-1] = ast.Assign(targets=[ast.Name("_", ast.Store())], value=last.value)
        ast.fix_missing_locations(module)
        target = "_"
    elif isinstance(last, ast.Assign) and isinstance(last.targets[0], ast.Name):
        target = last.targets[0].id
    else:
        target = None

    code = compile(module, "<hero>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    coroutine = eval(code, namespace)
    if coroutine is not None:
        await coroutine

    return None if target is None else namespace[target]


def _describe(value):
    """Return the lines of the right column for a step's value."""
    if value is None:
        return [f"{GREEN}✓{RESET}"]

    if type(value).__name__ == "Tool":
        amount_schema = json.dumps(value.input_schema["properties"]["amount"])
        line_list = []
        for line in value.description.splitlines():
            line_list += _wrap(line)

        return [f"{GREEN}✓ tools/list: {value.name}{RESET}", *line_list,
                *_wrap(f"inputSchema amount: {amount_schema}")]

    if type(value).__name__ == "CallToolResult":
        text = value.content[0].text
        if value.is_error:
            return _get_red_list("tool result, isError: true", [text])
        return [f"{GREEN}✓ {text}{RESET}"]

    if isinstance(value, dict) and "properties" in value:
        return [f"{GREEN}✓{RESET}", *_wrap(f"amount: {json.dumps(value['properties']['amount'])}")]

    return [f"{GREEN}✓ {type(value).__name__}{RESET}"]


def _get_red_list(title, message_list):
    line_list = [f"{RED}✗ {title}{RESET}"]
    for message in message_list:
        line_list += _wrap(message)

    return line_list


def _wrap(text):
    width = RIGHT_WIDTH - 2
    line_list = []
    for line in textwrap.wrap(text, width, break_long_words=False, break_on_hyphens=False):
        line_list += [line[start:start + width] for start in range(0, len(line), width)]

    return [f"  {line}" for line in line_list]


def _format_code(line):
    comment_index = line.find(" # ")
    if comment_index < 0:
        return line

    comment_index += 1
    return line[:comment_index] + DIM + line[comment_index:] + RESET


async def _sleep(pause, seconds):
    if pause:
        await asyncio.sleep(seconds)


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    asyncio.run(main())
