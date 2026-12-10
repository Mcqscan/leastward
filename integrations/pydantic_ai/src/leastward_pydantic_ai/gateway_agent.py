"""Pydantic AI agent in code mode over an MCP server behind a Leastward gateway.

The model writes Python programs (the harness's `CodeMode`) that call the
tools of one MCP server; each call is a `tools/call` carrying the token,
authorized by the gateway (or by a server in embedded mode) as a direct call
is. The token is held by the host, in `leastward.holder.GatewayLogin`, and
sent as an HTTP header: the sandbox never sees it.

Implementation details:
    - the toolset: Pydantic AI's `MCPToolset` on `LW_GATEWAY_URL`, whose
      `headers` function returns `Authorization: Bearer <token>` from the
      login, running the MCP authorization flow (browser sign-in and
      consent) when there is no valid token. Its MCP client speaks revision
      2026-07-28, the gateway's.
    - `tool_error_behavior="failed"`: a refusal (an `isError` result) is a
      `ToolFailed`, an exception in the program with the gateway's reason,
      and, uncaught, a failed `run_code` result that spends no retry.
    - `main` loads the configuration from the project's `.env`, `ENV_PATH`.
    - the listing is the token's: only the tools it grants, with its limits
      in their descriptions, which `CodeMode` shows the model as each
      function's docstring.

Usage tips:
    # with the demo running (../../demo), the variables in pydantic_ai/.env
    uv run python -m leastward_pydantic_ai.gateway_agent \\
        "list my notes and summarize the first two"
"""

import argparse
from pathlib import Path

from dotenv import load_dotenv
from leastward.holder import login_from_env
from pydantic_ai import Agent
from pydantic_ai.mcp import MCPToolset
from pydantic_ai.messages import ToolCallPart
from pydantic_ai_harness import CodeMode

# the project's `.env` (gitignored); shell variables take precedence
ENV_PATH = Path(__file__).parents[2] / ".env"
DEFAULT_MODEL = "google:gemini-3.5-flash"
INSTRUCTIONS = (
    "You are the user's assistant for their notes. If a tool refuses a call, "
    "tell the user the reason it gives instead of retrying the same call."
)


def make_agent(model, login):
    """Return the agent in code mode over the server of `login`.

    Args:
        model (Model | str): A Pydantic AI model, or its name.
        login (GatewayLogin): Gets and keeps the server's token.
    """

    async def get_headers(_ctx):
        return {"Authorization": f"Bearer {await login.get_access_token()}"}

    toolset = MCPToolset(login.gateway_url, headers=get_headers, tool_error_behavior="failed")
    return Agent(model, instructions=INSTRUCTIONS, toolsets=[toolset],
                 capabilities=[CodeMode()])


def main():
    load_dotenv(ENV_PATH)

    parser = argparse.ArgumentParser(description="Notes assistant in code mode, behind a "
                                                 "Leastward gateway.")
    parser.add_argument("prompt")
    parser.add_argument("--model", default=DEFAULT_MODEL,
                        help=f"Pydantic AI model name (default: {DEFAULT_MODEL})")
    args = parser.parse_args()

    result = make_agent(args.model, login_from_env()).run_sync(args.prompt)

    for message in result.all_messages():
        for part in message.parts:
            if isinstance(part, ToolCallPart) and part.tool_name == "run_code":
                print(f"--- program\n{part.args_as_dict().get('code')}\n")

    print(result.output)


if __name__ == "__main__":
    main()
