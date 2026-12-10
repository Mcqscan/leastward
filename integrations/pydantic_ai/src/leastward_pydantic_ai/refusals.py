"""Refusals of `ward` functions as failed tool results, for Pydantic AI agents.

Pydantic AI relays only `ModelRetry` and `ToolFailed` from a tool to the
model: any other exception ends the run when the model calls the tool
directly, and costs one of `run_code`'s retries in code mode. A token's
refusal is final for the call, so `report_refusals` makes it a `ToolFailed`,
as the gateway's `isError` results are with an MCP toolset's
`tool_error_behavior="failed"`.

Usage tips:
    from leastward_pydantic_ai.refusals import report_refusals

    agent = Agent(model, tools=[transfer],
                  capabilities=[CodeMode(), report_refusals()])
"""

from leastward.functions import CallDeniedError, MissingTokenError
from pydantic_ai.capabilities import Hooks
from pydantic_ai.exceptions import ToolFailed


def report_refusals():
    """Return a capability turning a token's refusal into a failed tool result.

    A `Hooks` capability whose `tool_execute_error` hook raises
    `ToolFailed(reason)` for `CallDeniedError` and `MissingTokenError`, and
    re-raises any other exception unchanged. It applies to the calls a
    `run_code` program makes as well as to direct calls: in the program the
    refusal is an exception with the reason as its message, and, uncaught,
    ends the program with a failed `run_code` result that spends no retry.
    """
    return Hooks(tool_execute_error=_raise_refusal)


async def _raise_refusal(ctx, *, call, tool_def, args, error):
    if isinstance(error, (CallDeniedError, MissingTokenError)):
        raise ToolFailed(str(error)) from error
    raise error
