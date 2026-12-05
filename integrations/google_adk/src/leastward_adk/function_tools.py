"""
Intention:
    Use functions decorated with `leastward.functions.ward` as Google ADK
    (Agent Development Kit) tools: each call the model makes is authorized
    against a Biscuit token held by the harness, never by the model, and a
    refused call comes back to the model as a tool result with the reason,
    so it can correct the call or explain the refusal, as with the gateway's
    `isError` results.

Implementation details:
    - `bind_token(function, get_token)` wraps a decorated function as an
      ADK tool function.
    - the token is passed explicitly rather than with `using`: `adk run` and
      `adk web` start the runner themselves, with no place to wrap it.
    - `return_refusal` is an ADK `on_tool_error_callback`.

Usage tips:
    from leastward_adk.function_tools import bind_token, return_refusal

    agent = LlmAgent(..., tools=[bind_token(transfer, lambda: token)],
                     on_tool_error_callback=return_refusal)
"""

import functools
import inspect

from leastward.functions import CallDeniedError, MissingTokenError


def bind_token(function, get_token):
    """Return an ADK tool function calling `function` with the token of `get_token()`.

    The returned function has the decorated function's name, docstring and
    signature (through `__wrapped__`), which ADK's `FunctionTool` turns
    into the model's tool declaration; each call runs
    `function.call(get_token(), ...)`, so the token is read on every call
    (it may be replaced between turns) and never passes through the model's
    context. Async functions get an async wrapper, which ADK awaits.

    Args:
        function (WardFunction | BoundWardFunction): A function or bound
            method decorated with `ward`.
        get_token (Callable[[], Biscuit]): The verified token to authorize
            each call against.

    Returns:
        Callable: A function with `function`'s name, docstring and signature.
    """
    if inspect.iscoroutinefunction(inspect.unwrap(function)):
        @functools.wraps(function)
        async def call_async(*args, **kwargs):
            return await function.call(get_token(), *args, **kwargs)

        return call_async

    @functools.wraps(function)
    def call(*args, **kwargs):
        return function.call(get_token(), *args, **kwargs)

    return call


def return_refusal(tool, args, tool_context, error):
    """Return a token's refusal as the tool's response; None for other errors.

    An ADK `on_tool_error_callback`: a refusal (`CallDeniedError`,
    `MissingTokenError`) becomes `{"error": reason}`, the tool's response;
    other exceptions return None, so ADK handles them as it does by default.
    """
    if isinstance(error, (CallDeniedError, MissingTokenError)):
        return {"error": str(error)}
    return None
