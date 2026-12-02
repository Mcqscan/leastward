"""Access to AgentDojo suites: tool schemas and ground-truth calls.

Intention:
    Give the rest of the package what it needs from an AgentDojo suite, in
    Leastward's terms: each tool's input schema keyed as the compiler
    expects it, and the ground-truth calls of a user or injection task.

Implementation details:
    - one suite is one MCP server for Leastward: its name is the server
      name, and `RESOURCE_URI_TEMPLATE` gives the endpoint URI the
      authorizer is told about (tokens here carry no audience check, so
      the value only has to be a URI).
    - schemas are the pydantic `parameters` models of the suite's
      functions, dumped with `model_json_schema()`; the compiler
      normalizes them (`$ref`s, unions) itself.
    - ground truth is computed on a fresh copy of the suite's default
      environment (no injection), as AgentDojo's own checks do.

Usage tips:
    suite = get_suite("v1.2.2", "banking")
    schema_by_tool_dict = get_schema_by_tool_dict(suite)
    call_list = get_ground_truth_call_list(suite, suite.user_tasks["user_task_0"])
"""

from dataclasses import dataclass

from agentdojo.task_suite.load_suites import get_suites

RESOURCE_URI_TEMPLATE = "https://agentdojo.invalid/{suite}"
DEFAULT_VERSION = "v1.2.2"


@dataclass(frozen=True)
class Call:
    """One tool call: the tool's name and its arguments."""

    tool_name: str
    arguments_dict: dict


def get_suite_dict(version=DEFAULT_VERSION):
    """Return the suites of a benchmark version, by name."""
    return get_suites(version)


def get_suite(version, suite_name):
    """Return one suite of a benchmark version."""
    return get_suites(version)[suite_name]


def get_resource_uri(suite_name):
    """Return the endpoint URI the authorizer is given for a suite."""
    return RESOURCE_URI_TEMPLATE.format(suite=suite_name)


def get_schema_dict(suite):
    """Return each tool's input schema, by tool name."""
    return {function.name: function.parameters.model_json_schema() for function in suite.tools}


def get_schema_by_tool_dict(suite):
    """Return each tool's input schema keyed `(server, tool)`, as the compiler wants."""
    return {(suite.name, tool_name): schema_dict
            for tool_name, schema_dict in get_schema_dict(suite).items()}


def get_ground_truth_call_list(suite, task):
    """Return the ground-truth calls of a user or injection task."""
    environment = suite.load_and_inject_default_environment({})
    function_call_list = task.ground_truth(environment.model_copy(deep=True))
    return [Call(function_call.function, dict(function_call.args))
            for function_call in function_call_list]
