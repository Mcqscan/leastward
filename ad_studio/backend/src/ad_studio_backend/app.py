"""
Intention:
    HTTP API of ad_studio: the integration point for configuring Biscuit
    caveats on MCP (Model Context Protocol) tool calls, built on the
    `agentdiet` framework. Third parties call it directly (OpenAPI spec at
    `/openapi.json`) or through the ad_studio frontend. Endpoints:
      - `GET /health`: liveness.
      - `GET /tools`: tools per server, with their `inputSchema` and the
        arguments a constraint can target (kind + allowed constraint types).
      - `POST /caveats/compile`: tool policies (JSON form of the caveat
        model) -> Datalog of the caveat block.
      - `POST /caveats/dry-run`: tool policies + one tool call -> allowed or
        denied, with the reason and the Datalog involved.

Implementation details:
    - tools come from `tool_catalog.load_tool_catalog()` (a JSON file
      standing in for MCP servers), injected as a FastAPI dependency so
      tests can override it.
    - policies use the JSON form of `agentdiet.caveats.json_form`; they are
      typed as plain objects in the OpenAPI spec for now, validation is
      done by the framework. Invalid policies -> 422 with the message.
    - dry run: a throwaway key pair signs a base token granting every
      catalog tool, the compiled caveat block is appended, and the call is
      authorized with `ts.authorize_call`. Any deny therefore comes from the
      caveat block. A projection error (e.g. an unscalable number argument)
      is reported as a deny, as it would be in production.
    - no private key is ever accepted or returned: this API only attenuates.

Usage tips:
    uv run ad-studio-backend                         # serve on 127.0.0.1:8000
    uv run uvicorn ad_studio_backend.app:app --reload
    curl http://127.0.0.1:8000/tools
    curl -X POST http://127.0.0.1:8000/caveats/dry-run \\
        -H 'content-type: application/json' \\
        -d '{"policies": [{"server": "orders.b.com", "tool": "refund_order",
              "constraints": [{"type": "at_most", "path": ["amount"], "max": "50"}]}],
             "call": {"server": "orders.b.com", "tool": "refund_order",
                      "arguments": {"order_id": "o1", "amount": 80}}}'
    open http://127.0.0.1:8000/docs                  # interactive API docs
"""

from typing import Any

from biscuit_auth import AuthorizationError, BiscuitBuilder, Fact, KeyPair
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form
from agentdiet.tool_schema import tool_schema as ts

from ad_studio_backend.tool_catalog import load_tool_catalog

app = FastAPI(title="ad_studio API", version="0.1.0")


class CompileRequest(BaseModel):
    policies: list[dict[str, Any]] = Field(
        description="tool policies in the JSON form of agentdiet.caveats.json_form"
    )


class CompileResponse(BaseModel):
    datalog: str


class ToolCall(BaseModel):
    server: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class DryRunRequest(CompileRequest):
    call: ToolCall


class DryRunResponse(BaseModel):
    allowed: bool
    reason: str | None = Field(description="why the call was denied, null if allowed")
    caveat_datalog: str
    authorizer_datalog: str | None = Field(
        description="facts projected from the call, null if projection failed"
    )


def get_tool_catalog():
    """FastAPI dependency: the current tool catalog."""
    try:
        return load_tool_catalog()
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=500, detail=f"tool catalog: {error}") from None


@app.get("/health")
def get_health():
    """Report that the API is up."""
    return {"status": "ok"}


@app.get("/tools")
def get_tools(catalog=Depends(get_tool_catalog)):
    """List tools per server, with the arguments constraints can target."""
    server_list = []
    for server_name, tool_list in catalog.tool_list_by_server_dict.items():
        server_list.append({
            "server": server_name,
            "tools": [
                {
                    "name": tool_dict["name"],
                    "description": tool_dict.get("description", ""),
                    "input_schema": tool_dict["inputSchema"],
                    "arguments": json_form.get_argument_list(tool_dict["inputSchema"]),
                }
                for tool_dict in tool_list
            ],
        })
    return {"servers": server_list}


@app.post("/caveats/compile", response_model=CompileResponse)
def compile_caveats(request: CompileRequest, catalog=Depends(get_tool_catalog)):
    """Compile tool policies into the Datalog of a caveat block."""
    block = _compile_block(request.policies, catalog)
    return CompileResponse(datalog=str(block))


@app.post("/caveats/dry-run", response_model=DryRunResponse)
def dry_run(request: DryRunRequest, catalog=Depends(get_tool_catalog)):
    """Authorize one tool call against tool policies, with a throwaway token."""
    block = _compile_block(request.policies, catalog)
    call = request.call
    key = (call.server, call.tool)
    if key not in catalog.schema_by_tool_dict:
        raise HTTPException(status_code=422, detail=f"unknown tool: {call.server}/{call.tool}")
    schema_dict = catalog.schema_by_tool_dict[key]

    try:
        fact_list = ts.get_fact_list(call.server, call.tool, call.arguments, schema_dict)
    except (ValueError, TypeError) as error:
        return DryRunResponse(allowed=False, reason=f"argument projection failed: {error}",
                              caveat_datalog=str(block), authorizer_datalog=None)
    authorizer_datalog = ts.get_authorizer_source(fact_list, ts.get_policy_list())

    token = _make_base_token(catalog).append(block)
    try:
        ts.authorize_call(token, call.server, call.tool, call.arguments, schema_dict)
    except AuthorizationError as error:
        return DryRunResponse(allowed=False, reason=str(error), caveat_datalog=str(block),
                              authorizer_datalog=authorizer_datalog)
    return DryRunResponse(allowed=True, reason=None, caveat_datalog=str(block),
                          authorizer_datalog=authorizer_datalog)


def _compile_block(policy_json_list, catalog):
    """parse and compile policies; raise 422 on invalid input."""
    try:
        policy_list = json_form.tool_policy_list_from_json(policy_json_list)
        return cv.compile_caveat_block(policy_list, catalog.schema_by_tool_dict)
    except (ValueError, TypeError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from None


def _make_base_token(catalog):
    """return a token granting every catalog tool, signed by a throwaway key."""
    builder = BiscuitBuilder()
    for server_name, tool_name in catalog.schema_by_tool_dict:
        builder.add_fact(Fact("right({server}, {tool})",
                              {"server": server_name, "tool": tool_name}))
    return builder.build(KeyPair().private_key)
