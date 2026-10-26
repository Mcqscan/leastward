"""
Intention:
    HTTP API of ad_studio: the integration point for configuring Biscuit
    grants and caveats on MCP (Model Context Protocol) tool calls, built on
    the `agentdiet` framework. Third parties call it directly (OpenAPI spec at
    `/openapi.json`) or through the ad_studio frontend. Endpoints:
      - `GET /health`: liveness.
      - `GET /capabilities`: whether this deployment can issue grants and
        attenuate tokens (depends on configured keys).
      - `GET /tools`: tools per server, with their `inputSchema` and the
        arguments a constraint can target (kind + allowed constraint types).
      - `POST /caveats/compile`, `POST /grants/compile`: tool policies (JSON
        form of the caveat model) -> Datalog of a caveat block / of a
        grant's authority block.
      - `POST /caveats/dry-run`, `POST /grants/dry-run`: tool policies + one
        tool call -> allowed or denied, with the reason and the Datalog.
      - `POST /caveats/attenuate`: token + tool policies -> the same token
        with the caveat block appended. Needs the root public key.
      - `POST /grants/issue`: tool policies + expiry -> a new signed token.
        Needs the root private key; off unless configured.

Implementation details:
    - tools come from `tool_catalog.load_tool_catalog()` (a tools file of
      live MCP servers and/or inline tool lists, and/or every server an
      ad_gateway lists for the studio's key); keys from `keys.py`.
      Both are FastAPI dependencies declared with `Annotated` (`CatalogDep`,
      `FreshCatalogDep`, `PrivateKeyDep`, `PublicKeyDep`, `RootKeyIdDep`),
      so tests can override them.
    - the catalog is cached on `app.state`: `GET /tools` reloads it (the UI
      calls it on page load, so a reload picks up file edits and server
      changes); the other endpoints reuse it, loading it on first use, so
      compiling or dry-running does not query MCP servers each time. An
      unreachable or rejecting MCP server or gateway -> 502, a broken tools
      file or missing signing keys for a gateway -> 500.
    - policies use the JSON form of `agentdiet.caveats.json_form`, described
      by typed models (`agentdiet.caveats.policy_models`, framework extra
      `models`) so the OpenAPI spec documents each
      constraint; validated models are then parsed by the framework, which
      stays the authority. Invalid policies or tokens -> 422 with the
      message (pydantic's error list for shape errors).
    - caveat dry run: a throwaway key signs a token granting every catalog
      tool, the caveat block is appended, so any deny comes from the caveat
      block. Grant dry run: the grant alone, signed by a throwaway key. A
      projection error (e.g. an unscalable number) is reported as a deny,
      as it would be in production.
    - grants carry no subject identity yet (pending design decision); expiry
      is required to issue. Issued tokens carry the configured root key id,
      if any (ad_gateway needs it to pick the key). Issuance is logged (tools, expiry, revocation
      ids) on the `ad_studio_backend.app` logger.
    - attenuation verifies the token with the root public key first:
      biscuit-python 0.4.0 cannot serialize an unverified token, and forged
      tokens are rejected early. The private key is never accepted from or
      returned to clients.

Usage tips:
    uv run ad-studio-backend                         # serve on 127.0.0.1:8000
    uv run ad-studio-backend --config config.local.json         # + issuing
    AD_STUDIO_ROOT_KEY_FILE=root.key uv run ad-studio-backend   # + issuing
    curl http://127.0.0.1:8000/tools
    curl -X POST http://127.0.0.1:8000/caveats/dry-run \\
        -H 'content-type: application/json' \\
        -d '{"policies": [{"server": "orders.b.com", "tool": "refund_order",
              "constraints": [{"type": "at_most", "path": ["amount"], "max": "50"}]}],
             "call": {"server": "orders.b.com", "tool": "refund_order",
                      "arguments": {"order_id": "o1", "amount": 80}}}'
    open http://127.0.0.1:8000/docs                  # interactive API docs
"""

import logging
from datetime import UTC, datetime
from typing import Annotated, Any

from agentdiet.caveats import caveats as cv
from agentdiet.caveats import json_form
from agentdiet.caveats.policy_models import ToolPolicyModel, policy_list_to_json
from agentdiet.tool_schema import tool_schema as ts
from biscuit_auth import (
    AuthorizationError,
    Biscuit,
    BiscuitBuilder,
    BiscuitSerializationError,
    BiscuitValidationError,
    Fact,
    KeyPair,
    PrivateKey,
    PublicKey,
)
from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import AwareDatetime, BaseModel, Field

from ad_studio_backend.keys import (
    KeyConfigError,
    load_root_key_id,
    load_root_private_key,
    load_root_public_key,
)
from ad_studio_backend.tool_catalog import ToolCatalog, ToolServerError, load_tool_catalog

logger = logging.getLogger(__name__)

app = FastAPI(title="ad_studio API", version="0.1.0")


class PolicyRequest(BaseModel):
    policies: list[ToolPolicyModel] = Field(
        description="allowed tools and their argument constraints"
    )


class GrantRequest(PolicyRequest):
    expires_at: AwareDatetime | None = Field(default=None, description="RFC 3339, with timezone")


class ToolCall(BaseModel):
    server: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class DryRunRequest(PolicyRequest):
    call: ToolCall


class GrantDryRunRequest(GrantRequest):
    call: ToolCall


class AttenuateRequest(PolicyRequest):
    token: str = Field(description="base64 token to restrict")


class IssueRequest(PolicyRequest):
    expires_at: AwareDatetime = Field(description="RFC 3339, with timezone; must be in the future")


class CompileResponse(BaseModel):
    datalog: str


class DryRunResponse(BaseModel):
    allowed: bool
    reason: str | None = Field(description="why the call was denied, null if allowed")
    policy_datalog: str = Field(description="the compiled caveat block or grant")
    authorizer_datalog: str | None = Field(
        description="facts projected from the call, null if projection failed"
    )


class TokenResponse(BaseModel):
    token: str = Field(description="base64 token")
    block_count: int
    revocation_ids: list[str] = Field(description="one per block; revoking any revokes the token")


class Capabilities(BaseModel):
    issue: bool
    attenuate: bool
    root_public_key: str | None


async def get_fresh_tool_catalog(request: Request):
    """FastAPI dependency: reload the tool catalog and cache it."""
    try:
        catalog = await load_tool_catalog()
    except ToolServerError as error:
        raise HTTPException(status_code=502, detail=f"tool catalog: {error}") from None
    except (OSError, ValueError) as error:
        raise HTTPException(status_code=500, detail=f"tool catalog: {error}") from None
    request.app.state.tool_catalog = catalog
    return catalog


async def get_tool_catalog(request: Request):
    """FastAPI dependency: the cached tool catalog, loaded on first use."""
    catalog = getattr(request.app.state, "tool_catalog", None)
    if catalog is None:
        catalog = await get_fresh_tool_catalog(request)
    return catalog


def get_root_private_key():
    """FastAPI dependency: the root PrivateKey, or None if issuing is off."""
    try:
        return load_root_private_key()
    except KeyConfigError as error:
        raise HTTPException(status_code=500, detail=str(error)) from None


def get_root_public_key():
    """FastAPI dependency: the root PublicKey, or None if not configured."""
    try:
        return load_root_public_key()
    except KeyConfigError as error:
        raise HTTPException(status_code=500, detail=str(error)) from None


def get_root_key_id():
    """FastAPI dependency: the root key id for signed tokens, or None."""
    try:
        return load_root_key_id()
    except KeyConfigError as error:
        raise HTTPException(status_code=500, detail=str(error)) from None


CatalogDep = Annotated[ToolCatalog, Depends(get_tool_catalog)]
FreshCatalogDep = Annotated[ToolCatalog, Depends(get_fresh_tool_catalog)]
PrivateKeyDep = Annotated[PrivateKey | None, Depends(get_root_private_key)]
PublicKeyDep = Annotated[PublicKey | None, Depends(get_root_public_key)]
RootKeyIdDep = Annotated[int | None, Depends(get_root_key_id)]


@app.get("/health")
def get_health():
    """Report that the API is up."""
    return {"status": "ok"}


@app.get("/capabilities", response_model=Capabilities)
def get_capabilities(private_key: PrivateKeyDep, public_key: PublicKeyDep):
    """Report which token operations this deployment supports."""
    return Capabilities(
        issue=private_key is not None,
        attenuate=public_key is not None,
        root_public_key=repr(public_key) if public_key is not None else None,
    )


@app.get("/tools")
def get_tools(catalog: FreshCatalogDep):
    """List tools per server (reloading them), with the arguments constraints can target."""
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
def compile_caveats(request: PolicyRequest, catalog: CatalogDep):
    """Compile tool policies into the Datalog of a caveat block."""
    return CompileResponse(datalog=str(_compile_caveat_block(request.policies, catalog)))


@app.post("/caveats/dry-run", response_model=DryRunResponse)
def dry_run_caveats(request: DryRunRequest, catalog: CatalogDep):
    """Authorize one tool call against a caveat block, with a throwaway token."""
    block = _compile_caveat_block(request.policies, catalog)
    token = _make_base_token(catalog).append(block)
    return _dry_run(token, str(block), request.call, catalog)


@app.post("/caveats/attenuate", response_model=TokenResponse)
def attenuate(request: AttenuateRequest, catalog: CatalogDep, public_key: PublicKeyDep):
    """Append the caveat block compiled from the policies to a token."""
    if public_key is None:
        raise HTTPException(status_code=503, detail="attenuation is not configured: set "
                            "AD_STUDIO_CONFIG, AD_STUDIO_ROOT_PUBLIC_KEY or AD_STUDIO_ROOT_KEY_FILE")
    block = _compile_caveat_block(request.policies, catalog)
    try:
        token = Biscuit.from_base64(request.token.strip(), public_key)
    except (BiscuitValidationError, BiscuitSerializationError) as error:
        raise HTTPException(status_code=422, detail=f"invalid token: {error}") from None
    return _make_token_response(token.append(block))


@app.post("/grants/compile", response_model=CompileResponse)
def compile_grant(request: GrantRequest, catalog: CatalogDep):
    """Compile tool policies into the Datalog of a grant's authority block."""
    builder = _compile_grant_builder(request.policies, catalog, request.expires_at)
    return CompileResponse(datalog=str(builder))


@app.post("/grants/dry-run", response_model=DryRunResponse)
def dry_run_grant(request: GrantDryRunRequest, catalog: CatalogDep):
    """Authorize one tool call against a grant signed by a throwaway key."""
    builder = _compile_grant_builder(request.policies, catalog, request.expires_at)
    token = builder.build(KeyPair().private_key)
    return _dry_run(token, str(builder), request.call, catalog)


@app.post("/grants/issue", response_model=TokenResponse)
def issue_grant(request: IssueRequest, catalog: CatalogDep, private_key: PrivateKeyDep,
                root_key_id: RootKeyIdDep):
    """Sign a new token granting the policies until expires_at."""
    if private_key is None:
        raise HTTPException(status_code=503,
                            detail="issuing is not configured: "
                                   "set AD_STUDIO_CONFIG or AD_STUDIO_ROOT_KEY_FILE")
    if request.expires_at <= datetime.now(tz=UTC):
        raise HTTPException(status_code=422, detail="expires_at must be in the future")
    builder = _compile_grant_builder(request.policies, catalog, request.expires_at)
    if root_key_id is not None:
        builder.set_root_key_id(root_key_id)
    token = builder.build(private_key)
    logger.info("issued grant: tools=%s expires_at=%s revocation_ids=%s",
                [(p.server, p.tool) for p in request.policies],
                request.expires_at.isoformat(), token.revocation_ids)
    return _make_token_response(token)


def _parse_policies(policy_model_list):
    """parse validated models with the framework; raise 422 on invalid input."""
    try:
        return json_form.tool_policy_list_from_json(policy_list_to_json(policy_model_list))
    except (ValueError, TypeError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from None


def _compile_caveat_block(policy_model_list, catalog):
    """parse and compile a caveat block; raise 422 on invalid input."""
    policy_list = _parse_policies(policy_model_list)
    try:
        return cv.compile_caveat_block(policy_list, catalog.schema_by_tool_dict)
    except (ValueError, TypeError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from None


def _compile_grant_builder(policy_model_list, catalog, expires_at):
    """parse and compile a grant's authority block; raise 422 on invalid input."""
    policy_list = _parse_policies(policy_model_list)
    if not policy_list:
        raise HTTPException(status_code=422, detail="a grant needs at least one tool policy")
    try:
        return cv.compile_grant_block(policy_list, catalog.schema_by_tool_dict,
                                      expires_at=expires_at)
    except (ValueError, TypeError) as error:
        raise HTTPException(status_code=422, detail=str(error)) from None


def _dry_run(token, policy_datalog, call, catalog):
    """authorize call against token and describe the outcome."""
    key = (call.server, call.tool)
    if key not in catalog.schema_by_tool_dict:
        raise HTTPException(status_code=422, detail=f"unknown tool: {call.server}/{call.tool}")
    schema_dict = catalog.schema_by_tool_dict[key]

    try:
        fact_list = ts.get_fact_list(call.server, call.tool, call.arguments, schema_dict)
    except (ValueError, TypeError) as error:
        return DryRunResponse(allowed=False, reason=f"argument projection failed: {error}",
                              policy_datalog=policy_datalog, authorizer_datalog=None)
    authorizer_datalog = ts.get_authorizer_source(fact_list, ts.get_policy_list())

    try:
        ts.authorize_call(token, call.server, call.tool, call.arguments, schema_dict)
    except AuthorizationError as error:
        return DryRunResponse(allowed=False, reason=str(error), policy_datalog=policy_datalog,
                              authorizer_datalog=authorizer_datalog)
    return DryRunResponse(allowed=True, reason=None, policy_datalog=policy_datalog,
                          authorizer_datalog=authorizer_datalog)


def _make_base_token(catalog):
    """return a token granting every catalog tool, signed by a throwaway key."""
    builder = BiscuitBuilder()
    for server_name, tool_name in catalog.schema_by_tool_dict:
        builder.add_fact(Fact("right({server}, {tool})",
                              {"server": server_name, "tool": tool_name}))
    return builder.build(KeyPair().private_key)


def _make_token_response(token):
    return TokenResponse(token=token.to_base64(), block_count=token.block_count(),
                         revocation_ids=token.revocation_ids)
