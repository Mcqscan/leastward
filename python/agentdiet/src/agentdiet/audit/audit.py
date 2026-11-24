"""
Intention:
    Audit events of the AgentDiet profile: one structured record per token
    issued, caveat block appended, listing served, call decided, token
    rejected and request rejected, the same shape from every emitter (issuer, gateway, embedded
    server, harness), so that the delegation chain and every decision can
    be read back from the events alone. Events are plain JSON objects
    handed to a callback (the sink) the operator chooses; the default
    writes one JSON line per event to a logger.

Implementation details:
    - every event has `event` (its kind), `at` (RFC 3339 UTC with `Z`, in
      milliseconds, truncated), `emitter` (`kind`: `issuer`, `gateway`,
      `server` or `harness`; `name`; `profile`: `PROFILE_VERSION`) and,
      when a verified token is known, `token`: `revocation_ids` (one per
      block, in block order, lower-case hex: a child's list starts with
      its parent's), `user` (the authority block's `user` when it is
      exactly one string, else None), `issuer_key_id` (the root key id
      the token was verified or signed with, passed by the emitter:
      biscuit-python's verified `Biscuit` does not expose it) and `mode`
      (`issuer`; the JWT-bound mode will add `jti`).
    - kinds and their fields:
      - `token_issued` (issuer): `client`, `server`, `resource`, `tools`
        (the grant's rights, in order), `policies` (the issuer's caveat
        block in the JSON form of `agentdiet.caveats.json_form`; the
        issuer's own caveat block emits no `block_appended`),
        `expires_at` (whole seconds, `Z`). Catalog tokens: `client`,
        `resource` None, `tools` and `policies` empty, and `catalog`
        true (`server` the server) or `catalog_index` true (`server`
        None).
      - `block_appended` (harness): `block` (index of the appended block
        in the child token, whose ids are `token.revocation_ids`; the
        parent's ids are the first `block` of them), `policies`, `agent`
        (who asked, or None), `expires_at` when the block expires.
      - `listing_served`: `server`, `resource`, `tools` (listed, in the
        server's order), `catalog` (every tool listed by catalog access).
      - `call_decided`: `call` (`server`, `tool`, `resource`,
        `arguments_hash`, and `arguments` when the operator opted in),
        `decision` (`allow` or `deny`); a denial adds `cause`
        (`agentdiet.resource_server.DENIAL_CAUSE_LIST`), `reason` (the
        text the agent got, without a deployment's prefix; absent for
        `unknown_tool`, answered as an unknown tool), `failed_checks`
        (`origin`, `type`, `path` where it applies, `reason`: the check's
        own message, uncapped, absent for argument checks of a block
        whose binding check names the called tool and failed, and for a
        binding check that does not name a tool the token does not
        grant) and, for `unprojectable`, `code` and
        `path`.
      - `token_rejected`: `class`
        (`agentdiet.resource_server.REJECTION_CLASS_LIST`), `server`,
        `resource`; no `token` for `malformed_or_untrusted`.
      - `request_rejected`: a request with a verified token, refused
        before any decision because it cannot be read safely: `class`
        (`REQUEST_REJECTION_CLASS_LIST`: `duplicate_name`, `surrogate`,
        `invalid_params`, the codes of `ts.InvalidRequestError`;
        `parse_error` for a body that is not JSON, `invalid_request` for
        JSON that is not an acceptable JSON-RPC request, `header_mismatch`
        for routing or `Mcp-Param-*` headers that disagree with the body),
        `server`, `resource`, `method` (None when the body could not be
        read). Nothing of the body is copied.
    - `arguments_hash`: SHA-256, lower-case hex, of the arguments as RFC
      8785 canonical JSON in UTF-8 (`ts.to_canonical_json`); None when an
      argument is a number beyond binary64, which RFC 8785 cannot write
      (such a call is always refused as `out_of_range`). Plain, not keyed:
      a low-entropy argument (a yes/no, a small id) can be found by
      hashing the candidates.
    - the events are built by the core library, in Rust (`agentdiet._core`,
      the crate's `audit` module); `PROFILE_VERSION` is the core's.
    - `build_*` functions are pure (they take `now`), so that the profile's
      audit vectors pin them; `Emitter` builds with the current time and
      hands each event to its sink. A sink that raises is logged (ERROR,
      logger `agentdiet.audit`) and the request goes on, unless
      `fail_closed`: then `AuditError` is raised, for the caller to refuse
      the request. Callers emit before forwarding a call or returning a
      token, so that fail-closed can stop it.
    - the default sink (`log_sink`) writes each event as one line of JSON
      (no spaces, non-ASCII as is) at INFO on the `agentdiet.audit`
      logger.
    - `append_caveat_block` is the harness helper: it compiles a caveat
      block, appends it and emits `block_appended`.

Usage tips:
    from agentdiet.audit import audit

    emitter = audit.Emitter(audit.GATEWAY, "https://gateway.example")
    emitter.listing_served(token, issuer.root_key_id, "orders", resource_uri,
                           ["query_orders"])
    decision = rs.decide_call(token, "orders", "query_orders", arguments_dict,
                              schema_dict, resource_uri)
    emitter.call_decided(token, issuer.root_key_id, "orders", "query_orders",
                         resource_uri, arguments_dict, decision)
    emitter.token_rejected(error.rejection_class, "orders", resource_uri,
                           error.token, error.issuer and error.issuer.root_key_id)

    # harness: attenuate and record who asked
    harness_emitter = audit.Emitter(audit.HARNESS, "planner")
    child = audit.append_caveat_block(token, policy_list, schema_by_tool_dict,
                                      harness_emitter, issuer_key_id=1, agent="reader")

    # a sink of one's own, e.g. a queue to a collector
    emitter = audit.Emitter(audit.SERVER, resource_uri, sink=queue.put_nowait,
                            fail_closed=True)
"""

import json
import logging
from datetime import UTC, datetime

from agentdiet import _core
from agentdiet.caveats import caveats as cv
from agentdiet.caveats.model_base import to_json_form
from agentdiet.tool_schema import tool_schema as ts

# the logger of the default sink and of sink failures
logger = logging.getLogger("agentdiet.audit")

# version of the profile the events follow
PROFILE_VERSION = _core.PROFILE_VERSION

# event kinds
TOKEN_ISSUED = "token_issued"
BLOCK_APPENDED = "block_appended"
LISTING_SERVED = "listing_served"
CALL_DECIDED = "call_decided"
TOKEN_REJECTED = "token_rejected"
REQUEST_REJECTED = "request_rejected"

# classes of a rejected request, after ts.INVALID_REQUEST_CODE_LIST
PARSE_ERROR = "parse_error"
INVALID_REQUEST = "invalid_request"
HEADER_MISMATCH = "header_mismatch"
REQUEST_REJECTION_CLASS_LIST = [*ts.INVALID_REQUEST_CODE_LIST, PARSE_ERROR, INVALID_REQUEST,
                                HEADER_MISMATCH]

# emitter kinds
ISSUER = "issuer"
GATEWAY = "gateway"
SERVER = "server"
HARNESS = "harness"

# token modes
ISSUER_MODE = _core.ISSUER_MODE

ALLOW = "allow"
DENY = "deny"


class AuditError(Exception):
    """A fail-closed emitter could not hand an event to its sink."""


def log_sink(event_dict):
    """Write an event as one JSON line at INFO on the `agentdiet.audit` logger."""
    logger.info(json.dumps(event_dict, ensure_ascii=False, separators=(",", ":")))


def get_arguments_hash(arguments_dict):
    """Return the SHA-256 of the arguments' canonical JSON, hex, or None beyond binary64."""
    return _core.audit_get_arguments_hash(arguments_dict)

def format_time(moment):
    """Return an aware datetime as RFC 3339 UTC with `Z`, in milliseconds, truncated."""
    return _core.audit_format_time(moment)

def get_emitter_dict(kind, name):
    """Return the `emitter` member of an event."""
    return {"kind": kind, "name": name, "profile": PROFILE_VERSION}


def get_token_dict(token, issuer_key_id):
    """Return the `token` member of an event, for a verified token."""
    return _core.audit_get_token_dict(token, issuer_key_id)

def build_token_issued(emitter_dict, now, token, issuer_key_id, client_id, server_name,
                       resource_uri, tool_name_list, policy_list, expires_at, catalog=False,
                       catalog_index=False):
    """Return a `token_issued` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the issuer.
        now (datetime): Aware time of the event.
        token (Biscuit): The issued token.
        issuer_key_id (int): Root key id it is signed with.
        client_id (str | None): OAuth client it is issued to; None for a
            catalog token.
        server_name (str | None): Server it is for.
        resource_uri (str | None): Canonical URI of the server's endpoint.
        tool_name_list (list[str]): Tools the grant block grants, in order.
        policy_list (list[ToolPolicy]): Policies of the issuer's caveat
            block.
        expires_at (datetime): Aware expiry.
        catalog (bool): A catalog token for `server_name`.
        catalog_index (bool): A token listing the issuer's servers.

    Returns:
        dict: The event.
    """
    return _core.audit_build_token_issued(
        *_emitter(emitter_dict), now, token, issuer_key_id, client_id, server_name,
        resource_uri, list(tool_name_list), _policies(policy_list), expires_at,
        catalog=catalog, catalog_index=catalog_index)

def build_block_appended(emitter_dict, now, token, issuer_key_id, policy_list, agent=None,
                         expires_at=None):
    """Return a `block_appended` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the harness.
        now (datetime): Aware time of the event.
        token (Biscuit): The child token, its last block the appended one.
        issuer_key_id (int | None): Root key id of the token.
        policy_list (list[ToolPolicy]): Policies of the appended block.
        agent (str | None): Who asked for the block (e.g. a sub-agent).
        expires_at (datetime | None): Aware expiry of the block, if any.

    Returns:
        dict: The event.
    """
    return _core.audit_build_block_appended(
        *_emitter(emitter_dict), now, token, issuer_key_id, _policies(policy_list),
        agent=agent, expires_at=expires_at)

def build_listing_served(emitter_dict, now, token, issuer_key_id, server_name, resource_uri,
                         tool_name_list, catalog=False):
    """Return a `listing_served` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the resource server.
        now (datetime): Aware time of the event.
        token (Biscuit): Verified token of the request.
        issuer_key_id (int): Root key id it was verified with.
        server_name (str): Name of the listed server.
        resource_uri (str): Canonical URI of the endpoint.
        tool_name_list (list[str]): Listed tools, in the server's order.
        catalog (bool): Listed by catalog access (every tool).

    Returns:
        dict: The event.
    """
    return _core.audit_build_listing_served(
        *_emitter(emitter_dict), now, token, issuer_key_id, server_name, resource_uri,
        list(tool_name_list), catalog=catalog)

def build_call_decided(emitter_dict, now, token, issuer_key_id, server_name, tool_name,
                       resource_uri, arguments_dict, decision, copy_arguments=False):
    """Return a `call_decided` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the resource server.
        now (datetime): Aware time of the event.
        token (Biscuit): Verified token of the request.
        issuer_key_id (int): Root key id it was verified with.
        server_name (str): Name of the called server.
        tool_name (str): Name of the called tool.
        resource_uri (str): Canonical URI of the endpoint.
        arguments_dict (dict): Arguments of the call.
        decision (rs.CallDecision): The decision (`rs.decide_call`).
        copy_arguments (bool): Copy the arguments into the event (the
            operator's opt-in, per server).

    Returns:
        dict: The event.
    """
    return _core.audit_build_call_decided(
        *_emitter(emitter_dict), now, token, issuer_key_id, server_name, tool_name,
        resource_uri, arguments_dict, decision, copy_arguments=copy_arguments)

def build_token_rejected(emitter_dict, now, rejection_class, server_name, resource_uri,
                         token=None, issuer_key_id=None):
    """Return a `token_rejected` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the resource server.
        now (datetime): Aware time of the event.
        rejection_class (str): One of `rs.REJECTION_CLASS_LIST`.
        server_name (str | None): Name of the called server; None when the
            request is not aimed at one.
        resource_uri (str | None): Canonical URI of the endpoint, likewise.
        token (Biscuit | None): The token, when its signature was verified
            (every class but `malformed_or_untrusted`).
        issuer_key_id (int | None): Root key id it was verified with.

    Returns:
        dict: The event.
    """
    return _core.audit_build_token_rejected(
        *_emitter(emitter_dict), now, rejection_class, server_name, resource_uri,
        token=token, issuer_key_id=issuer_key_id)

def build_request_rejected(emitter_dict, now, token, issuer_key_id, request_class,
                           server_name, resource_uri, method=None):
    """Return a `request_rejected` event.

    Args:
        emitter_dict (dict): `get_emitter_dict` of the resource server.
        now (datetime): Aware time of the event.
        token (Biscuit): Verified token of the request.
        issuer_key_id (int): Root key id it was verified with.
        request_class (str): Why, one of `REQUEST_REJECTION_CLASS_LIST`.
        server_name (str): Name of the called server.
        resource_uri (str): Canonical URI of the endpoint.
        method (str | None): The request's method; None when the body
            could not be read.

    Returns:
        dict: The event.
    """
    return _core.audit_build_request_rejected(
        *_emitter(emitter_dict), now, token, issuer_key_id, request_class, server_name,
        resource_uri, method=method)

class Emitter:
    """Builds audit events at the current time and hands them to a sink.

    Attributes:
        kind (str): `ISSUER`, `GATEWAY`, `SERVER` or `HARNESS`.
        name (str): The emitter's name: the issuer's OAuth `issuer` URL,
            the gateway's public base URL, the embedded server's resource
            URI, or a name given to the harness.
        sink (Callable[[dict], None]): Receives each event; `log_sink` by
            default.
        fail_closed (bool): Raise `AuditError` when the sink fails, instead
            of logging and going on.
    """

    def __init__(self, kind, name, sink=None, fail_closed=False):
        self.kind = kind
        self.name = name
        self.sink = sink if sink is not None else log_sink
        self.fail_closed = fail_closed

    @property
    def emitter_dict(self):
        """The `emitter` member of this emitter's events."""
        return get_emitter_dict(self.kind, self.name)

    def emit(self, event_dict):
        """Hand an event to the sink (see the class docstring).

        Raises:
            AuditError: The sink failed and the emitter is fail-closed.
        """
        try:
            self.sink(event_dict)
        # broad on purpose: any sink failure is an audit failure
        except Exception as error:
            logger.exception("audit sink failed for a %s event", event_dict.get("event"))
            if self.fail_closed:
                raise AuditError(f"audit sink failed: {error}") from error
        return event_dict

    def token_issued(self, *argument_list, **argument_dict):
        """Emit `build_token_issued(...)` at the current time; return the event."""
        return self.emit(build_token_issued(self.emitter_dict, _now(), *argument_list,
                                            **argument_dict))

    def block_appended(self, *argument_list, **argument_dict):
        """Emit `build_block_appended(...)` at the current time; return the event."""
        return self.emit(build_block_appended(self.emitter_dict, _now(), *argument_list,
                                              **argument_dict))

    def listing_served(self, *argument_list, **argument_dict):
        """Emit `build_listing_served(...)` at the current time; return the event."""
        return self.emit(build_listing_served(self.emitter_dict, _now(), *argument_list,
                                              **argument_dict))

    def call_decided(self, *argument_list, **argument_dict):
        """Emit `build_call_decided(...)` at the current time; return the event."""
        return self.emit(build_call_decided(self.emitter_dict, _now(), *argument_list,
                                            **argument_dict))

    def token_rejected(self, *argument_list, **argument_dict):
        """Emit `build_token_rejected(...)` at the current time; return the event."""
        return self.emit(build_token_rejected(self.emitter_dict, _now(), *argument_list,
                                              **argument_dict))

    def request_rejected(self, *argument_list, **argument_dict):
        """Emit `build_request_rejected(...)` at the current time; return the event."""
        return self.emit(build_request_rejected(self.emitter_dict, _now(), *argument_list,
                                                **argument_dict))


def append_caveat_block(token, policy_list, schema_by_tool_dict, emitter, issuer_key_id=None,
                        agent=None, expires_at=None):
    """Append a caveat block of policy_list to token and emit `block_appended`.

    Args:
        token (Biscuit): The parent token.
        policy_list (list[ToolPolicy]): Policies of the new block.
        schema_by_tool_dict (dict): `(server, tool) -> inputSchema`.
        emitter (Emitter): The harness's emitter.
        issuer_key_id (int | None): Root key id of the token.
        agent (str | None): Who asked for the block.
        expires_at (datetime | None): Aware expiry of the block.

    Returns:
        Biscuit: The child token.

    Raises:
        ValueError: The compiler refuses the policies.
        AuditError: The sink failed and the emitter is fail-closed.
    """
    block = cv.compile_caveat_block(policy_list, schema_by_tool_dict, expires_at=expires_at)
    child = token.append(block)
    emitter.block_appended(child, issuer_key_id, policy_list, agent=agent,
                           expires_at=expires_at)
    return child


def _emitter(emitter_dict):
    """Return the kind and name of an `emitter` member."""
    return emitter_dict["kind"], emitter_dict["name"]


def _policies(policy_list):
    """Return policies as their JSON form, for the core."""
    return [to_json_form(policy) for policy in policy_list]


def _now():
    """Return the current time, aware, in UTC."""
    return datetime.now(tz=UTC)
