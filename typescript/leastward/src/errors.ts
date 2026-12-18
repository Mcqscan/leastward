/**
 * The errors of the package, the classes of the Python binding's
 * exceptions: a token the resource server does not accept, a refused
 * call, a request that cannot be read safely, a busy host, a policy that
 * does not compile, a token's text that does not decode.
 *
 * @module
 */

import type { Biscuit } from "../wasm/leastward_wasm.js";
import type { CallDecision } from "./decision.ts";
import type { ArgumentPath, DenialCause, FailedCheck, ProjectionCode, TrustedIssuer } from "./types.ts";

/** Why a token is rejected, as audit events name it (profile section 10.8). */
export type RejectionClass =
  | "malformed_or_untrusted"
  | "untrusted_issuer"
  | "expired"
  | "other_audience"
  | "outdated_compiler"
  | "too_costly"
  | "unrecognized_lw_block";

/** Why a request is refused before any decision (profile section 10.9). */
export type RequestRejectionClass =
  | "duplicate_name"
  | "surrogate"
  | "too_deep"
  | "invalid_params"
  | "parse_error"
  | "invalid_request"
  | "header_mismatch";

/**
 * The request carries no token the resource server accepts for this
 * server; answered with HTTP 401.
 */
export class TokenError extends Error {
  override name = "TokenError";

  /** Why, for audit events; null for `MissingTokenError`. */
  readonly rejectionClass: RejectionClass | null;

  /** The token, once its signature is verified. */
  readonly token: Biscuit | null;

  /** Its issuer, likewise. */
  readonly issuer: TrustedIssuer | null;

  constructor(
    message: string,
    rejectionClass: RejectionClass | null = "malformed_or_untrusted",
    token: Biscuit | null = null,
    issuer: TrustedIssuer | null = null,
  ) {
    super(message);
    this.rejectionClass = rejectionClass;
    this.token = token;
    this.issuer = issuer;
  }
}

/** The request carries no `Authorization` header (RFC 6750, section 3.1). */
export class MissingTokenError extends TokenError {
  override name = "MissingTokenError";

  constructor(message: string) {
    super(message, null);
  }
}

/**
 * The token does not allow this tool call; the message is the reason for
 * the agent.
 */
export class CallDeniedError extends Error {
  override name = "CallDeniedError";

  /** The decision, for a `call_decided` audit event. */
  readonly decision: CallDecision;

  /** Biscuit's error, for the operator's logs; null when the authorizer did not run. */
  readonly detail: string | null;

  constructor(message: string, decision: CallDecision, detail: string | null = null) {
    super(message);
    this.decision = decision;
    this.detail = detail;
  }

  /** Why, one of the denial causes (`cause` is the standard `Error` member). */
  get denialCause(): DenialCause {
    return this.decision.cause ?? "checks";
  }

  get failedChecks(): readonly FailedCheck[] {
    return this.decision.failedChecks;
  }

  get code(): ProjectionCode | null {
    return this.decision.code;
  }

  get path(): ArgumentPath | null {
    return this.decision.path;
  }
}

/** A request the resource server refuses to read: answered as a JSON-RPC invalid request. */
export class InvalidRequestError extends Error {
  override name = "InvalidRequestError";

  readonly code: RequestRejectionClass;

  /** The request's method, when it was read before the error. */
  readonly method: string | null;

  constructor(message: string, code: RequestRejectionClass, method: string | null = null) {
    super(message);
    this.code = code;
    this.method = method;
  }
}

/**
 * A listing or a query of the token stopped at the authorizer's time
 * limit: the host is too busy (HTTP 503), no decision on the token.
 */
export class ServerBusyError extends Error {
  override name = "ServerBusyError";
}

/** Biscuit failed: a query of a token, its serialization, an appended block. */
export class BiscuitError extends Error {
  override name = "BiscuitError";
}

/** A tool schema cannot be hashed (a string holds a lone surrogate). */
export class SchemaError extends Error {
  override name = "SchemaError";
}

/** Why a policy is refused (profile section 5.7). */
export type PolicyCode =
  | "json_form"
  | "invalid_parameter"
  | "parameter_rule"
  | "parameter_grammar"
  | "no_schema"
  | "unknown_path"
  | "untyped_argument"
  | "not_scalar"
  | "wrong_type"
  | "no_bounds"
  | "empty_range"
  | "sub_second_date_time"
  | "unprojectable_value"
  | "budget_path"
  | "duplicate_budget"
  | "cost_limit"
  | "empty_block"
  | "bad_expiry"
  | "block_index";

/**
 * A policy refused by its JSON form or by the compiler; the message is
 * short enough to give back to the model that wrote the policy.
 */
export class PolicyError extends Error {
  override name = "PolicyError";

  readonly code: PolicyCode;

  constructor(message: string, code: PolicyCode) {
    super(message);
    this.code = code;
  }
}

/**
 * A token's text does not decode: an unknown version of the compressed
 * form, bad base64, a corrupt or truncated stream, data after it, or a
 * stream past the size cap (profile section 6.7).
 */
export class TokenCompressionError extends Error {
  override name = "TokenCompressionError";
}
