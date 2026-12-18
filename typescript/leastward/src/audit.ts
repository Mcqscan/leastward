/**
 * The audit events of a resource server (profile chapter 10), written by
 * the core: `listing_served`, `call_decided`, `token_rejected`,
 * `request_rejected`; and a holder's, `block_appended`. Each builder
 * returns the event's JSON text, ready for a log line or a sink;
 * `JSON.parse` it for an object.
 *
 * `at` is the time of the event, the current time when absent;
 * `issuerKeyId` the root key id the token was verified with.
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { type CallDecision, getDecisionHandle } from "./decision.ts";
import type { RejectionClass, RequestRejectionClass } from "./errors.ts";
import { toJsonText } from "./json.ts";
import type { ToolPolicy } from "./policy.ts";
import { callCore } from "./resource_server.ts";
import type { Emitter } from "./types.ts";

function toMilliseconds(at: Date | undefined): number {
  return (at ?? new Date()).getTime();
}

/** A token and who emits, common to the events of a verified token. */
export interface TokenEventInput {
  readonly emitter: Emitter;
  readonly at?: Date;
  readonly token: wasm.Biscuit;
  readonly issuerKeyId?: number | null;
  readonly server: string;
  readonly resource: string;
}

/** `listing_served`: the tools listed, in the order the server lists them. */
export function buildListingServed(
  input: TokenEventInput & { readonly tools: readonly string[]; readonly catalog?: boolean },
): string {
  return callCore(() => wasm.build_listing_served(input.emitter.kind, input.emitter.name,
    toMilliseconds(input.at), input.token, input.issuerKeyId, input.server, input.resource,
    [...input.tools], input.catalog ?? false));
}

/**
 * `call_decided`: the decision, the SHA-256 of the arguments' canonical
 * JSON, and the arguments themselves only when `copyArguments` (the
 * operator opted in).
 */
export function buildCallDecided(
  input: TokenEventInput & {
    readonly tool: string;
    readonly arguments: unknown;
    readonly decision: CallDecision;
    readonly copyArguments?: boolean;
  },
): string {
  const text = toJsonText(input.arguments);
  return callCore(() => wasm.build_call_decided(input.emitter.kind, input.emitter.name,
    toMilliseconds(input.at), input.token, input.issuerKeyId, input.server, input.tool,
    input.resource, text, getDecisionHandle(input.decision), input.copyArguments ?? false));
}

/**
 * `token_rejected`: the class of a `TokenError`, and the token when its
 * signature was verified (`TokenError.token`; not shown for
 * `malformed_or_untrusted`).
 */
export function buildTokenRejected(input: {
  readonly emitter: Emitter;
  readonly at?: Date;
  readonly rejectionClass: RejectionClass;
  readonly server?: string | null;
  readonly resource?: string | null;
  readonly token?: wasm.Biscuit | null;
  readonly issuerKeyId?: number | null;
}): string {
  const at = toMilliseconds(input.at);
  const { emitter, token } = input;
  return callCore(() => token === null || token === undefined
    ? wasm.build_token_rejected(emitter.kind, emitter.name, at, input.rejectionClass,
      input.server, input.resource)
    : wasm.build_token_rejected_with_token(emitter.kind, emitter.name, at, input.rejectionClass,
      input.server, input.resource, token, input.issuerKeyId));
}

/** `request_rejected`: a request refused before any decision, by the code of its `InvalidRequestError`. */
export function buildRequestRejected(
  input: TokenEventInput & {
    readonly requestClass: RequestRejectionClass;
    readonly method?: string | null;
  },
): string {
  return callCore(() => wasm.build_request_rejected(input.emitter.kind, input.emitter.name,
    toMilliseconds(input.at), input.token, input.issuerKeyId, input.requestClass, input.server,
    input.resource, input.method));
}

/**
 * `block_appended`: the block a holder appended for a sub-agent, the last
 * block of `token` (the child token), with its policies; `expiresAt` the
 * block's expiry, when it has one.
 */
export function buildBlockAppended(input: {
  readonly emitter: Emitter;
  readonly at?: Date;
  readonly token: wasm.Biscuit;
  readonly issuerKeyId?: number | null;
  readonly policies: readonly ToolPolicy[];
  readonly agent?: string | null;
  readonly expiresAt?: Date | null;
}): string {
  const policiesJson = toJsonText(input.policies);
  const expiresAt = input.expiresAt === null || input.expiresAt === undefined ? undefined
    : Math.floor(input.expiresAt.getTime() / 1000);
  return callCore(() => wasm.build_block_appended(input.emitter.kind, input.emitter.name,
    toMilliseconds(input.at), input.token, input.issuerKeyId, policiesJson, input.agent,
    expiresAt));
}
