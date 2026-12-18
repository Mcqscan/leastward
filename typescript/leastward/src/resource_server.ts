/**
 * What a resource server asks of a token (profile chapters 7 and 8):
 * verification, the tools it grants and lists, the decision on a call with
 * the reason a refused agent reads, the budgets an allowed call spends, the
 * listing annotated with the token's constraints, and the reading of a
 * `tools/call` request body. The functions of the Python binding's
 * `leastward.resource_server`, with the same behaviour.
 *
 * Times are `Date`s, the current time when absent; `maxTime`, the time
 * limit of each authorization, is in milliseconds (the core's default,
 * 200 ms, when absent). Arguments, schemas and tools are converted to JSON
 * text by `toJsonText`; pass a `JsonText` to keep numbers exactly as
 * received.
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { BudgetEntry, CallDecision, getEntryHandle } from "./decision.ts";
import {
  BiscuitError,
  CallDeniedError,
  InvalidRequestError,
  MissingTokenError,
  type PolicyCode,
  PolicyError,
  type RejectionClass,
  type RequestRejectionClass,
  SchemaError,
  ServerBusyError,
  TokenCompressionError,
  TokenError,
} from "./errors.ts";
import { JsonText, NotJsonError, toJsonText } from "./json.ts";
import type { JsonSchema, Tool, TrustedIssuer } from "./types.ts";

/** Options of the functions that run an authorization. */
export interface AuthorizeOptions {
  /** Time limit of each authorization, in milliseconds. */
  readonly maxTime?: number;

  /** Time of the call. */
  readonly now?: Date;
}

/** Options of `verifyToken`. */
export interface VerifyOptions {
  /** The called server; absent skips the issuer trust check. */
  readonly server?: string;

  /** Canonical URI of the called endpoint (`mcp:resource`); absent skips the audience check. */
  readonly resource?: string;

  /** Time of the expiry check. */
  readonly now?: Date;

  /**
   * Most blocks the token may hold, the authority block included: a token
   * of more is too costly, rejected before its signature is verified. The
   * core's default, 32, when absent.
   */
  readonly maxBlocks?: number;
}

/** A token `verifyToken` accepted. */
export interface VerifiedToken {
  /** The token, carrying its pattern checks for the cost of each call. */
  readonly token: wasm.Biscuit;

  readonly issuer: TrustedIssuer;

  /** The earliest date of its expiry checks; null when it has none. */
  readonly expiresAt: Date | null;

  /** The length of its serialized form, decompressed, in bytes. */
  readonly size: number;
}

/** @internal Unix seconds of a time, the current time when absent. */
export function toSeconds(now: Date | undefined): number {
  return Math.floor((now ?? new Date()).getTime() / 1000);
}

interface CoreError {
  kind: string;
  message: string;
  rejectionClass?: RejectionClass | null;
  token?: wasm.Biscuit | null;
  issuer?: number | null;
  code?: RequestRejectionClass | PolicyCode;
  method?: string | null;
  decision?: wasm.CallDecision;
  detail?: string | null;
}

/**
 * @internal The package's error of what the core threw; `issuerList`
 * names the issuers a token error's index refers to.
 */
export function convertError(error: unknown, issuerList: readonly TrustedIssuer[] = []): unknown {
  if (!(error instanceof Error) || !("kind" in error)) {
    return error;
  }

  const coreError = error as Error & CoreError;
  switch (coreError.kind) {
    case "token": {
      const index = coreError.issuer;
      const issuer = index === null || index === undefined ? null : (issuerList[index] ?? null);
      return new TokenError(coreError.message, coreError.rejectionClass ?? null,
        coreError.token ?? null, issuer);
    }
    case "missing_token":
      return new MissingTokenError(coreError.message);
    case "denied":
      return new CallDeniedError(coreError.message,
        new CallDecision(coreError.decision as wasm.CallDecision), coreError.detail ?? null);
    case "invalid_request":
      return new InvalidRequestError(coreError.message, coreError.code as RequestRejectionClass,
        coreError.method ?? null);
    case "busy":
      return new ServerBusyError(coreError.message);
    case "schema":
      return new SchemaError(coreError.message);
    case "biscuit":
      return new BiscuitError(coreError.message);
    case "policy":
      return new PolicyError(coreError.message, coreError.code as PolicyCode);
    case "compression":
      return new TokenCompressionError(coreError.message);
    default:
      return new TypeError(coreError.message);
  }
}

/** @internal Runs a call of the core, its errors converted. */
export function callCore<T>(run: () => T, issuerList: readonly TrustedIssuer[] = []): T {
  try {
    return run();
  } catch (error) {
    throw convertError(error, issuerList);
  }
}

function buildIssuerList(issuerList: readonly TrustedIssuer[]): wasm.IssuerList {
  const list = new wasm.IssuerList();
  for (const issuer of issuerList) {
    list.add(issuer.name, issuer.rootKeyId ?? undefined, issuer.publicKey, [...issuer.servers],
      issuer.catalog ?? false);
  }
  return list;
}

/**
 * Verifies a token's text and checks that its issuer may grant the server.
 * The text is plain (URL-safe base64) or compressed; the issuer is the one
 * whose `rootKeyId` the token names.
 *
 * @throws {@link TokenError} The token is malformed, not signed by a trusted
 *   issuer, too costly (among others, more blocks than `maxBlocks`), holds a
 *   block that is not compiler output, is expired, bound to another
 *   endpoint, compiled by an outdated compiler, or its issuer is not trusted
 *   for `server`.
 * @throws TypeError `maxBlocks` is not a positive integer.
 */
export function verifyToken(
  text: string,
  issuerList: readonly TrustedIssuer[],
  options: VerifyOptions = {},
): VerifiedToken {
  const list = buildIssuerList(issuerList);
  try {
    const verified = callCore(() => wasm.verify_token(text, list, options.server,
      options.resource, toSeconds(options.now), options.maxBlocks), issuerList);
    const expiresAt = verified.expiresAt;
    return {
      token: verified.token,
      issuer: issuerList[verified.issuer] as TrustedIssuer,
      expiresAt: expiresAt === undefined ? null : new Date(expiresAt * 1000),
      size: verified.size,
    };
  } finally {
    list.free();
  }
}

/**
 * Verifies the token of a request's `Authorization` headers: exactly one,
 * `Bearer <token>`.
 *
 * @throws {@link MissingTokenError} No `Authorization` header.
 * @throws {@link TokenError} As `verifyToken`, or a header that is not one Bearer token.
 */
export function verifyAuthorization(
  authorizationList: readonly string[],
  issuerList: readonly TrustedIssuer[],
  options: VerifyOptions = {},
): VerifiedToken {
  const text = callCore(() => wasm.get_bearer_text([...authorizationList]));
  return verifyToken(text, issuerList, options);
}

/** Whether the token's expiry checks fail at `now`. */
export function isExpired(token: wasm.Biscuit, now?: Date): boolean {
  return callCore(() => wasm.is_expired(token, toSeconds(now)));
}

/** The tools of `server` the token's authority block grants. */
export function getGrantedToolSet(token: wasm.Biscuit, server: string): Set<string> {
  return new Set(callCore(() => wasm.get_granted_tool_set(token, server)));
}

/** Whether a catalog token of a trusted issuer reads the server's whole tool list. */
export function hasCatalogAccess(token: wasm.Biscuit, issuer: TrustedIssuer, server: string): boolean {
  const list = buildIssuerList([issuer]);
  try {
    return callCore(() => wasm.has_catalog_access(token, list, 0, server));
  } finally {
    list.free();
  }
}

/** Whether a catalog token of a trusted issuer reads the index of servers. */
export function hasCatalogIndexAccess(token: wasm.Biscuit, issuer: TrustedIssuer): boolean {
  const list = buildIssuerList([issuer]);
  try {
    return callCore(() => wasm.has_catalog_index_access(token, list, 0));
  } finally {
    list.free();
  }
}

/** The user the token names, null for none. */
export function getUser(token: wasm.Biscuit): string | null {
  return callCore(() => wasm.get_user(token)) ?? null;
}

function schemasText(
  schemaByTool: Readonly<Record<string, JsonSchema>> | ReadonlyMap<string, JsonSchema>,
): string {
  const entryList = schemaByTool instanceof Map ? [...schemaByTool] : Object.entries(schemaByTool);
  const object: Record<string, unknown> = Object.create(null);
  for (const [name, schema] of entryList) {
    object[name] = schema;
  }
  return toJsonText(object);
}

/**
 * The tools the token lists, of the server's tools (name to `inputSchema`).
 *
 * @throws {@link TokenError} The token expired, is bound to another endpoint, or
 *   its listing reached the step limit.
 * @throws {@link ServerBusyError} The listing stopped at the time limit.
 */
export function getListedToolSet(
  token: wasm.Biscuit,
  server: string,
  schemaByTool: Readonly<Record<string, JsonSchema>> | ReadonlyMap<string, JsonSchema>,
  resource: string,
  options: AuthorizeOptions = {},
): Set<string> {
  const text = schemasText(schemaByTool);
  return new Set(callCore(() => wasm.get_listed_tool_set(token, server, text, resource,
    options.maxTime, toSeconds(options.now))));
}

/** Whether the token lists the tool (its `tools/list` question). */
export function isToolListed(
  token: wasm.Biscuit,
  server: string,
  tool: string,
  schema: JsonSchema,
  resource: string,
  options: AuthorizeOptions = {},
): boolean {
  const text = toJsonText(schema);
  return callCore(() => wasm.is_tool_listed(token, server, tool, text, resource, options.maxTime,
    toSeconds(options.now)));
}

/** Options of `decideCall`. */
export interface DecideOptions extends AuthorizeOptions {
  /** Whether the caller keeps a budget ledger: an allowed call then carries its budget entries. */
  readonly ledger?: boolean;

  /**
   * The deployment's own validation of the arguments, run once the tool is
   * listed: a message refuses the call (`validation`). It gets a `JsonText`
   * parsed (`JSON.parse`); the authorization reads its exact text.
   */
  readonly validate?: (args: unknown) => string | null | undefined;
}

/** The JSON text of arguments, null when they are no JSON value. */
function argumentsText(args: unknown): string | null {
  try {
    return toJsonText(args);
  } catch (error) {
    if (error instanceof NotJsonError) {
      return null;
    }
    throw error;
  }
}

/**
 * Decides one `tools/call`: listed, valid, then authorized. The whole
 * decision as the gateway and the embedded server take it, the input of a
 * `call_decided` audit event.
 *
 * @param schema The tool's `inputSchema`; null or absent when the server has no such tool.
 * @returns Allowed (with the budgets to spend when `ledger`), or the cause
 *   and reason of the denial. Cause `limit` is no decision on the token or
 *   the call: the host is busy, answer a transient server error.
 * @throws {@link TokenError} The token expired, is bound to another endpoint, or
 *   its listing reached the step limit.
 * @throws {@link ServerBusyError} A query of the token stopped at the time limit.
 * @throws {@link InvalidRequestError} Arguments with two members of one name, or
 *   nested too deep.
 */
export function decideCall(
  token: wasm.Biscuit,
  server: string,
  tool: string,
  args: unknown,
  schema: JsonSchema | null | undefined,
  resource: string,
  options: DecideOptions = {},
): CallDecision {
  const now = toSeconds(options.now);
  const ledger = options.ledger ?? false;
  const text = argumentsText(args);
  if (schema === null || schema === undefined) {
    return new CallDecision(callCore(() => wasm.decide_call(token, server, tool, "{}", undefined,
      resource, ledger, options.maxTime, now)));
  }

  const schemaJson = toJsonText(schema);
  if (text !== null && options.validate === undefined) {
    return new CallDecision(callCore(() => wasm.decide_call(token, server, tool, text, schemaJson,
      resource, ledger, options.maxTime, now)));
  }

  const denial = callCore(() => wasm.get_listing_denial(token, server, tool, schemaJson, resource,
    options.maxTime, now));
  if (denial !== undefined) {
    return new CallDecision(denial);
  }

  if (options.validate !== undefined) {
    const message = options.validate(args instanceof JsonText ? args.parse() : args);
    if (message !== null && message !== undefined) {
      return new CallDecision(wasm.get_validation_denial(message));
    }
  }

  if (text === null) {
    return new CallDecision(wasm.get_not_json_denial());
  }
  return new CallDecision(callCore(() => wasm.authorize_call_decision(token, server, tool, text,
    schemaJson, resource, ledger, options.maxTime, now)));
}

/**
 * Authorizes one call of a listed tool against a verified token.
 *
 * @returns With a ledger, the budgets the allowed call spends.
 * @throws {@link CallDeniedError} The token does not allow the call; the message
 *   is the reason for the agent.
 * @throws {@link TokenError} The token expired or is bound to another endpoint.
 */
export function authorizeCall(
  token: wasm.Biscuit,
  server: string,
  tool: string,
  args: unknown,
  schema: JsonSchema,
  resource: string,
  options: AuthorizeOptions & { readonly ledger?: boolean } = {},
): BudgetEntry[] {
  const text = argumentsText(args);
  if (text === null) {
    const decision = new CallDecision(wasm.get_not_json_denial());
    throw new CallDeniedError(decision.reason ?? "", decision);
  }
  const schemaJson = toJsonText(schema);
  return callCore(() => wasm.authorize_call(token, server, tool, text, schemaJson, resource,
    options.ledger ?? false, options.maxTime, toSeconds(options.now)))
    .map((entry) => new BudgetEntry(entry));
}

/** The decision of a call the ledger refused: `entry` would pass its limit, `spent` its total before the call. */
export function getBudgetDenial(entry: BudgetEntry, spent: bigint | number): CallDecision {
  return new CallDecision(wasm.get_budget_denial(getEntryHandle(entry), BigInt(spent)));
}

/** The decision of a call whose budgets could not be spent. */
export function getLedgerUnavailableDenial(): CallDecision {
  return new CallDecision(wasm.get_ledger_unavailable_denial());
}

/** Options of `annotateToolList`. */
export interface ListingOptions {
  /** Append the token's constraints to each description. */
  readonly description?: boolean;

  /** Add JSON Schema keywords to each `inputSchema`, never stricter than the token. */
  readonly keywords?: boolean;

  /** Characters of the description suffix, the lines left out counted as `(and N more)`; the core's default when absent. */
  readonly descriptionMaxLength?: number;
}

function isJsonEqual(left: unknown, right: unknown): boolean {
  return toJsonText(left) === toJsonText(right);
}

/**
 * The listed tools with the token's constraints shown (profile section
 * 8.5): one tool per input tool, in order, an annotated copy or the input
 * tool itself when there is nothing to show. The input tools are never
 * modified.
 */
export function annotateToolList<T extends Tool>(
  token: wasm.Biscuit,
  server: string,
  toolList: readonly T[],
  options: ListingOptions = {},
): T[] {
  const text = toJsonText(toolList);
  const annotatedList = JSON.parse(callCore(() => wasm.annotate_tool_list(token, server, text,
    options.description ?? true, options.keywords ?? true,
    options.descriptionMaxLength))) as (Record<string, unknown> | null)[];

  return toolList.map((tool, index) => {
    const annotated = annotatedList[index];
    if (annotated === null || annotated === undefined) {
      return tool;
    }

    const merged: Record<string, unknown> = { ...tool };
    for (const key of ["description", "inputSchema"]) {
      if (key in annotated && (tool[key] === undefined || !isJsonEqual(annotated[key], tool[key]))) {
        merged[key] = annotated[key];
      }
    }
    return merged as T;
  });
}

/** A request body read by `readToolCall`. */
export interface ToolCallRequest {
  /** The JSON-RPC method; null when there is none. */
  readonly method: string | null;

  /** For `tools/call`, the tool's name. */
  readonly name?: string;

  /** For `tools/call`, the arguments (an empty object when absent), with their numbers as received. */
  readonly arguments?: JsonText;
}

/**
 * Reads a JSON-RPC request body as a resource server must (profile section
 * 4.6): two members of one name, nesting past the limit and lone surrogates
 * refuse it, so that the authorizer and the tool read the same call.
 *
 * @throws {@link InvalidRequestError} The body is not JSON (`parse_error`), or
 *   is refused (`duplicate_name`, `too_deep`, `surrogate`), or its
 *   `tools/call` params are not a name and an arguments object
 *   (`invalid_params`).
 */
export function readToolCall(body: string): ToolCallRequest {
  const read = callCore(() => wasm.read_tool_call(body)) as {
    method: string | null;
    name?: string;
    arguments?: string;
  };
  if (read.name === undefined || read.arguments === undefined) {
    return { method: read.method };
  }
  return { method: read.method, name: read.name, arguments: new JsonText(read.arguments) };
}
