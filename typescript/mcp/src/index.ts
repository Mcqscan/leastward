/**
 * Embedded mode for MCP servers built with the MCP TypeScript SDK (v2): the
 * server authorizes its own tool calls as the gateway does. It is the OAuth
 * resource server: it publishes protected resource metadata, verifies every
 * request's token, lists only the tools the token allows, refuses denied
 * calls before the tool runs, and gives tool handlers the verified token.
 * The counterpart of the Python package's `leastward.mcp_server`.
 *
 * `ServerAuthorization.createHandler(factory)` wraps the SDK's
 * `createMcpHandler`: its `fetch` reads each request before the SDK does,
 * then hands it to the SDK with the verified token, and every server the
 * factory builds carries the authorization middleware (`Protocol.use`,
 * experimental in the SDK). Only the 2026-07-28 revision is served; 2025
 * requests are refused with the SDK's unsupported version error.
 *
 * @module
 */

import {
  type Biscuit,
  buildCallDecided,
  buildListingServed,
  buildRequestRejected,
  buildTokenRejected,
  type CallDecision,
  decideCall,
  type Emitter,
  getListedToolSet,
  getUser,
  hasCatalogAccess,
  InvalidRequestError,
  type JsonSchema,
  type ListingOptions,
  annotateToolList,
  MissingTokenError,
  readToolCall,
  type RequestRejectionClass,
  ServerBusyError,
  type Tool,
  type ToolCallRequest,
  TokenError,
  type TrustedIssuer,
  type VerifiedToken,
  verifyAuthorization,
} from "@leastward/core";
import {
  type AuthInfo,
  createMcpHandler,
  type CreateMcpHandlerOptions,
  DEFAULT_MAX_REQUEST_BODY_SIZE,
  fromJsonSchema,
  getOAuthProtectedResourceMetadataUrl,
  isLegacyRequest,
  type JSONRPCRequest,
  McpServer,
  type McpRequestContext,
  ProtocolError,
  ProtocolErrorCode,
  readRequestBody,
  type Result,
  type Server,
  type ServerContext,
  type StandardSchemaWithJSON,
} from "@modelcontextprotocol/server";

/** The member of `AuthInfo.extra` the gate leaves for the middleware. */
const EXTRA_KEY = "leastward";

/** The methods served; any other request is refused (-32601). */
const SERVED_METHOD_SET: ReadonlySet<string> = new Set([
  "server/discover",
  "tools/list",
  "tools/call",
]);

/** Most argument validators kept; the cache is emptied when full. */
const VALIDATOR_CACHE_SIZE = 1024;

/** The verified token of a request, for its tool handler (`getVerifiedToken`). */
export interface ServerToken {
  /** The token, signature and expiry checked. */
  readonly token: Biscuit;

  /** Its issuer. */
  readonly issuer: TrustedIssuer;

  /** The `user` fact of its authority block, which only the issuer writes: attenuated tokens keep it. */
  readonly user: string | null;
}

/** What the gate read of a request, for the middleware. */
interface RequestState extends ServerToken {
  readonly call: ToolCallRequest;
}

/** Options of `ServerAuthorization`. */
export interface ServerAuthorizationOptions {
  /** The server's name, the `mcp:server` value of the tokens (the name the issuer grants tools under). */
  readonly server: string;

  /** Canonical URI of the MCP endpoint (RFC 8707), e.g. `https://notes.example/mcp`. */
  readonly resource: string;

  /** Issuer identifier of the OAuth authorization server clients get tokens from. */
  readonly authorizationServer: string;

  /** The trusted issuers; each must list `server` in its `servers`. */
  readonly issuers: readonly TrustedIssuer[];

  /**
   * Time limit of one authorization (a call, or one tool of a listing), in
   * milliseconds; the core's default (200 ms) when absent.
   */
  readonly maxTime?: number;

  /**
   * Most blocks a token may hold, the authority block included; a token of
   * more gets 401 as too costly, before its signature is verified. The
   * core's default (32) when absent.
   */
  readonly tokenMaxBlocks?: number;

  /** The token's constraints shown in the listing (`annotateToolList`). */
  readonly listing?: ListingOptions;

  /**
   * Receives each audit event's JSON text (`JSON.parse` it for an object);
   * absent writes them to `console.log`, one line each.
   */
  readonly auditSink?: (event: string) => void;

  /** Copy the arguments of calls into their `call_decided` events, next to their hash. */
  readonly auditArguments?: boolean;

  /** Refuse a request whose audit event the sink could not take (-32603), instead of logging the failure. */
  readonly auditFailClosed?: boolean;

  /** Most bytes of a request body; the SDK's default (4 MiB) when absent. */
  readonly maxRequestBodySize?: number;
}

/** The SDK's handler options `createHandler` passes on; `legacy` is always `reject`. */
export type HandlerOptions = Omit<CreateMcpHandlerOptions, "legacy" | "maxRequestBodySize">;

/** A server factory of `createHandler`: one `McpServer` per request. */
export type ServerFactory = (context: McpRequestContext) => McpServer | Promise<McpServer>;

/** The handler `createHandler` returns: web-standard `fetch`, and `close`. */
export interface AuthorizedHandler {
  /** Serves one HTTP request: the metadata document, or the MCP endpoint. */
  readonly fetch: (request: Request) => Promise<Response>;

  /** Closes the SDK's handler: aborts the exchanges in flight. */
  readonly close: () => Promise<void>;
}

/** The audit sink failed and the emitter is fail-closed. */
class AuditError extends Error {
  override name = "AuditError";
}

/**
 * The verified token of the request a tool handler serves, from its
 * context; null outside a request the gate verified.
 */
export function getVerifiedToken(ctx: ServerContext): ServerToken | null {
  const state = getState(ctx);
  return state === null ? null : { token: state.token, issuer: state.issuer, user: state.user };
}

function getState(ctx: ServerContext): RequestState | null {
  const state = ctx.http?.authInfo?.extra?.[EXTRA_KEY];
  return state === undefined ? null : state as RequestState;
}

/**
 * Leastward authorization of one MCP server built with the SDK's
 * `McpServer`.
 *
 * Request pipeline of `fetch`, first failure wins:
 *
 * - `GET` on `/.well-known/oauth-protected-resource<path>` (RFC 9728):
 *   the metadata document, naming the authorization server; any other
 *   path than the endpoint's: 404.
 * - token (`verifyAuthorization`, the issuers trusted for the server, the
 *   endpoint's URI as audience, `tokenMaxBlocks`): 401 with
 *   `WWW-Authenticate: Bearer resource_metadata="<metadata URL>",
 *   error="invalid_token", error_description="<reason>"`, as the gateway
 *   answers; without `Authorization` header, `resource_metadata` only (RFC
 *   6750). Several `Authorization` headers reach the core joined by commas
 *   and are refused; on Node, use `toNodeHandler` of `@leastward/mcp/node`,
 *   since Node keeps only the first.
 * - body (`readToolCall`, profile section 4.6): not JSON, -32700; two
 *   members of one name, nesting too deep or a lone surrogate, -32600; for
 *   `tools/call`, params other than a name and an arguments object,
 *   -32602; each with HTTP 400 and a `request_rejected` event, before the
 *   SDK reads the body. A body past the size limit is left to the SDK
 *   (413).
 * - a request of another method than `server/discover`, `tools/list` and
 *   `tools/call`: -32601 with HTTP 404, as the gateway answers without
 *   passthrough (prompts, resources, completion, `subscriptions/listen`,
 *   ping, and methods of the server's own or of SDK extensions).
 *   Notifications pass.
 * - the SDK's handler, with an `AuthInfo` whose `extra` carries what the
 *   gate read: requests of the 2025 revisions are refused there
 *   (`UnsupportedProtocolVersion`, -32022, as the gateway answers them),
 *   then the middleware of each method follows (`protect`).
 *
 * Origin and Host checks are not made: put the SDK's
 * `originValidationResponse` and `hostHeaderValidationResponse` in front
 * when the server is reachable from browsers.
 */
export class ServerAuthorization {
  readonly server: string;
  readonly resource: string;
  readonly authorizationServer: string;
  readonly issuers: readonly TrustedIssuer[];
  readonly maxTime: number | undefined;
  readonly tokenMaxBlocks: number | undefined;
  readonly listing: ListingOptions;
  readonly auditArguments: boolean;
  readonly auditFailClosed: boolean;
  readonly maxRequestBodySize: number;

  /** URL of the protected resource metadata document. */
  readonly metadataUrl: string;

  readonly #emitter: Emitter;
  readonly #auditSink: (event: string) => void;
  readonly #endpointPath: string;
  readonly #metadataPath: string;
  readonly #validatorByText = new Map<string, StandardSchemaWithJSON>();

  constructor(options: ServerAuthorizationOptions) {
    const resourceUrl = new URL(options.resource);
    const maxRequestBodySize = options.maxRequestBodySize ?? DEFAULT_MAX_REQUEST_BODY_SIZE;
    if (!Number.isSafeInteger(maxRequestBodySize) || maxRequestBodySize <= 0) {
      throw new TypeError("maxRequestBodySize must be a positive integer");
    }

    const tokenMaxBlocks = options.tokenMaxBlocks;
    if (tokenMaxBlocks !== undefined && (!Number.isSafeInteger(tokenMaxBlocks)
      || tokenMaxBlocks <= 0)) {
      throw new TypeError("tokenMaxBlocks must be a positive integer");
    }

    this.server = options.server;
    this.resource = options.resource;
    this.authorizationServer = options.authorizationServer;
    this.issuers = [...options.issuers];
    this.maxTime = options.maxTime;
    this.tokenMaxBlocks = tokenMaxBlocks;
    this.listing = options.listing ?? {};
    this.auditArguments = options.auditArguments ?? false;
    this.auditFailClosed = options.auditFailClosed ?? false;
    this.maxRequestBodySize = maxRequestBodySize;
    this.metadataUrl = getOAuthProtectedResourceMetadataUrl(resourceUrl);
    this.#emitter = { kind: "server", name: options.resource };
    this.#auditSink = options.auditSink ?? ((event) => console.log(event));
    this.#endpointPath = resourceUrl.pathname;
    this.#metadataPath = new URL(this.metadataUrl).pathname;
  }

  /** The protected resource metadata document (RFC 9728). */
  getMetadata(): { resource: string; authorization_servers: string[] } {
    return { resource: this.resource, authorization_servers: [this.authorizationServer] };
  }

  /**
   * The SDK's `createMcpHandler` with this authorization: every server the
   * factory builds is protected, every request goes through the gate.
   * `legacy` is `reject` (2026-07-28 only).
   */
  createHandler(factory: ServerFactory, options: HandlerOptions = {}): AuthorizedHandler {
    const handler = createMcpHandler(async (context) => this.protect(await factory(context)), {
      ...options,
      legacy: "reject",
      maxRequestBodySize: this.maxRequestBodySize,
    });
    return {
      fetch: (request) => this.#serve(request, (authInfo) => handler.fetch(request, { authInfo })),
      close: () => handler.close(),
    };
  }

  /**
   * Installs the authorization middleware on a server, per method:
   *
   * - every request: refused with -32600 when it carries no state of the
   *   gate (a server served without `createHandler`).
   * - `server/discover`: capabilities reduced to `tools` (without
   *   `listChanged`: `subscriptions/listen` is refused).
   * - `tools/list`: the tools the token allows whatever their arguments
   *   (`getListedToolSet`), with the token's constraints shown in their
   *   description and `inputSchema` (`annotateToolList`, `listing`), or
   *   all of them unchanged with a catalog token (`catalog(server)`,
   *   issuer with `catalog`); `cacheScope: "private"`; a
   *   `listing_served` event.
   * - `tools/call`: decided (`decideCall`) on the arguments as the gate
   *   read them, numbers exact, against the tool's `inputSchema`, the
   *   arguments validated against it first with the SDK's JSON Schema
   *   validator; a `call_decided` event before the tool runs. A tool the
   *   listing would not show (unknown, disabled, ungranted, removed by a
   *   caveat block): -32602 (unknown tool); one hidden only because its
   *   schema changed since the token was compiled, invalid arguments, a
   *   denied call or a token that expired since the gate: a tool result
   *   with `isError: true` and the reason, so the model can adjust its
   *   call. A budgeted tool is refused: there is no ledger. An
   *   authorization stopped at the time limit (a busy host): -32603.
   *
   * `createHandler` calls it on each server its factory builds.
   *
   * @throws TypeError The server is no `McpServer`, whose tool schemas
   *   the middleware reads.
   */
  protect(server: McpServer | Server): McpServer {
    if (!(server instanceof McpServer)) {
      throw new TypeError("ServerAuthorization protects an McpServer");
    }

    const protocol = server.server;
    protocol.use("server/discover", (request, ctx, next) => this.#guard(ctx, async () => {
      const result = await next(request, ctx);
      return { ...result, capabilities: { tools: {} } };
    }));
    protocol.use("tools/list", (request, ctx, next) => this.#guard(ctx, (state) =>
      this.#listTools(request, ctx, next, state)));
    protocol.use("tools/call", (request, ctx, next) => this.#guard(ctx, (state) =>
      this.#callTool(server, request, ctx, next, state)));
    return server;
  }

  async #serve(
    request: Request,
    serveMcp: (authInfo: AuthInfo) => Promise<Response>,
  ): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (path === this.#metadataPath && path !== this.#endpointPath) {
      return this.#metadataResponse(request);
    }
    if (path !== this.#endpointPath) {
      return new Response(null, { status: 404 });
    }

    let verified: VerifiedToken;
    const authorization = request.headers.get("authorization");
    try {
      verified = verifyAuthorization(authorization === null ? [] : [authorization], this.issuers,
        { server: this.server, resource: this.resource,
          ...(this.tokenMaxBlocks === undefined ? {} : { maxBlocks: this.tokenMaxBlocks }) });
    } catch (error) {
      if (!(error instanceof TokenError)) {
        throw error;
      }
      this.#emitRejection(error);
      return this.#unauthorizedResponse(error);
    }

    const state = { token: verified.token, issuer: verified.issuer, user: getUser(verified.token) };
    let call: ToolCallRequest = { method: null };
    if (request.method === "POST") {
      const body = await readRequestBody(request.clone(), this.maxRequestBodySize);
      if (!body.tooLarge) {
        try {
          call = readToolCall(body.text);
        } catch (error) {
          if (!(error instanceof InvalidRequestError)) {
            throw error;
          }
          return this.#rejectBody(error, body.text, state);
        }

        const refusal = getMethodRefusal(call, body.text);
        // a 2025 request: the SDK refuses its revision first
        if (refusal !== null && !await isLegacyRequest(request, JSON.parse(body.text),
          { maxRequestBodySize: this.maxRequestBodySize })) {
          return refusal;
        }
      }
    }

    const authInfo: AuthInfo = {
      token: getBearerText(authorization ?? ""),
      clientId: state.user ?? "",
      scopes: [],
      resource: new URL(this.resource),
      resourceMetadataUrl: this.metadataUrl,
      extra: { [EXTRA_KEY]: { ...state, call } satisfies RequestState },
    };
    if (verified.expiresAt !== null) {
      authInfo.expiresAt = Math.floor(verified.expiresAt.getTime() / 1000);
    }
    return serveMcp(authInfo);
  }

  #metadataResponse(request: Request): Response {
    if (request.method !== "GET") {
      return new Response(null, { status: 405, headers: { Allow: "GET" } });
    }
    return Response.json(this.getMetadata());
  }

  #unauthorizedResponse(error: TokenError): Response {
    const parameterList = [`resource_metadata="${quote(this.metadataUrl)}"`];
    // RFC 6750: no error code when the request has no credentials at all
    if (!(error instanceof MissingTokenError)) {
      parameterList.push('error="invalid_token"', `error_description="${quote(error.message)}"`);
    }
    return new Response(null, {
      status: 401,
      headers: { "WWW-Authenticate": `Bearer ${parameterList.join(", ")}` },
    });
  }

  #rejectBody(error: InvalidRequestError, body: string, state: ServerToken): Response {
    this.#emitQuietly(() => buildRequestRejected({ ...this.#tokenEventInput(state),
      requestClass: error.code, method: error.method }));
    return errorResponse(getRequestId(error.code, body), ...getBodyRefusal(error));
  }

  async #guard(
    ctx: ServerContext,
    run: (state: RequestState) => Promise<Result>,
  ): Promise<Result> {
    const state = getState(ctx);
    if (state === null) {
      throw new ProtocolError(ProtocolErrorCode.InvalidRequest,
        "request carries no verified token");
    }

    try {
      return await run(state);
    } catch (error) {
      // fail-closed audit: the event of this request could not be recorded
      if (error instanceof AuditError) {
        throw new ProtocolError(ProtocolErrorCode.InternalError,
          "the request could not be audited");
      }
      // an authorization stopped at the time limit: the host is busy
      if (error instanceof ServerBusyError) {
        throw new ProtocolError(ProtocolErrorCode.InternalError, error.message);
      }
      throw error;
    }
  }

  async #listTools(
    request: JSONRPCRequest,
    ctx: ServerContext,
    next: (request: JSONRPCRequest, ctx: ServerContext) => Promise<Result>,
    state: RequestState,
  ): Promise<Result> {
    const result = await next(request, ctx);
    let toolList = (result["tools"] ?? []) as Tool[];
    const isCatalog = hasCatalogAccess(state.token, state.issuer, this.server);
    if (!isCatalog) {
      let listedToolSet: Set<string>;
      try {
        listedToolSet = getListedToolSet(state.token, this.server,
          new Map(toolList.map((tool) => [tool.name, tool.inputSchema as JsonSchema])),
          this.resource, this.#authorizeOptions());
      } catch (error) {
        if (!(error instanceof TokenError)) {
          throw error;
        }
        this.#emitRejection(error, state);
        throw new ProtocolError(ProtocolErrorCode.InvalidRequest,
          `token rejected: ${error.message}`);
      }

      toolList = annotateToolList(state.token, this.server,
        toolList.filter((tool) => listedToolSet.has(tool.name)), this.listing);
    }

    this.#emit(() => buildListingServed({ ...this.#tokenEventInput(state),
      tools: toolList.map((tool) => tool.name), catalog: isCatalog }));
    return { ...result, tools: toolList, cacheScope: "private" };
  }

  async #callTool(
    server: McpServer,
    request: JSONRPCRequest,
    ctx: ServerContext,
    next: (request: JSONRPCRequest, ctx: ServerContext) => Promise<Result>,
    state: RequestState,
  ): Promise<Result> {
    const { call } = state;
    if (call.name === undefined || call.arguments === undefined) {
      throw new ProtocolError(ProtocolErrorCode.InternalError,
        "the tool call was not read before the server");
    }

    const schema = (server.toolInputSchemaJson(call.name) ?? null) as JsonSchema | null;
    let decision: CallDecision;
    try {
      decision = decideCall(state.token, this.server, call.name, call.arguments, schema,
        this.resource, { ...this.#authorizeOptions(),
          validate: (args) => schema === null ? null : this.#validate(schema, args) });
    } catch (error) {
      // the middleware cannot answer HTTP: a tool error says so
      if (error instanceof TokenError) {
        this.#emitRejection(error, state);
        return getToolError(`token rejected: ${error.message}`);
      }
      throw error;
    }

    this.#emit(() => buildCallDecided({ ...this.#tokenEventInput(state), tool: call.name ?? "",
      arguments: call.arguments, decision, copyArguments: this.auditArguments }));
    if (decision.cause === "unknown_tool") {
      throw new ProtocolError(ProtocolErrorCode.InvalidParams, `Unknown tool: ${call.name}`);
    }
    if (decision.cause === "limit") {
      throw new ProtocolError(ProtocolErrorCode.InternalError, decision.reason ?? "");
    }
    if (decision.cause === "validation" || decision.cause === "ledger_unavailable") {
      return getToolError(decision.reason ?? "");
    }
    if (!decision.isAllowed) {
      return getToolError(`call denied by token: ${decision.reason ?? ""}`);
    }
    return next(request, ctx);
  }

  /** The refusal text of arguments the tool's schema rejects, or null. */
  #validate(schema: JsonSchema, args: unknown): string | null {
    const text = JSON.stringify(schema);
    let validator = this.#validatorByText.get(text);
    if (validator === undefined) {
      if (this.#validatorByText.size >= VALIDATOR_CACHE_SIZE) {
        this.#validatorByText.clear();
      }
      try {
        validator = fromJsonSchema(schema as Parameters<typeof fromJsonSchema>[0]);
      } catch (error) {
        return `tool schema cannot be compiled: ${(error as Error).message}`;
      }
      this.#validatorByText.set(text, validator);
    }

    const result = validator["~standard"].validate(args);
    if (result instanceof Promise) {
      throw new TypeError("the SDK's JSON Schema validator answered asynchronously");
    }
    return result.issues === undefined ? null : `invalid arguments: ${
      result.issues.map((issue) => issue.message).join("; ")}`;
  }

  #authorizeOptions(): { maxTime?: number } {
    return this.maxTime === undefined ? {} : { maxTime: this.maxTime };
  }

  #tokenEventInput(state: ServerToken) {
    return { emitter: this.#emitter, token: state.token,
      issuerKeyId: state.issuer.rootKeyId ?? null, server: this.server, resource: this.resource };
  }

  #emitRejection(error: TokenError, verified: ServerToken | null = null): void {
    if (error.rejectionClass === null) {
      return;
    }
    const rejectionClass = error.rejectionClass;
    const token = error.token ?? verified?.token ?? null;
    const issuer = error.token === null ? verified?.issuer ?? null : error.issuer;
    this.#emitQuietly(() => buildTokenRejected({ emitter: this.#emitter, rejectionClass,
      server: this.server, resource: this.resource, token,
      issuerKeyId: issuer?.rootKeyId ?? null }));
  }

  /** Emits an event; a sink failure refuses the request when fail-closed. */
  #emit(build: () => string): void {
    const event = build();
    try {
      this.#auditSink(event);
    } catch (error) {
      if (this.auditFailClosed) {
        throw new AuditError(String(error));
      }
      console.error("audit event not recorded:", error);
    }
  }

  /** Emits the event of a request refused anyway: a sink failure changes nothing. */
  #emitQuietly(build: () => string): void {
    try {
      this.#emit(build);
    } catch (error) {
      if (!(error instanceof AuditError)) {
        throw error;
      }
    }
  }
}

/** The JSON-RPC answer of a body `readToolCall` refused. */
function getBodyRefusal(error: InvalidRequestError): [number, string] {
  if (error.code === "parse_error") {
    return [ProtocolErrorCode.ParseError, `Parse error: ${error.message}`];
  }
  if (error.code === "invalid_params") {
    return [ProtocolErrorCode.InvalidParams, error.message];
  }
  return [ProtocolErrorCode.InvalidRequest, `Invalid request: ${error.message}`];
}

/** The id of a refused body, when it can be read: only params are wrong. */
function getRequestId(code: RequestRejectionClass, body: string): unknown {
  if (code !== "invalid_params") {
    return null;
  }
  return (JSON.parse(body) as { id?: unknown }).id ?? null;
}

/** The answer of a request of a method not served, or null when it is served or a notification. */
function getMethodRefusal(call: ToolCallRequest, body: string): Response | null {
  if (call.method === null || SERVED_METHOD_SET.has(call.method)) {
    return null;
  }
  const message = JSON.parse(body) as { id?: unknown };
  if (message.id === undefined) {
    return null;
  }
  return errorResponse(message.id, ProtocolErrorCode.MethodNotFound,
    `Method not found: ${call.method}`, 404);
}

function errorResponse(id: unknown, code: number, message: string, status = 400): Response {
  return Response.json({ jsonrpc: "2.0", id, error: { code, message } }, { status });
}

function getToolError(message: string): Result {
  return { content: [{ type: "text", text: message }], isError: true };
}

/** The token of an `Authorization` header the core accepted. */
function getBearerText(header: string): string {
  const text = header.trim();
  return text.slice(text.indexOf(" ") + 1).trim();
}

/** A value for a quoted-string of `WWW-Authenticate` (RFC 9110). */
function quote(value: string): string {
  return value.replace(/[\\"]/g, "\\$&").replace(/[^\x20-\x7e]/g, " ");
}
