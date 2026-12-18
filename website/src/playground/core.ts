// The Rust core in the page, through @leastward/core (the core compiled to
// WebAssembly): loads the package once, in the browser only, with a root key
// made in the page and a budget ledger, and answers each question of the
// playground with what the package decides, as plain data. A failure the
// page shows (a policy the compiler refuses, a token the server rejects) is
// an answer of the form `{error: {...}}`; a request the page cannot have
// written is a thrown error.

import type * as Leastward from '@leastward/core';

type Module = typeof Leastward;

export type CoreError = {stage: string; code: string; message: string};

export type TokenAnswer = {
  token: string;
  base64: string;
  bytes: number;
  compressed_length: number;
  base64_length: number;
  blocks: string[];
};

export type PathAnswer = {text: string; steps: (string | number)[]};

export type FailedCheck = {
  origin: number | 'authorizer';
  check_type: string;
  path: PathAnswer | null;
  message: string | null;
};

export type BudgetAnswer = {
  block: number;
  tool: string;
  path: PathAnswer | null;
  amount: number;
  limit: number;
  spent: number;
};

export type DecisionAnswer = {
  allowed: boolean;
  cause: string | null;
  reason: string | null;
  code: string | null;
  path: PathAnswer | null;
  failed_checks: FailedCheck[];
  budgets: BudgetAnswer[];
};

export type ListedTool = {name: string; listed: boolean; tool: Record<string, unknown> | null};

export type RecognizedCheck = {
  kind: string;
  server: string | null;
  tool: string | null;
  path: PathAnswer | null;
  constraint: Record<string, unknown> | null;
  bindings: {server: string; tool: string; hash: string}[] | null;
};

export type InspectAnswer = {
  form: 'compressed' | 'base64';
  text_length: number;
  bytes: number;
  root_key_id: number | null;
  signature: 'valid' | 'invalid' | 'not_checked';
  revocation_ids: string[];
  blocks: {
    index: number;
    statements: {source: string; recognized: RecognizedCheck | null}[];
  }[];
};

export type Argument = Leastward.Argument;

export type Core = {
  lw: Module;
  rootKey: Leastward.KeyPair;
  // budget totals spent, by ledger key
  ledger: Map<string, bigint>;
};

type ToolSchema = Leastward.ToolSchema;

type Answer<T> = T | {error: CoreError};

// the start of a compressed token's text, before its version
const COMPRESSED_PREFIX = 'leastward-deflate-';

let loading: Promise<Core> | null = null;

export function loadCore(): Promise<Core> {
  if (loading === null) {
    loading = import('@leastward/core').then((lw) => ({
      lw,
      rootKey: new lw.KeyPair(),
      ledger: new Map(),
    }));
  }
  return loading;
}

export function isError<T>(answer: Answer<T>): answer is {error: CoreError} {
  return typeof answer === 'object' && answer !== null && 'error' in answer;
}

function errorAnswer(stage: string, code: string, message: string): {error: CoreError} {
  return {error: {stage, code, message}};
}

// the answer of what the package threw, rethrown when it is no failure the
// page shows
function toErrorAnswer(core: Core, error: unknown): {error: CoreError} {
  const {lw} = core;
  if (error instanceof lw.PolicyError) {
    return errorAnswer('policy', error.code, error.message);
  }
  if (error instanceof lw.TokenError) {
    return errorAnswer('token', error.rejectionClass ?? 'missing', error.message);
  }
  if (error instanceof lw.CallDeniedError) {
    return errorAnswer('call', error.decision.cause ?? 'checks', error.message);
  }
  if (error instanceof lw.InvalidRequestError) {
    return errorAnswer('request', error.code, error.message);
  }
  if (error instanceof lw.ServerBusyError) {
    return errorAnswer('call', 'limit', error.message);
  }
  if (error instanceof lw.SchemaError) {
    return errorAnswer('schema', 'schema', error.message);
  }
  if (error instanceof lw.BiscuitError) {
    return errorAnswer('token', 'biscuit', error.message);
  }
  throw error;
}

function run<T>(core: Core, compute: () => T): Answer<T> {
  try {
    return compute();
  } catch (error) {
    return toErrorAnswer(core, error);
  }
}

export function getPublicKey(core: Core): string {
  return core.rootKey.publicKey().toString();
}

export function resetLedger(core: Core): void {
  core.ledger.clear();
}

// a token of this playground, verified as a resource server does; without
// a server, the issuer's trust for it is not checked
function verify(
  core: Core,
  text: string,
  server?: string,
  resource?: string,
): Leastward.VerifiedToken {
  const issuer = {
    name: 'playground',
    publicKey: core.rootKey.publicKey(),
    servers: server === undefined ? [] : [server],
  };
  return core.lw.verifyToken(text, [issuer], {server, resource});
}

function describeToken(core: Core, token: Leastward.Biscuit): TokenAnswer {
  const base64 = token.toBase64();
  const compressed = core.lw.compressToken(token);
  const blockList = Array.from({length: token.blockCount()}, (_, index) =>
    token.blockSource(index),
  );
  return {
    token: compressed,
    base64,
    bytes: token.toBytes().length,
    compressed_length: compressed.length,
    base64_length: base64.length,
    blocks: blockList,
  };
}

function describePath(core: Core, path: readonly (string | number)[] | null): PathAnswer | null {
  return path === null ? null : {text: core.lw.formatPath([...path]), steps: [...path]};
}

function toHex(data: Uint8Array): string {
  return Array.from(data, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Signs a grant with the page's root key, bound to `resource`.
export function grant(
  core: Core,
  request: {
    policies: unknown;
    schemas: ToolSchema[];
    resource: string;
    user?: string;
    expiresAt?: Date;
  },
): Answer<TokenAnswer> {
  const {lw} = core;
  if (request.expiresAt !== undefined && Number.isNaN(request.expiresAt.getTime())) {
    return errorAnswer('expires_at', 'invalid_date_time', 'not a date-time');
  }

  return run(core, () => {
    const builder = lw.compileGrantBlock(
      request.policies as Leastward.ToolPolicy[],
      request.schemas,
      {expiresAt: request.expiresAt, user: request.user},
    );
    builder.addCheck(lw.getResourceCheck(request.resource));
    return describeToken(core, builder.build(core.rootKey.privateKey()));
  });
}

// Appends a caveat block to a token of this playground.
export function attenuate(
  core: Core,
  request: {token: string; policies: unknown; schemas: ToolSchema[]},
): Answer<TokenAnswer> {
  return run(core, () => {
    const {token} = verify(core, request.token);
    const block = core.lw.compileCaveatBlock(
      request.policies as Leastward.ToolPolicy[],
      request.schemas,
      {blockIndex: token.blockCount()},
    );
    return describeToken(core, token.append(block));
  });
}

function describeBudget(core: Core, entry: Leastward.BudgetEntry): BudgetAnswer {
  const scale = (value: bigint) => (entry.isScaled ? Number(value) / 1_000_000 : Number(value));
  return {
    block: entry.block,
    tool: entry.tool,
    path: describePath(core, entry.path),
    amount: scale(entry.amount),
    limit: scale(entry.limit),
    spent: scale(core.ledger.get(entry.key) ?? 0n),
  };
}

// Decides on one call as a resource server would, `schema` null for a tool
// the server does not have. An allowed call is checked against the ledger,
// and spends its budgets when `spend` is true.
export function decide(
  core: Core,
  request: {
    token: string;
    server: string;
    tool: string;
    arguments: unknown;
    schema: Leastward.JsonSchema | null;
    resource: string;
    spend: boolean;
  },
): Answer<DecisionAnswer> {
  const {lw, ledger} = core;
  return run(core, () => {
    const {token} = verify(core, request.token, request.server, request.resource);
    let decision = lw.decideCall(
      token,
      request.server,
      request.tool,
      request.arguments,
      request.schema,
      request.resource,
      {ledger: true},
    );

    const getSpent = (entry: Leastward.BudgetEntry) => ledger.get(entry.key) ?? 0n;
    const budgetList = decision.budgetEntries.map((entry) => describeBudget(core, entry));
    const exhausted = decision.budgetEntries.find(
      (entry) => getSpent(entry) + entry.amount > entry.limit,
    );
    if (exhausted !== undefined) {
      decision = lw.getBudgetDenial(exhausted, getSpent(exhausted));
    }

    if (decision.isAllowed && request.spend) {
      for (const entry of decision.budgetEntries) {
        ledger.set(entry.key, getSpent(entry) + entry.amount);
      }
    }
    return {
      allowed: decision.isAllowed,
      cause: decision.cause,
      reason: decision.reason,
      code: decision.code,
      path: describePath(core, decision.path),
      failed_checks: decision.failedChecks.map((failed) => ({
        origin: failed.origin,
        check_type: failed.checkType,
        path: describePath(core, failed.path),
        message: failed.message,
      })),
      budgets: budgetList,
    };
  });
}

// The tools a server lists to the token's holder: each tool with whether it
// is listed and its listed form.
export function list(
  core: Core,
  request: {
    token: string;
    server: string;
    tools: Leastward.Tool[];
    resource: string;
  },
): Answer<{tools: ListedTool[]}> {
  const {lw} = core;
  return run(core, () => {
    const {token} = verify(core, request.token, request.server, request.resource);
    const schemaByTool = new Map(
      request.tools.map((tool) => [tool.name, tool.inputSchema ?? {}] as const),
    );
    const listed = lw.getListedToolSet(token, request.server, schemaByTool, request.resource);
    const listedToolList = request.tools.filter((tool) => listed.has(tool.name));
    const annotatedList = lw.annotateToolList(token, request.server, listedToolList);

    const annotatedByName = new Map(annotatedList.map((tool) => [tool.name, tool]));
    return {
      tools: request.tools.map((tool) => ({
        name: tool.name,
        listed: annotatedByName.has(tool.name),
        tool: annotatedByName.get(tool.name) ?? null,
      })),
    };
  });
}

function describeRecognized(
  core: Core,
  recognized: Leastward.RecognizedCheck | null,
): RecognizedCheck | null {
  if (recognized === null) {
    return null;
  }
  return {
    kind: recognized.kind,
    server: recognized.server,
    tool: recognized.tool,
    path: describePath(core, recognized.path),
    constraint: recognized.constraint as Record<string, unknown> | null,
    bindings:
      recognized.bindings?.map((binding) => ({
        server: binding.server,
        tool: binding.tool,
        hash: toHex(binding.schemaHash),
      })) ?? null,
  };
}

// Reads any token without verifying it: its form and sizes, whether its
// signature holds for `public_key`, its revocation ids, and each block's
// statements with what the decompiler recognizes in them (constraints in
// their JSON form, read against `schemas`).
export function inspect(
  core: Core,
  request: {token: string; public_key: string; schemas: ToolSchema[]},
): Answer<InspectAnswer> {
  const {lw} = core;
  const text = request.token.trim();
  let token: Leastward.UnverifiedBiscuit;
  let byteCount: number;
  try {
    const data = lw.decompressToken(text);
    byteCount = data.length;
    token = lw.UnverifiedBiscuit.fromBytes(data);
  } catch (error) {
    if (error instanceof lw.TokenCompressionError || error instanceof TypeError) {
      return errorAnswer('token', 'malformed', error.message);
    }
    throw error;
  }

  let signature: InspectAnswer['signature'] = 'not_checked';
  const keyText = request.public_key.trim();
  if (keyText !== '') {
    let key: Leastward.PublicKey;
    try {
      key = lw.PublicKey.fromString(keyText);
    } catch {
      return errorAnswer('public_key', 'malformed', 'not a public key');
    }

    try {
      token.verify(key);
      signature = 'valid';
    } catch {
      signature = 'invalid';
    }
  }

  return run(core, () => {
    const blockList = Array.from({length: token.blockCount()}, (_, index) => ({
      index,
      statements: lw.getStatementList(token.blockSource(index)).map((statement) => ({
        source: statement,
        recognized: describeRecognized(
          core,
          lw.recognizeCheck(statement, {schemas: request.schemas, blockIndex: index}),
        ),
      })),
    }));
    return {
      form: text.startsWith(COMPRESSED_PREFIX) ? 'compressed' : 'base64',
      text_length: text.length,
      bytes: byteCount,
      root_key_id: token.rootKeyId ?? null,
      signature,
      revocation_ids: token.revocationIds,
      blocks: blockList,
    };
  });
}

// The arguments of a tool's `inputSchema` a policy can constrain, with the
// constraint types each takes.
export function getArgumentList(core: Core, schema: Leastward.JsonSchema): Argument[] {
  return core.lw.getArgumentList(schema);
}
