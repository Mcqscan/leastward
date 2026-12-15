// The Rust core in the page: loads the WebAssembly module that
// scripts/build_playground.sh writes into ./pkg, once, in the browser only,
// and wraps its JSON interface in typed functions.

import type {Playground} from './pkg/leastward_playground';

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

export type Argument = {
  path: (string | number)[];
  kind: string;
  constraint_types: string[];
  suggested_types: {type: string; reason: string}[];
};

type Module = typeof import('./pkg/leastward_playground');

export type Core = {
  module: Module;
  playground: Playground;
};

let loading: Promise<Core> | null = null;

export function loadCore(): Promise<Core> {
  if (loading === null) {
    loading = import('./pkg/leastward_playground').then(async (module) => {
      await module.default();
      return {module, playground: new module.Playground()};
    });
  }
  return loading;
}

export function getNow(): number {
  return Math.floor(Date.now() / 1000);
}

type Answer<T> = T | {error: CoreError};

export function isError<T>(answer: Answer<T>): answer is {error: CoreError} {
  return typeof answer === 'object' && answer !== null && 'error' in answer;
}

function call<T>(method: () => string): Answer<T> {
  return JSON.parse(method()) as Answer<T>;
}

export function grant(core: Core, request: object): Answer<TokenAnswer> {
  return call(() => core.playground.grant(JSON.stringify(request)));
}

export function attenuate(core: Core, request: object): Answer<TokenAnswer> {
  return call(() => core.playground.attenuate(JSON.stringify({...request, now: getNow()})));
}

export function decide(core: Core, request: object): Answer<DecisionAnswer> {
  return call(() => core.playground.decide(JSON.stringify({...request, now: getNow()})));
}

export function list(core: Core, request: object): Answer<{tools: ListedTool[]}> {
  return call(() => core.playground.list(JSON.stringify({...request, now: getNow()})));
}

export function inspect(core: Core, request: object): Answer<InspectAnswer> {
  return call(() => core.module.inspect(JSON.stringify(request)));
}

export function getArgumentList(core: Core, schema: object): Argument[] {
  return JSON.parse(core.module.argument_list(JSON.stringify(schema))) as Argument[];
}
