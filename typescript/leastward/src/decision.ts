/**
 * The decision on a call and the budgets it spends, read from the core's
 * handles, which stay attached (module-private) for the audit events and
 * the ledger's refusals.
 *
 * @module
 */

import type * as wasm from "../wasm/leastward_wasm.js";
import type { ArgumentPath, DenialCause, FailedCheck, ProjectionCode } from "./types.ts";

const decisionHandles = new WeakMap<CallDecision, wasm.CallDecision>();
const entryHandles = new WeakMap<BudgetEntry, wasm.BudgetEntry>();

/** One budget an allowed call spends against. */
export class BudgetEntry {
  /** The ledger key. */
  readonly key: string;

  /** This call's amount, at least 0, in the budget's units (millionths when `isScaled`). */
  readonly amount: bigint;

  /** The budget, in the same units. */
  readonly limit: bigint;

  /** When the ledger may delete the entry; null for a token without expiry (the ledger's retention). */
  readonly expiresAt: Date | null;

  /** Index of the block the declaration names, 0 for the issuer's. */
  readonly block: number;

  readonly server: string;

  readonly tool: string;

  /** The budgeted argument's path; null for `max_calls`. */
  readonly path: ArgumentPath | null;

  readonly isScaled: boolean;

  /** @internal */
  constructor(handle: wasm.BudgetEntry) {
    this.key = handle.key;
    this.amount = handle.amount;
    this.limit = handle.limit;
    const expiresAt = handle.expiresAt;
    this.expiresAt = expiresAt === undefined ? null : new Date(expiresAt * 1000);
    this.block = handle.block;
    this.server = handle.server;
    this.tool = handle.tool;
    const pathJson = handle.pathJson;
    this.path = pathJson === undefined ? null : (JSON.parse(pathJson) as ArgumentPath);
    this.isScaled = handle.isScaled;
    entryHandles.set(this, handle);
  }
}

interface DecisionJson {
  cause: DenialCause | null;
  reason: string | null;
  code: ProjectionCode | null;
  path: ArgumentPath | null;
  failed_checks: {
    origin: number | "authorizer";
    check_type: string;
    path: ArgumentPath | null;
    message: string | null;
  }[];
}

/** The decision on one `tools/call`. */
export class CallDecision {
  /** Null when allowed. */
  readonly cause: DenialCause | null;

  /** The reason for the agent; null when allowed and for `unknown_tool` (answered as an unknown tool). */
  readonly reason: string | null;

  /** The failed checks; for `unknown_tool`, those of the listing question. */
  readonly failedChecks: readonly FailedCheck[];

  /** The projection error code, for `unprojectable`. */
  readonly code: ProjectionCode | null;

  /** The unprojectable argument's path, or the budgeted argument's for `budget` and `evaluation_error`. */
  readonly path: ArgumentPath | null;

  /** For an allowed call with a ledger, the budgets to spend before the tool runs, in chain order. */
  readonly budgetEntries: readonly BudgetEntry[];

  /** @internal */
  constructor(handle: wasm.CallDecision) {
    const fields = JSON.parse(handle.toJson()) as DecisionJson;
    this.cause = fields.cause;
    this.reason = fields.reason;
    this.code = fields.code;
    this.path = fields.path;
    this.failedChecks = fields.failed_checks.map((failed) => ({
      origin: failed.origin,
      checkType: failed.check_type,
      path: failed.path,
      message: failed.message,
    }));
    this.budgetEntries = handle.budgetEntries().map((entry) => new BudgetEntry(entry));
    decisionHandles.set(this, handle);
  }

  get isAllowed(): boolean {
    return this.cause === null;
  }
}

/** @internal The core's handle of a decision. */
export function getDecisionHandle(decision: CallDecision): wasm.CallDecision {
  const handle = decisionHandles.get(decision);
  if (handle === undefined) {
    throw new TypeError("not a decision of this package");
  }
  return handle;
}

/** @internal The core's handle of a budget entry. */
export function getEntryHandle(entry: BudgetEntry): wasm.BudgetEntry {
  const handle = entryHandles.get(entry);
  if (handle === undefined) {
    throw new TypeError("not a budget entry of this package");
  }
  return handle;
}
