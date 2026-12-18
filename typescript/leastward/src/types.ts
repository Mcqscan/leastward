/**
 * The plain types of the package's API.
 *
 * @module
 */

import type { PublicKey } from "../wasm/leastward_wasm.js";
import type { Constraint } from "./policy.ts";

/** A JSON Schema, as a tool's `inputSchema`. */
export type JsonSchema = Record<string, unknown> | boolean;

/** An argument path: member names and array indices. */
export type ArgumentPath = (string | number)[];

/** Why a call is denied (profile section 10.6). */
export type DenialCause =
  | "unknown_tool"
  | "schema_changed"
  | "checks"
  | "no_right"
  | "limit"
  | "evaluation_error"
  | "unprojectable"
  | "validation"
  | "budget"
  | "ledger_unavailable"
  | "cost";

/** Why an argument cannot be projected (profile section 4.5). */
export type ProjectionCode = "wrong_type" | "too_precise" | "out_of_range" | "invalid_date_time";

/** A token issuer the resource server trusts, and the servers it may grant. */
export interface TrustedIssuer {
  /** For logs and errors. */
  readonly name: string;

  /** The `root_key_id` of the tokens it signs; null or absent for tokens without one. */
  readonly rootKeyId?: number | null;

  /** The key verifying their signature. */
  readonly publicKey: PublicKey;

  /** The servers it may grant tools of. */
  readonly servers: Iterable<string>;

  /** Whether its catalog facts (`catalog(server)`, `catalog_index(true)`) count. */
  readonly catalog?: boolean;
}

/** One failed check of a denied call, read back. */
export interface FailedCheck {
  /** Index of its block, or `"authorizer"`. */
  readonly origin: number | "authorizer";

  /**
   * The constraint type of a constraint (JSON form), the kind of another
   * recognized check (`schema_binding`, `required_array`, ...), or `other`.
   */
  readonly checkType: string;

  /** Argument path, for constraints and required arrays. */
  readonly path: ArgumentPath | null;

  /** Its message for the agent, without where it comes from. */
  readonly message: string | null;
}

/** A tool as a server lists it in `tools/list`. */
export interface Tool {
  readonly name: string;
  readonly description?: string;
  readonly inputSchema?: JsonSchema;
  readonly [member: string]: unknown;
}

/** Who emits an audit event. */
export interface Emitter {
  readonly kind: "issuer" | "gateway" | "server" | "harness";
  readonly name: string;
}

/** A tool's `inputSchema`, for the compiler and the decompiler. */
export interface ToolSchema {
  readonly server: string;
  readonly tool: string;
  readonly schema: JsonSchema;
}

/** What kind of statement the compiler writes (profile section 8.3). */
export type CheckKind =
  | "constraint"
  | "required_array"
  | "required_argument"
  | "ledger"
  | "budget"
  | "schema_binding"
  | "expiry"
  | "compiler"
  | "projection"
  | "resource";

/** One alternative of a binding check: a tool and the hash of the schema it was compiled against. */
export interface SchemaBinding {
  readonly server: string;
  readonly tool: string;

  /** The schema hash, 16 bytes (profile section 3.6). */
  readonly schemaHash: Uint8Array;
}

/** What one statement the compiler writes means, read back. */
export interface RecognizedCheck {
  readonly kind: CheckKind;

  /** The tool a guarded check applies to. */
  readonly server: string | null;
  readonly tool: string | null;

  /** The argument path, for argument checks. */
  readonly path: ArgumentPath | null;

  /**
   * The constraint, in its JSON form, for `constraint` and `budget`. An
   * `items` variant (every item of an array) comes back with `required`
   * false: whether the array itself is required is a separate check
   * (`required_array`).
   */
  readonly constraint: Constraint | null;

  /** The alternatives of a binding check, in order, for `schema_binding`. */
  readonly bindings: readonly SchemaBinding[] | null;
}

/** Why a constraint type is suggested for an argument (profile section 11.4). */
export interface SuggestedType {
  readonly type: Constraint["type"];
  readonly reason: "format" | "name" | "kind";
}

/** An argument of a tool a constraint can target (profile section 11.4), as the core writes it. */
export interface Argument {
  readonly path: ArgumentPath;
  readonly kind: "string" | "date-time" | "integer" | "number" | "boolean" | "array";

  /** The kind of the items, for an array. */
  readonly item_kind?: "string" | "integer" | "number" | "boolean";
  readonly item_format?: string;
  readonly format?: string;

  /** The constraint types offered on it. */
  readonly constraint_types: readonly Constraint["type"][];

  /** The types to propose first, each once, with the reason. */
  readonly suggested_types: readonly SuggestedType[];

  /** The `description` of its schema, when it has one. */
  readonly description?: unknown;
}
