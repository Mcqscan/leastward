/**
 * What a holder does with a token: narrow it for a sub-agent with a caveat
 * block compiled from policies (profile chapters 5 and 6), read its blocks
 * back (chapter 8), and list the arguments a policy can constrain (section
 * 11.4). The functions of the Python binding's `leastward.caveats`, with
 * the same behaviour.
 *
 * Policies are in their JSON form (`ToolPolicy`, chapter 11). Integers
 * past 2^53 in the values the core returns come back as `bigint`, which
 * `compileCaveatBlock` takes back as they are.
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { toJsonText } from "./json.ts";
import type { ToolPolicy } from "./policy.ts";
import { callCore } from "./resource_server.ts";
import type { Argument, ArgumentPath, JsonSchema, RecognizedCheck, ToolSchema } from "./types.ts";

/** Options of `compileCaveatBlock`. */
export interface CompileOptions {
  /** When the block expires; truncated to the second. */
  readonly expiresAt?: Date;

  /**
   * The index the block will have in its token, the `blockCount()` of the
   * token it is appended to, written in its budget declarations. Required
   * when a policy declares a budget (`total_at_most`, `max_calls`).
   */
  readonly blockIndex?: number;
}

/** @internal The JSON text of the tools' schemas. */
export function schemasText(schemaList: readonly ToolSchema[]): string {
  return toJsonText(schemaList.map((entry) => ({ server: entry.server, tool: entry.tool,
    schema: entry.schema })));
}

/**
 * Policies read from their JSON form and written back normalized: defaults
 * filled in (`required`), values in order. Checks the form only, not the
 * tools' schemas: `compileCaveatBlock` does.
 *
 * @throws {@link PolicyError} The JSON form is malformed (`json_form`), or a
 *   parameter is refused (`invalid_parameter`, `parameter_rule`, ...).
 */
export function readToolPolicies(policies: unknown): ToolPolicy[] {
  const text = toJsonText(policies);
  return callCore(() => wasm.read_tool_policies(text)) as ToolPolicy[];
}

/**
 * Compiles policies into a caveat block, which any holder of the token can
 * append (`token.append(block)`): the token then allows only the policies'
 * tools, within their constraints.
 *
 * @param schemaList The `inputSchema` of every policy's tool.
 * @throws {@link PolicyError} A policy does not compile on its tool's schema
 *   (profile section 5.7), or a budget is declared without `blockIndex`
 *   (`block_index`).
 */
export function compileCaveatBlock(
  policies: readonly ToolPolicy[],
  schemaList: readonly ToolSchema[],
  options: CompileOptions = {},
): wasm.BlockBuilder {
  const { blockIndex } = options;
  if (blockIndex !== undefined && (!Number.isInteger(blockIndex) || blockIndex < 0
    || blockIndex > 0xffff_ffff)) {
    throw new TypeError("blockIndex must be the index of a block");
  }

  const policiesJson = toJsonText(policies);
  const schemasJson = schemasText(schemaList);
  const expiresAt = options.expiresAt?.getTime();
  if (Number.isNaN(expiresAt)) {
    throw new TypeError("expiresAt must be a valid date");
  }
  return callCore(() => wasm.compile_caveat_block(policiesJson, schemasJson, expiresAt,
    blockIndex));
}

/**
 * The statements of every block of a token, the authority block first:
 * each block's Datalog split into statements (profile section 8.1).
 */
export function getBlockStatementList(token: wasm.Biscuit): string[][] {
  return callCore(() => wasm.get_block_statement_list(token)) as string[][];
}

/**
 * The statements of one block's Datalog, as `blockSource` prints it
 * (profile section 8.1): for a token not verified yet
 * (`UnverifiedBiscuit`), whose blocks `getBlockStatementList` does not
 * read.
 */
export function getStatementList(source: string): string[] {
  return callCore(() => wasm.get_statement_list(source));
}

/** Options of `recognizeCheck`. */
export interface RecognizeOptions {
  /**
   * The tools' schemas: values at a `number` path read back in real
   * units, and a check reads as a constraint only when compiling that
   * constraint on the schema writes it back. Without them, values stay
   * projected (numbers of `number` arguments in millionths).
   */
  readonly schemas?: readonly ToolSchema[];

  /** The index of the block the statement is read from (0 when absent): a budget declaration reads back only in its own block. */
  readonly blockIndex?: number;
}

/**
 * What a statement the compiler writes means (profile section 8.3): the
 * constraint with its path and tool, or the kind of a fixed check. Null
 * for a statement of another shape; never throws on any text.
 */
export function recognizeCheck(source: string, options: RecognizeOptions = {}): RecognizedCheck | null {
  const blockIndex = options.blockIndex ?? 0;
  if (!Number.isInteger(blockIndex) || blockIndex < 0 || blockIndex > 0xffff_ffff) {
    throw new TypeError("blockIndex must be the index of a block");
  }

  const schemasJson = options.schemas === undefined ? undefined : schemasText(options.schemas);
  return callCore(() => wasm.recognize_check(source, schemasJson, blockIndex)) as
    RecognizedCheck | null;
}

/**
 * The arguments of a tool's `inputSchema` a constraint can target, with
 * the constraint types offered and those to propose first (profile section
 * 11.4): for a planner or a consent page that writes policies. Empty for a
 * schema whose argument summary is past 4,000 path steps.
 */
export function getArgumentList(schema: JsonSchema): Argument[] {
  const text = toJsonText(schema);
  return callCore(() => wasm.get_argument_list(text)) as Argument[];
}

/**
 * An argument path as refusals write it: `to`, `filters.max_price`,
 * `to[1]`.
 *
 * @throws {TypeError} A step is neither a member name nor an array index.
 */
export function formatPath(path: ArgumentPath): string {
  return callCore(() => wasm.format_path([...path]));
}
