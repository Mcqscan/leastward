/**
 * The issuer's side (profile sections 6.1 and 6.4): policies compiled into
 * the grant block, the authority block that grants their tools, the
 * audience check that binds it to an endpoint, and the token signed with
 * the root key. The functions of the Python binding's `leastward.caveats`
 * of the same names, with the same behaviour.
 *
 * ```ts
 * const builder = compileGrantBlock(policies, schemas, { expiresAt, user });
 * builder.addCheck(getResourceCheck("https://mcp.example.com/mcp"));
 * const token = builder.build(rootKey);
 * ```
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { schemasText } from "./holder.ts";
import { toJsonText } from "./json.ts";
import type { ToolPolicy } from "./policy.ts";
import { callCore } from "./resource_server.ts";
import type { ToolSchema } from "./types.ts";

/** Options of `compileGrantBlock`. */
export interface GrantOptions {
  /** When the token expires; truncated to the second. */
  readonly expiresAt?: Date;

  /** The user the token names (`user(U)`). */
  readonly user?: string;
}

/**
 * Compiles policies into a grant block, to sign with the root key
 * (`builder.build(privateKey)`): the token grants the policies' tools,
 * within their constraints.
 *
 * @param schemaList The `inputSchema` of every policy's tool.
 * @throws {@link PolicyError} A policy does not compile on its tool's schema
 *   (profile section 5.7), or `user` breaks the parameter rule
 *   (`parameter_rule`).
 */
export function compileGrantBlock(
  policies: readonly ToolPolicy[],
  schemaList: readonly ToolSchema[],
  options: GrantOptions = {},
): wasm.BiscuitBuilder {
  const policiesJson = toJsonText(policies);
  const schemasJson = schemasText(schemaList);
  const expiresAt = options.expiresAt?.getTime();
  if (Number.isNaN(expiresAt)) {
    throw new TypeError("expiresAt must be a valid date");
  }
  return callCore(() => wasm.compile_grant_block(policiesJson, schemasJson, expiresAt,
    options.user));
}

/**
 * The audience check, which binds a token to the endpoint of canonical URI
 * `resource` (`mcp:resource`): add it to a grant block
 * (`builder.addCheck(check)`).
 *
 * @throws {@link PolicyError} `resource` breaks the parameter rule (`parameter_rule`).
 */
export function getResourceCheck(resource: string): wasm.Check {
  return callCore(() => wasm.get_resource_check(resource));
}
