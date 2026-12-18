/**
 * The package's API, the same from every entry point: the key and token
 * types, what a resource server asks of a token, the audit events, the
 * errors and JSON text.
 *
 * @module
 */

export {
  type Algorithm,
  Biscuit,
  KeyPair,
  PrivateKey,
  PublicKey,
} from "../wasm/leastward_wasm.js";
export * from "./audit.ts";
export { BudgetEntry, CallDecision } from "./decision.ts";
export * from "./errors.ts";
export { JsonText, MAX_DEPTH, NotJsonError, toJsonText } from "./json.ts";
// the policy types but their `ArgumentPath`, non-empty: `types.ts` exports
// the one of decisions, which may be empty (the arguments themselves)
export type {
  Constraint, Scalar, Bound, LeastwardToolPolicies, ToolPolicy, Equals, OneOf, AtMost, AtLeast,
  Between, DateRange, AllItemsIn, Forbid, EmailInDomain, EmailListInDomain, UrlHostIn,
  PathBeneath, NamePrefix, MaxLength, MaxItems, Absent, TotalAtMost, MaxCalls,
} from "./policy.ts";
export {
  annotateToolList,
  type AuthorizeOptions,
  authorizeCall,
  decideCall,
  type DecideOptions,
  getBudgetDenial,
  getGrantedToolSet,
  getLedgerUnavailableDenial,
  getListedToolSet,
  getUser,
  hasCatalogAccess,
  hasCatalogIndexAccess,
  isExpired,
  isToolListed,
  type ListingOptions,
  readToolCall,
  type ToolCallRequest,
  type VerifiedToken,
  verifyAuthorization,
  verifyToken,
  type VerifyOptions,
} from "./resource_server.ts";
export type * from "./types.ts";
