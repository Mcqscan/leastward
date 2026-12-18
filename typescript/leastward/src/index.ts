/**
 * The types of the package, for `exports` resolution; each runtime's entry
 * point (`node.ts`, `workerd.ts`, `browser.ts`) instantiates the module and
 * exports the same API.
 *
 * @module
 */

export * from "./api.ts";
