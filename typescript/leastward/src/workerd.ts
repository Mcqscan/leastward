/**
 * Entry point for Cloudflare Workers: the module is imported as a compiled
 * `WebAssembly.Module`, as wrangler bundles `.wasm` imports.
 *
 * @module
 */

// wrangler turns this import into a WebAssembly.Module; TypeScript reads
// wasm-bindgen's declaration of the module's raw exports instead
// @ts-expect-error: the default import is the compiled module
import wasmModule from "../wasm/leastward_wasm_bg.wasm";
import { initSync } from "../wasm/leastward_wasm.js";

initSync({ module: wasmModule });

export * from "./api.ts";
