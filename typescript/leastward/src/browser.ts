/**
 * Entry point for browsers and bundlers (the default): fetches the
 * WebAssembly module from its URL, next to the package's code, before the
 * module's exports are used (top-level await).
 *
 * @module
 */

import init from "../wasm/leastward_wasm.js";

await init({ module_or_path: new URL("../wasm/leastward_wasm_bg.wasm", import.meta.url) });

export * from "./api.ts";
