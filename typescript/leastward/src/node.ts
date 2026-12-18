/**
 * Entry point for Node, Deno and Bun: instantiates the WebAssembly module
 * synchronously from its file, next to the package's code.
 *
 * @module
 */

import { readFileSync } from "node:fs";

import { initSync } from "../wasm/leastward_wasm.js";

initSync({ module: readFileSync(new URL("../wasm/leastward_wasm_bg.wasm", import.meta.url)) });

export * from "./api.ts";
