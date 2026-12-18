/**
 * The key and token classes of the WebAssembly module, their methods
 * throwing the package's errors as its functions do: `TypeError` for a
 * value they cannot read (a token's text or bytes, a key), `BiscuitError`
 * when Biscuit fails (serializing, appending, a block index past the
 * token's blocks).
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { callCore } from "./resource_server.ts";

// the generated methods throw the module's error objects, which `callCore`
// turns into the package's classes
for (const name of ["toBytes", "toBase64", "append", "blockSource"] as const) {
  const method = wasm.Biscuit.prototype[name] as (...args: unknown[]) => unknown;
  Object.defineProperty(wasm.Biscuit.prototype, name, {
    value: function (this: wasm.Biscuit, ...args: unknown[]): unknown {
      return callCore(() => method.apply(this, args));
    },
    writable: true,
    configurable: true,
  });
}

export {
  type Algorithm,
  Biscuit,
  BlockBuilder,
  KeyPair,
  PrivateKey,
  PublicKey,
} from "../wasm/leastward_wasm.js";
