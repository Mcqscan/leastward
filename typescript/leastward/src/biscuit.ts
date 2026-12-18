/**
 * The key, token and builder classes of the WebAssembly module, their
 * methods throwing the package's errors as its functions do: `TypeError`
 * for a value they cannot read (a token's text or bytes, a key, a root
 * signature that does not hold), `BiscuitError` when Biscuit fails
 * (serializing, appending, signing, a block index past the token's
 * blocks).
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { callCore } from "./resource_server.ts";

// the generated methods throw the module's error objects, which `callCore`
// turns into the package's classes
function convertErrors(prototype: object, nameList: readonly string[]): void {
  for (const name of nameList) {
    const method = (prototype as Record<string, (...args: unknown[]) => unknown>)[name];
    if (method === undefined) {
      throw new TypeError(`no method ${name}`);
    }
    Object.defineProperty(prototype, name, {
      value: function (this: unknown, ...args: unknown[]): unknown {
        return callCore(() => method.apply(this, args));
      },
      writable: true,
      configurable: true,
    });
  }
}

convertErrors(wasm.Biscuit.prototype, ["toBytes", "toBase64", "append", "blockSource"]);
convertErrors(wasm.UnverifiedBiscuit.prototype, ["blockSource", "verify"]);
convertErrors(wasm.BiscuitBuilder.prototype, ["addCheck", "build"]);

export {
  type Algorithm,
  Biscuit,
  BiscuitBuilder,
  BlockBuilder,
  Check,
  KeyPair,
  PrivateKey,
  PublicKey,
  UnverifiedBiscuit,
} from "../wasm/leastward_wasm.js";
