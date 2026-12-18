/**
 * The compressed text form of tokens (profile section 6.7), so that a
 * grant fits an HTTP header line far longer: `leastward-deflate-2.`
 * followed by the base64 of a raw DEFLATE stream of the serialized token,
 * with the profile's dictionary. The issuer hands out compressed tokens;
 * resource servers read both forms (`verifyToken`).
 *
 * @module
 */

import * as wasm from "../wasm/leastward_wasm.js";
import { callCore } from "./resource_server.ts";

/**
 * The compressed form of a token. The compressor is not normative: a
 * decompressor reads any valid stream.
 */
export function compressToken(token: wasm.Biscuit): string {
  return callCore(() => wasm.compress_token(token));
}

/**
 * The serialized token of a text of either form, unverified: decompressed
 * when it starts with `leastward-deflate-<version>.`, base64-decoded
 * otherwise. Verify it with `Biscuit.fromBytes(data, rootKey)`.
 *
 * @throws {@link TokenCompressionError} The text does not decode, or
 *   decompresses past 128 KiB.
 */
export function decompressToken(text: string): Uint8Array {
  return callCore(() => wasm.decompress_token(text));
}
