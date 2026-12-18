/**
 * Node entry: an authorized handler as a Node `(req, res)` request
 * handler, for `node:http`, Express or Fastify. Requires the optional peer
 * dependency `@modelcontextprotocol/node`.
 *
 * @module
 */

import type { IncomingMessage, ServerResponse } from "node:http";

import {
  toNodeHandler as toSdkNodeHandler,
  type ToNodeHandlerOptions,
} from "@modelcontextprotocol/node";

import type { AuthorizedHandler } from "./index.ts";

/**
 * The SDK's `toNodeHandler` over an authorized handler, with every
 * `Authorization` header of the request: Node keeps only the first in
 * `req.headers`, so several are joined by commas from `req.headersDistinct`
 * and the gate refuses them, as the profile asks (section 7.1).
 *
 * The body is read from the request's stream: mount the handler without a
 * JSON body parser before it (`express.json()`), which would drain the
 * stream and lose the body's exact text.
 */
export function toNodeHandler(
  handler: AuthorizedHandler,
  options?: ToNodeHandlerOptions,
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const nodeHandler = toSdkNodeHandler(handler, options);
  return (req, res) => {
    const authorizationList = req.headersDistinct["authorization"];
    if (authorizationList !== undefined && authorizationList.length > 1) {
      req.headers["authorization"] = authorizationList.join(", ");
    }
    // the SDK's structural type, written without exactOptionalPropertyTypes
    return nodeHandler(req as Parameters<typeof nodeHandler>[0], res);
  };
}
