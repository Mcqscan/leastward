/**
 * Tests of the holder's API beyond the profile's vectors: appending leaves
 * the parent token unchanged, the compressed form round-trips, values the
 * core returns keep their integers and their `__proto__` members, the
 * argument list, statements and paths written out, and the refusals of
 * parameters.
 *
 * Tokens are those of the vectors, signed with the test key of
 * `spec/vectors/keys.json`.
 *
 * Usage: `pnpm test` (after `pnpm build:wasm`), or
 * `node --test tests/holder.test.ts`.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  Biscuit,
  compileCaveatBlock,
  compressToken,
  decompressToken,
  formatPath,
  getArgumentList,
  getBlockStatementList,
  getStatementList,
  PolicyError,
  PublicKey,
  readToolPolicies,
  recognizeCheck,
  TokenCompressionError,
  type ToolPolicy,
  type ToolSchema,
} from "../src/node.ts";

const VECTOR_DIR = new URL("../../../spec/vectors/", import.meta.url);

function readVector(path: string): { input: Record<string, string> } {
  return JSON.parse(readFileSync(new URL(path, VECTOR_DIR), "utf8"));
}

const keys = JSON.parse(readFileSync(new URL("keys.json", VECTOR_DIR), "utf8"));
const PUBLIC_KEY = PublicKey.fromBytes(Buffer.from(keys.public_key, "hex"), "ed25519");
// right("example", "tool"), one block
const PARENT_TEXT = readVector("authorization/without_compiler.json").input.token as string;

const SCHEMA_LIST: ToolSchema[] = [{
  server: "example",
  tool: "tool",
  schema: { type: "object", properties: { count: { type: "integer" } } },
}];
const POLICY_LIST: ToolPolicy[] = [{
  server: "example",
  tool: "tool",
  constraints: [{ type: "at_most", path: ["count"], max: 10 }],
}];

describe("appending a caveat block", () => {
  it("returns a child token and leaves the parent unchanged", () => {
    const parent = Biscuit.fromBase64(PARENT_TEXT, PUBLIC_KEY);
    const child = parent.append(compileCaveatBlock(POLICY_LIST, SCHEMA_LIST, { blockIndex: 1 }));

    assert.equal(parent.blockCount(), 1);
    assert.equal(child.blockCount(), 2);
    assert.deepStrictEqual(child.revocationIds.slice(0, 1), parent.revocationIds);
    assert.equal(getBlockStatementList(child)[1]?.at(-1),
      "check if mcp:server($s), mcp:tool($t), ($s != \"example\" || $t != \"tool\") "
      + "or mcp:arg([\"count\"], $v), $v <= 10 or mcp:listing(true)");
  });

  it("writes the expiry, truncated to the second", () => {
    const block = compileCaveatBlock(POLICY_LIST, SCHEMA_LIST,
      { expiresAt: new Date("2026-12-01T00:00:00.900Z") });
    assert.match(block.toString(), /\$t <= 2026-12-01T00:00:00Z/);
  });

  it("refuses a budget without the block's index", () => {
    const policyList: ToolPolicy[] = [{ server: "example", tool: "tool",
      constraints: [{ type: "max_calls", max: 3 }] }];
    assert.throws(() => compileCaveatBlock(policyList, SCHEMA_LIST),
      (error) => error instanceof PolicyError && error.code === "block_index");
  });

  it("refuses a policy on a tool without a schema", () => {
    const policyList: ToolPolicy[] = [{ server: "example", tool: "other",
      constraints: [{ type: "at_most", path: ["count"], max: 10 }] }];
    assert.throws(() => compileCaveatBlock(policyList, SCHEMA_LIST),
      (error) => error instanceof PolicyError && error.code === "no_schema");
  });

  it("refuses an index that is no block's", () => {
    for (const blockIndex of [-1, 1.5, 2 ** 32]) {
      assert.throws(() => compileCaveatBlock(POLICY_LIST, SCHEMA_LIST, { blockIndex }), TypeError);
    }
  });

  it("refuses an invalid date", () => {
    assert.throws(() => compileCaveatBlock(POLICY_LIST, SCHEMA_LIST,
      { expiresAt: new Date(Number.NaN) }), TypeError);
  });
});

describe("policies read back", () => {
  it("keeps integers past 2^53 as bigint, which reach the compiler as they are", () => {
    const policyList = readToolPolicies([{ server: "example", tool: "tool",
      constraints: [{ type: "equals", path: ["count"], value: 9007199254740993n }] }]);
    const constraint = policyList[0]?.constraints?.[0];
    assert.deepStrictEqual(constraint, { type: "equals", path: ["count"],
      value: 9007199254740993n, required: true });

    // past the projection's range: refused, quoting the exact digits
    assert.throws(() => compileCaveatBlock(policyList, SCHEMA_LIST),
      (error) => error instanceof PolicyError && error.code === "unprojectable_value"
        && error.message.endsWith(": 9007199254740993"));
  });

  it("keeps a member named __proto__ as a member", () => {
    const properties = Object.fromEntries([["__proto__", { type: "boolean" }]]);
    const [argument] = getArgumentList({ type: "object", properties });
    assert.deepStrictEqual(argument?.path, ["__proto__"]);

    const recognized = recognizeCheck("check if mcp:server($s), mcp:tool($t), "
      + "($s != \"example\" || $t != \"tool\") or mcp:arg([\"__proto__\"], $v), $v == true "
      + "or mcp:listing(true)");
    assert.deepStrictEqual(recognized?.path, ["__proto__"]);
    assert.equal(Object.getPrototypeOf(recognized?.constraint), Object.prototype);
  });

  it("refuses a malformed policy", () => {
    assert.throws(() => readToolPolicies([{ server: "example" }]),
      (error) => error instanceof PolicyError && error.code === "json_form");
  });
});

describe("recognizeCheck", () => {
  it("reads no statement of another shape, nor one with a lone surrogate", () => {
    assert.equal(recognizeCheck("check if true"), null);
    assert.equal(recognizeCheck("check if time($t), $t <= 2026-12-01T00:00:00Z\ud800"), null);
  });

  it("reads a binding check's schema hashes as bytes", () => {
    const recognized = recognizeCheck(
      "check if mcp:schema(\"example\", \"tool\", hex:ca5b86f19cad4fb71a5fb8708cf079e7)");
    assert.equal(recognized?.kind, "schema_binding");
    assert.deepStrictEqual(recognized?.bindings, [{ server: "example", tool: "tool",
      schemaHash: Uint8Array.from(Buffer.from("ca5b86f19cad4fb71a5fb8708cf079e7", "hex")) }]);
  });
});

describe("getArgumentList", () => {
  it("lists the arguments, their offered and suggested types", () => {
    const argumentList = getArgumentList({
      type: "object",
      properties: {
        to: { type: "string", format: "email", description: "recipient" },
        tags: { type: "array", items: { type: "string" } },
        filter: { type: "object", properties: { limit: { type: "integer" } } },
      },
    });
    assert.deepStrictEqual(argumentList.map((argument) => argument.path),
      [["to"], ["tags"], ["filter", "limit"]]);
    assert.deepStrictEqual(argumentList[0], {
      path: ["to"],
      kind: "string",
      format: "email",
      constraint_types: ["equals", "one_of", "email_in_domain", "email_list_in_domain",
        "url_host_in", "path_beneath", "name_prefix", "max_length"],
      suggested_types: [{ type: "email_in_domain", reason: "format" },
        { type: "email_list_in_domain", reason: "format" }, { type: "one_of", reason: "kind" }],
      description: "recipient",
    });
    assert.equal(argumentList[1]?.item_kind, "string");
  });
});

describe("compressed form", () => {
  it("decompresses to the token's bytes", () => {
    const token = Biscuit.fromBase64(PARENT_TEXT, PUBLIC_KEY);
    const text = compressToken(token);
    assert.ok(text.startsWith("leastward-deflate-2."));
    assert.deepStrictEqual(decompressToken(text), token.toBytes());
    assert.deepStrictEqual(decompressToken(PARENT_TEXT), token.toBytes());
  });

  it("refuses a text that does not decode", () => {
    assert.throws(() => decompressToken("leastward-deflate-9.AAAA"), TokenCompressionError);
    assert.throws(() => decompressToken("leastward-deflate-2.!!"), TokenCompressionError);
  });
});

describe("getStatementList", () => {
  it("splits a block's Datalog as getBlockStatementList does", () => {
    const token = Biscuit.fromBase64(PARENT_TEXT, PUBLIC_KEY)
      .append(compileCaveatBlock(POLICY_LIST, SCHEMA_LIST, { blockIndex: 1 }));
    assert.deepStrictEqual(getStatementList(token.blockSource(1)), getBlockStatementList(token)[1]);
    assert.deepStrictEqual(getStatementList(""), []);
  });
});

describe("formatPath", () => {
  it("writes member names and indices as refusals do", () => {
    assert.equal(formatPath(["to"]), "to");
    assert.equal(formatPath(["filters", "max_price"]), "filters.max_price");
    assert.equal(formatPath(["to", 1, "name"]), "to[1].name");
  });

  it("refuses a step that is no member name or index", () => {
    for (const step of [-1, 1.5, Number.NaN]) {
      assert.throws(() => formatPath(["to", step]), TypeError);
    }
  });
});
