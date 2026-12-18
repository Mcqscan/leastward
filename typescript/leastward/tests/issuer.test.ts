/**
 * Tests of the issuer's API beyond the profile's vectors: a grant block
 * signed and accepted by `verifyToken`, the audience check, the refusals of
 * the parameters, and a token read before it is verified
 * (`UnverifiedBiscuit`).
 *
 * Usage: `pnpm test` (after `pnpm build:wasm`), or
 * `node --test tests/issuer.test.ts`.
 */

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  BiscuitError,
  compileGrantBlock,
  compressToken,
  decompressToken,
  getBlockStatementList,
  getResourceCheck,
  getStatementList,
  KeyPair,
  PolicyError,
  TokenError,
  type ToolPolicy,
  type ToolSchema,
  UnverifiedBiscuit,
  verifyToken,
} from "../src/node.ts";

const RESOURCE = "https://mcp.example.com/mcp";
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

const rootKey = new KeyPair();
const issuer = { name: "test", publicKey: rootKey.publicKey(), servers: ["example"] };

describe("compileGrantBlock", () => {
  it("writes a grant block that verifyToken accepts at its endpoint only", () => {
    const builder = compileGrantBlock(POLICY_LIST, SCHEMA_LIST, { user: "alice" });
    builder.addCheck(getResourceCheck(RESOURCE));
    const token = builder.build(rootKey.privateKey());
    const text = compressToken(token);

    const statementList = getBlockStatementList(token)[0] ?? [];
    assert.deepStrictEqual(statementList.slice(0, 3),
      ["lw:compiler(3)", "user(\"alice\")", "right(\"example\", \"tool\")"]);
    assert.equal(statementList.at(-1), `check if mcp:resource("${RESOURCE}")`);

    const verified = verifyToken(text, [issuer], { server: "example", resource: RESOURCE });
    assert.equal(verified.expiresAt, null);
    assert.throws(() => verifyToken(text, [issuer], { server: "example",
      resource: "https://other.example.com/mcp" }),
    (error) => error instanceof TokenError && error.rejectionClass === "other_audience");
  });

  it("writes the expiry, truncated to the second", () => {
    const builder = compileGrantBlock(POLICY_LIST, SCHEMA_LIST,
      { expiresAt: new Date("2026-12-01T00:00:00.900Z") });
    assert.match(builder.toString(), /\$t <= 2026-12-01T00:00:00Z/);
  });

  it("builds more than one token from a builder", () => {
    const builder = compileGrantBlock(POLICY_LIST, SCHEMA_LIST);
    const first = builder.build(rootKey.privateKey());
    const second = builder.build(rootKey.privateKey());
    assert.equal(first.blockSource(0), second.blockSource(0));
  });

  it("refuses a policy on a tool without a schema, and a user breaking the parameter rule", () => {
    const policyList: ToolPolicy[] = [{ server: "example", tool: "other" }];
    assert.throws(() => compileGrantBlock(policyList, SCHEMA_LIST),
      (error) => error instanceof PolicyError && error.code === "no_schema");
    assert.throws(() => compileGrantBlock(POLICY_LIST, SCHEMA_LIST, { user: "al\"ice" }),
      (error) => error instanceof PolicyError && error.code === "parameter_rule");
  });

  it("refuses an invalid date", () => {
    assert.throws(() => compileGrantBlock(POLICY_LIST, SCHEMA_LIST,
      { expiresAt: new Date(Number.NaN) }), TypeError);
  });
});

describe("getResourceCheck", () => {
  it("refuses a resource breaking the parameter rule", () => {
    assert.throws(() => getResourceCheck("https://mcp.example.com/\"mcp"),
      (error) => error instanceof PolicyError && error.code === "parameter_rule");
  });
});

describe("UnverifiedBiscuit", () => {
  const token = compileGrantBlock(POLICY_LIST, SCHEMA_LIST).build(rootKey.privateKey());
  const data = decompressToken(compressToken(token));

  it("reads a token's blocks and revocation ids without its root key", () => {
    const unverified = UnverifiedBiscuit.fromBytes(data);
    assert.equal(unverified.blockCount(), 1);
    assert.equal(unverified.rootKeyId, undefined);
    assert.deepStrictEqual(unverified.revocationIds, token.revocationIds);
    assert.deepStrictEqual(getStatementList(unverified.blockSource(0)),
      getBlockStatementList(token)[0]);
    assert.deepStrictEqual(UnverifiedBiscuit.fromBase64(token.toBase64()).revocationIds,
      token.revocationIds);
  });

  it("verifies the root signature with the right key only", () => {
    const unverified = UnverifiedBiscuit.fromBytes(data);
    assert.equal(unverified.verify(rootKey.publicKey()).blockSource(0), token.blockSource(0));
    assert.throws(() => unverified.verify(new KeyPair().publicKey()), TypeError);
  });

  it("refuses bytes that are no token, and a block index past its blocks", () => {
    assert.throws(() => UnverifiedBiscuit.fromBytes(Uint8Array.of(1, 2, 3)), TypeError);
    assert.throws(() => UnverifiedBiscuit.fromBytes(data).blockSource(1), BiscuitError);
  });
});
