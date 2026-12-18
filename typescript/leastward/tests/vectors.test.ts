/**
 * Conformance runner of the Leastward profile vectors, through the
 * package's public API, as `python/leastward/tests/test_vectors.py` runs
 * them through the Python binding's.
 *
 * Families run here: `verification`, `refusal`, `budget`, `listing` and
 * `audit`, each case as the Python runner checks it. The others
 * (`normalization`, `projection`, `compilation`, `rejection`,
 * `authorization`, `decompilation`) call operations the package does not
 * export; the Rust runner, built for wasm32 and run under Node, checks the
 * core on them. Two parts are skipped: in `verification`, the comparison of
 * a compressed token's decompressed bytes with its plain token, and the
 * `audit` cases of `issue` and `append` (an issuer's and a holder's
 * events).
 *
 * Arguments and schemas are read with their numbers as `JsonText` of their
 * source, so that the core reads the digits the vector holds, as the
 * Python runner's `json.loads` keeps integers exact.
 *
 * Usage: `pnpm test` (after `pnpm build:wasm`), or
 * `node --test tests/vectors.test.ts`.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  annotateToolList,
  authorizeCall,
  Biscuit,
  buildCallDecided,
  buildListingServed,
  buildRequestRejected,
  buildTokenRejected,
  CallDecision,
  CallDeniedError,
  decideCall,
  type Emitter,
  getBudgetDenial,
  getListedToolSet,
  getUser,
  hasCatalogAccess,
  hasCatalogIndexAccess,
  InvalidRequestError,
  isToolListed,
  JsonText,
  type ListingOptions,
  PublicKey,
  readToolCall,
  TokenError,
  type TrustedIssuer,
  verifyToken,
} from "../src/node.ts";

const VECTOR_DIR = new URL("../../../spec/vectors/", import.meta.url);
const FAMILY_LIST = ["normalization", "projection", "compilation", "authorization",
  "decompilation", "listing", "refusal", "budget", "verification", "rejection", "audit"];
const CASE_KEY_LIST = ["name", "input", "expected", "notes"];

// biome-ignore lint: the vectors' inputs are free-form JSON
type Input = Record<string, any>;

interface Case {
  name: string;
  input: Input;
  expected: Input;
  // the input with every number as the JsonText of its source
  exact: Input;
}

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
}

const keys = JSON.parse(readFileSync(new URL("keys.json", VECTOR_DIR), "utf8")) as Input;
const PUBLIC_KEY = PublicKey.fromBytes(hexToBytes(keys.public_key), "ed25519");

/** JSON.parse, integers past 2^53 as bigint. */
function parseWithBigint(text: string): Input {
  return JSON.parse(text, (_key, value, context?: { source: string }) =>
    typeof value === "number" && !Number.isSafeInteger(value) && context !== undefined
      && /^-?\d+$/.test(context.source)
      ? BigInt(context.source)
      : value);
}

/** JSON.parse, every number as the JsonText of its source. */
function parseExact(text: string): Input {
  return JSON.parse(text, (_key, value, context?: { source: string }) =>
    typeof value === "number" && context !== undefined ? new JsonText(context.source) : value);
}

function loadCaseList(family: string): Case[] {
  const dir = new URL(`${family}/`, VECTOR_DIR);
  return readdirSync(dir)
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => {
      const text = readFileSync(new URL(name, dir), "utf8");
      const plain = parseWithBigint(text);
      return { name: plain.name, input: plain.input, expected: plain.expected,
        exact: parseExact(text).input };
    });
}

/** The token of an input, after checking its blocks' rendering. */
function loadToken(input: Input): Biscuit {
  const token = Biscuit.fromBase64(input.token, PUBLIC_KEY);
  const sourceList = Array.from({ length: token.blockCount() }, (_, index) =>
    token.blockSource(index));
  assert.deepStrictEqual(sourceList, input.blocks);
  return token;
}

function parseTime(text: string): Date {
  return new Date(text);
}

function formatSeconds(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** A bigint as a number when exact in one, as the vectors write integers. */
function toInteger(value: bigint): number | bigint {
  return Number.isSafeInteger(Number(value)) ? Number(value) : value;
}

/** The core's decision on a call and the final one, after the vectors' ledger. */
function decideWithLedger(token: Biscuit, testCase: Case, args: unknown, now: Date):
  [CallDecision, CallDecision] {
  const { input, exact } = testCase;
  const decision = decideCall(token, input.server, input.tool, args, exact.schema,
    input.resource, { now, ledger: input.ledger ?? false });
  const spentList: (number | bigint)[] = input.spent ?? [];
  for (const [index, entry] of decision.budgetEntries.entries()) {
    const spent = BigInt(spentList[index] ?? 0);
    if (decision.isAllowed && spent + entry.amount > entry.limit) {
      return [decision, getBudgetDenial(entry, spent)];
    }
  }
  return [decision, decision];
}

describe("case format", () => {
  for (const family of FAMILY_LIST) {
    it(family, () => {
      const dir = new URL(`${family}/`, VECTOR_DIR);
      const nameList = readdirSync(dir).filter((name) => name.endsWith(".json"));
      assert.ok(nameList.length > 0);
      for (const name of nameList) {
        const testCase = JSON.parse(readFileSync(new URL(name, dir), "utf8")) as Input;
        assert.deepStrictEqual(Object.keys(testCase), CASE_KEY_LIST);
        assert.equal(`${testCase.name}.json`, name);
      }
    });
  }
});

describe("verification", () => {
  const issuer: TrustedIssuer = { name: "vectors", rootKeyId: null, publicKey: PUBLIC_KEY,
    servers: [], catalog: true };

  for (const testCase of loadCaseList("verification")) {
    it(testCase.name, () => {
      const { input, expected } = testCase;
      if (input.operation === "verify_token") {
        try {
          verifyToken(input.compressed_token ?? input.token, [issuer],
            { resource: input.resource, now: parseTime(input.time) });
        } catch (error) {
          if (!(error instanceof TokenError)) {
            throw error;
          }
          const actual: Input = { outcome: "token_error", class: error.rejectionClass };
          if ("reason" in expected) {
            actual.reason = error.message;
          }
          assert.deepStrictEqual(actual, expected);
          return;
        }
        assert.deepStrictEqual(expected, { outcome: "verified" });
        return;
      }

      const token = loadToken(input);
      if (input.operation === "has_catalog_access") {
        assert.deepStrictEqual(expected, { allowed: hasCatalogAccess(token, issuer, input.server) });
      } else if (input.operation === "has_catalog_index_access") {
        assert.deepStrictEqual(expected, { allowed: hasCatalogIndexAccess(token, issuer) });
      } else {
        assert.deepStrictEqual(expected, { user: getUser(token) });
      }
    });
  }
});

describe("refusal", () => {
  for (const testCase of loadCaseList("refusal")) {
    it(testCase.name, () => {
      const { input, expected, exact } = testCase;
      const token = loadToken(input);
      const now = parseTime(input.time);
      try {
        if (input.operation === "is_tool_listed") {
          const listed = isToolListed(token, input.server, input.tool, exact.schema,
            input.resource, { now });
          assert.deepStrictEqual(expected, { outcome: listed ? "listed" : "unknown_tool" });
          return;
        }
        authorizeCall(token, input.server, input.tool, exact.arguments, exact.schema,
          input.resource, { now });
      } catch (error) {
        if (error instanceof CallDeniedError) {
          assert.deepStrictEqual(expected, { outcome: "denied", reason: error.message });
          return;
        }
        if (error instanceof TokenError) {
          assert.deepStrictEqual(expected, { outcome: "token_error", reason: error.message });
          return;
        }
        throw error;
      }
      assert.deepStrictEqual(expected, { outcome: "allowed" });
    });
  }
});

describe("budget", () => {
  for (const testCase of loadCaseList("budget")) {
    it(testCase.name, () => {
      const { input, expected, exact } = testCase;
      const [decision, final] = decideWithLedger(loadToken(input), testCase, exact.arguments,
        parseTime(input.time));
      const actual: Input = { outcome: final.isAllowed ? "allowed" : "denied" };
      if (!final.isAllowed) {
        actual.cause = final.cause;
        actual.reason = final.reason;
      }
      if (decision.isAllowed) {
        actual.entries = decision.budgetEntries.map((entry) => ({
          block: entry.block,
          key: entry.key,
          amount: toInteger(entry.amount),
          limit: toInteger(entry.limit),
          expires_at: entry.expiresAt === null ? null : formatSeconds(entry.expiresAt),
        }));
      }
      assert.deepStrictEqual(actual, expected);
    });
  }
});

describe("listing", () => {
  for (const testCase of loadCaseList("listing")) {
    it(testCase.name, () => {
      const { input, expected, exact } = testCase;
      const token = loadToken(input);
      const schemaByTool = Object.fromEntries(
        (exact.tools as Input[]).map((tool) => [tool.name, tool.inputSchema]));
      const listedSet = getListedToolSet(token, input.server, schemaByTool, input.resource,
        { now: parseTime(input.time) });
      const toolList = (input.tools as Input[]).filter((tool) => listedSet.has(tool.name));
      const options: { -readonly [K in keyof ListingOptions]: ListingOptions[K] } = {};
      if ("description" in input) {
        options.description = input.description;
      }
      if ("keywords" in input) {
        options.keywords = input.keywords;
      }
      if ("description_max_length" in input) {
        options.descriptionMaxLength = input.description_max_length;
      }
      const annotatedList = annotateToolList(token, input.server,
        toolList as { name: string }[], options);
      assert.deepStrictEqual(annotatedList, expected.tools);
    });
  }
});

describe("audit", () => {
  for (const testCase of loadCaseList("audit")) {
    const { input } = testCase;
    const skip = input.operation === "issue" || input.operation === "append"
      ? "an issuer's or a holder's event, not exported"
      : false;
    it(testCase.name, { skip }, () => {
      const { expected, exact } = testCase;
      const emitter = input.emitter as Emitter;
      const at = parseTime(input.time);
      const keyId: number | null = input.issuer_key_id;
      const target = { emitter, at, issuerKeyId: keyId, server: input.server,
        resource: input.resource };
      let event: string | null = null;

      if (input.operation === "verify") {
        // the lookup is by the tokens' root key id (none); the event names
        // the issuer's key id, as the Python runner's mapping does
        const issuer: TrustedIssuer = { name: "vectors", rootKeyId: null, publicKey: PUBLIC_KEY,
          servers: input.trusted_servers };
        if ("token" in input) {
          loadToken(input);
        }
        try {
          verifyToken(input.raw_token ?? input.token, [issuer],
            { server: input.server, resource: input.resource, now: at });
        } catch (error) {
          if (!(error instanceof TokenError) || error.rejectionClass === null) {
            throw error;
          }
          event = buildTokenRejected({ emitter, at, rejectionClass: error.rejectionClass,
            server: input.server, resource: input.resource, token: error.token,
            issuerKeyId: error.issuer === null ? null : keyId });
        }
      } else if (input.operation === "call") {
        const token = loadToken(input);
        const args = "arguments_text" in input ? new JsonText(input.arguments_text)
          : exact.arguments;
        const [, decision] = decideWithLedger(token, testCase, args, at);
        event = buildCallDecided({ ...target, token, tool: input.tool, arguments: args, decision,
          copyArguments: input.audit_arguments });
      } else if (input.operation === "request") {
        const token = loadToken(input);
        try {
          readToolCall(input.request);
        } catch (error) {
          if (!(error instanceof InvalidRequestError)) {
            throw error;
          }
          event = buildRequestRejected({ ...target, token, requestClass: error.code,
            method: error.method });
        }
      } else {
        const token = loadToken(input);
        const catalogIssuer: TrustedIssuer = { name: "vectors", rootKeyId: keyId,
          publicKey: PUBLIC_KEY, servers: [], catalog: true };
        const isCatalog = hasCatalogAccess(token, catalogIssuer, input.server);
        const schemaByTool = Object.fromEntries(
          (exact.tools as Input[]).map((tool) => [tool.name, tool.schema]));
        const listedSet = isCatalog ? new Set(Object.keys(schemaByTool))
          : getListedToolSet(token, input.server, schemaByTool, input.resource, { now: at });
        const toolList = (input.tools as Input[]).map((tool) => tool.name as string)
          .filter((name) => listedSet.has(name));
        event = buildListingServed({ ...target, token, tools: toolList, catalog: isCatalog });
      }

      assert.deepStrictEqual(event === null ? null : JSON.parse(event), expected.event);
    });
  }
});
