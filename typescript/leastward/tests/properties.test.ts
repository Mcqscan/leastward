/**
 * Property tests (fast-check) of the layer between JavaScript values and
 * the core: `toJsonText` on the way in, the values built in Rust on the way
 * out, and the errors the package throws. The core's own logic is covered
 * by the vectors, its fuzz targets and the Python package's property tests;
 * the vectors give this layer well-formed values only.
 *
 * - into the core: any value built from JSON's types, `-0`, `NaN`,
 *   infinities, `bigint`, members set to `undefined`, `__proto__` keys,
 *   lone surrogates and deep nesting reaches the core as the same JSON
 *   value (read back from a `call_decided` event, its hash against RFC 8785
 *   computed here; and from `readToolPolicies`), or is refused with
 *   `NotJsonError`, `InvalidRequestError` or `PolicyError`;
 * - out of the core: what `readToolPolicies`, `recognizeCheck` and
 *   `getArgumentList` return goes back in unchanged, integers past 2^53
 *   as the same `bigint`;
 * - exact digits: `decideCall` decides parsed arguments and the
 *   `JsonText` of the same body alike, whenever `JSON.parse` keeps their
 *   numbers;
 * - totality: on any input, every export returns or throws one of the
 *   package's errors (or a `TypeError`), never a trap of the WebAssembly
 *   instance.
 *
 * Lone surrogates come back as U+FFFD: the core keeps them only to refuse
 * them where the profile does. `toJsonText` writes `NaN` as an out-of-range
 * number, as the Python package does.
 *
 * Runs per property: 100, or `PROPERTY_RUNS` (the nightly long run sets
 * 10,000), in chunks of `CHUNK_RUNS` with a yield to the event loop in
 * between: the objects of the WebAssembly core are freed by finalizers,
 * which run only then, and a million synchronous runs fill the instance's
 * 4 GB. A failure prints its seed and path, to replay with
 * `fc.assert(..., { seed, path })`.
 *
 * Usage: `pnpm test` (after `pnpm build:wasm`), or
 * `PROPERTY_RUNS=10000 node --expose-gc --test tests/properties.test.ts`.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import * as fc from "fast-check";

import {
  annotateToolList,
  Biscuit,
  BiscuitError,
  buildBlockAppended,
  buildCallDecided,
  CallDeniedError,
  compileCaveatBlock,
  compressToken,
  type Constraint,
  decideCall,
  decompressToken,
  getArgumentList,
  getBlockStatementList,
  getListedToolSet,
  InvalidRequestError,
  isToolListed,
  JsonText,
  MAX_DEPTH,
  NotJsonError,
  PolicyError,
  PrivateKey,
  PublicKey,
  readToolCall,
  readToolPolicies,
  recognizeCheck,
  SchemaError,
  ServerBusyError,
  TokenCompressionError,
  TokenError,
  toJsonText,
  type ToolPolicy,
  type ToolSchema,
  type TrustedIssuer,
  verifyAuthorization,
  verifyToken,
} from "../src/node.ts";

// ES2024, in Node 22; the package's own code keeps to ES2023
declare global {
  interface String {
    isWellFormed(): boolean;
    toWellFormed(): string;
  }
}

const RUNS = Number(process.env["PROPERTY_RUNS"] ?? "100");
fc.configureGlobal({ numRuns: RUNS });

const CHUNK_RUNS = 2000;

/**
 * `fc.assert` of `RUNS` runs, in chunks of `CHUNK_RUNS`, each with its own
 * seed and the examples in the first one only; between chunks, a garbage
 * collection when Node runs with `--expose-gc`, then a yield to the event
 * loop, where the finalizers of the core's objects run.
 */
async function assertChunked<T>(property: fc.Property<T>,
  params: fc.Parameters<T> = {}): Promise<void> {
  for (let done = 0; done < RUNS; done += CHUNK_RUNS) {
    await fc.assert(property, { ...params, numRuns: Math.min(CHUNK_RUNS, RUNS - done),
      ...(done === 0 ? {} : { examples: [] }) });
    (globalThis as { gc?: () => void }).gc?.();
    await new Promise((resolve) => setImmediate(resolve));
  }
}

const VECTOR_DIR = new URL("../../../spec/vectors/", import.meta.url);
const KEYS = JSON.parse(readFileSync(new URL("keys.json", VECTOR_DIR), "utf8")) as {
  public_key: string;
};
const PUBLIC_KEY = PublicKey.fromBytes(Buffer.from(KEYS.public_key, "hex"), "ed25519");
const ISSUER: TrustedIssuer = { name: "vectors", rootKeyId: null, publicKey: PUBLIC_KEY,
  servers: ["example"] };
const NOW = new Date("2026-06-01T00:00:00Z");
const RESOURCE = "https://mcp.example.com/mcp";
const EMITTER = { kind: "server", name: "properties" } as const;

// right("example", "tool"), no expiry, no schema binding
const TOKEN_TEXT = (JSON.parse(readFileSync(new URL("verification/recent_among_versions.json",
  VECTOR_DIR), "utf8")) as { input: { token: string } }).input.token;
const TOKEN = verifyToken(TOKEN_TEXT, [ISSUER], { now: NOW }).token;
const ALLOWED = decideCall(TOKEN, "example", "tool", {}, { type: "object" }, RESOURCE,
  { now: NOW });

const SCHEMA = {
  type: "object",
  properties: {
    count: { type: "integer" },
    amount: { type: "number" },
    text: { type: "string" },
    when: { type: "string", format: "date-time" },
    tags: { type: "array", items: { type: "string" } },
    numbers: { type: "array", items: { type: "integer" } },
    filter: { type: "object", properties: { limit: { type: "integer" } } },
  },
};
const SCHEMA_LIST: ToolSchema[] = [{ server: "example", tool: "tool", schema: SCHEMA }];

// --- values ---------------------------------------------------------------

const SPECIAL_UNIT_LIST = ["\ud800", "\udbff", "\udc00", "\udfff", "\ufffd", "\u0000", "\u001f",
  "\u007f", "\u2028", '"', "\\", "/", "é", "😀", "a", "b", "1", "{", "}", "[", "]", "(", ")",
  ",", " ", "$"];

/** One UTF-16 code unit or code point, lone surrogates included. */
const unitArb = fc.oneof(
  fc.constantFrom(...SPECIAL_UNIT_LIST),
  fc.integer({ min: 0, max: 0xffff }).map((code) => String.fromCharCode(code)),
  fc.string({ unit: "binary", minLength: 1, maxLength: 1 }),
);
const stringArb = fc.oneof(fc.string({ maxLength: 8 }), fc.string({ unit: unitArb, maxLength: 6 }));
const keyArb = fc.oneof(stringArb, fc.constantFrom("__proto__", "constructor", "toString", "0",
  "1", "10", "-1", "4294967295", "1.5"));

const numberArb = fc.oneof(
  fc.double(),
  fc.integer(),
  fc.constantFrom(2 ** 53 - 1, 2 ** 53, 2 ** 53 + 2, -(2 ** 53), 2 ** 63, 1e21, 1e-7, 5e-324,
    Number.MAX_VALUE, -0, NaN, Infinity, -Infinity, 0.1),
);
const bigintArb = fc.oneof(
  fc.bigInt({ min: -(2n ** 70n), max: 2n ** 70n }),
  fc.constantFrom(2n ** 53n, 2n ** 53n + 1n, -(2n ** 63n), 2n ** 64n, 10n ** 400n, -(10n ** 400n)),
);

class Box {}

/** Values `toJsonText` refuses wherever they are (but `undefined` as a member). */
const notJsonArb = fc.constantFrom<() => unknown>(
  () => undefined,
  () => () => 1,
  () => Symbol("s"),
  () => new Map(),
  () => new Date(0),
  () => new Box(),
  () => Object.create({}) as unknown,
  () => new Uint8Array(1),
).map((make) => make());

/** A plain object of its members, in order; `__proto__` an own member like any other. */
function buildObject(entryList: readonly [string, unknown][], hasNullPrototype: boolean): object {
  const object: Record<string, unknown> = hasNullPrototype ? Object.create(null) : {};
  for (const [key, value] of entryList) {
    Object.defineProperty(object, key, { value, writable: true, enumerable: true,
      configurable: true });
  }
  return object;
}

/** JavaScript values, the JSON ones mostly; `withNotJson` adds values JSON has no type for. */
function buildValueArb(withNotJson: boolean): fc.Arbitrary<unknown> {
  const leafList: fc.WeightedArbitrary<unknown>[] = [
    { weight: 4, arbitrary: stringArb },
    { weight: 3, arbitrary: numberArb },
    { weight: 2, arbitrary: bigintArb },
    { weight: 1, arbitrary: fc.boolean() },
    { weight: 1, arbitrary: fc.constant(null) },
  ];
  if (withNotJson) {
    leafList.push({ weight: 1, arbitrary: notJsonArb });
  }

  const { value } = fc.letrec<{ value: unknown; array: unknown[]; object: object }>((tie) => ({
    value: fc.oneof({ depthSize: "small", withCrossShrink: true }, fc.oneof(...leafList),
      tie("array"), tie("object")),
    array: fc.array(tie("value"), { maxLength: 4 }),
    object: fc.tuple(fc.array(fc.tuple(keyArb, fc.oneof({ weight: 5, arbitrary: tie("value") },
      { weight: 1, arbitrary: fc.constant(undefined) })), { maxLength: 4 }), fc.boolean())
      .map(([entryList, hasNullPrototype]) => buildObject(entryList, hasNullPrototype)),
  }));
  return value;
}

const jsonValueArb = buildValueArb(false);

/** A value nested around `MAX_DEPTH`: arrays and objects around a leaf. */
const deepValueArb = fc.tuple(fc.integer({ min: MAX_DEPTH - 3, max: MAX_DEPTH + 3 }),
  fc.oneof(stringArb, numberArb, fc.constant([]), fc.constant({})), fc.boolean())
  .map(([depth, leaf, isObject]) => {
    let value: unknown = leaf;
    for (let index = 0; index < depth; index += 1) {
      value = isObject ? { k: value } : [value];
    }
    return value;
  });

const anyValueArb = fc.oneof({ weight: 4, arbitrary: jsonValueArb },
  { weight: 2, arbitrary: buildValueArb(true) }, { weight: 1, arbitrary: deepValueArb });

function isPlainObject(value: object): boolean {
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/** Whether `toJsonText` has a JSON value for it, as its documentation says. */
function isJsonValue(value: unknown): boolean {
  switch (typeof value) {
    case "string":
    case "boolean":
    case "number":
    case "bigint":
      return true;
    case "object":
      break;
    default:
      return false;
  }

  if (value === null) {
    return true;
  }
  if (Array.isArray(value)) {
    return [...value.keys()].every((index) => value[index] !== undefined
      && isJsonValue(value[index]));
  }
  return isPlainObject(value) && Object.values(value)
    .every((item) => item === undefined || isJsonValue(item));
}

/** The deepest nesting of a value: 0 for a scalar, 1 for `[1]`. */
function getDepth(value: unknown): number {
  if (typeof value !== "object" || value === null) {
    return 0;
  }

  let depth = 0;
  for (const item of Object.values(value)) {
    if (item !== undefined) {
      depth = Math.max(depth, getDepth(item));
    }
  }
  return depth + 1;
}

/**
 * A value as JSON text read back exactly: integer text as `bigint`, other
 * numbers as the binary64 nearest to them, strings and member names with
 * U+FFFD for lone surrogates, members in order, last one wins.
 */
function toExact(value: unknown): unknown {
  switch (typeof value) {
    case "string":
      return value.toWellFormed();
    case "bigint":
      return value;
    case "number":
      if (Number.isNaN(value)) {
        return Infinity;
      }
      return Number.isInteger(value) && Math.abs(value) < 1e21 && !Object.is(value, -0)
        ? BigInt(value) : value;
    case "object":
      break;
    default:
      return value;
  }

  if (value === null) {
    return null;
  }
  if (Array.isArray(value)) {
    return value.map(toExact);
  }
  return buildObject(Object.entries(value).filter(([, item]) => item !== undefined)
    .map(([key, item]) => [key.toWellFormed(), toExact(item)]), false);
}

/** `JSON.parse` with integer text as `bigint`, as `toExact` writes values. */
function parseExact(text: string): unknown {
  return JSON.parse(text, (_key, value: unknown, context?: { source?: string }) => {
    const source = context?.source;
    if (typeof value === "number" && source !== undefined && /^-?\d+$/.test(source)) {
      return BigInt(source);
    }
    return value;
  });
}

/** RFC 8785 of a JSON value, null when it has a lone surrogate or a number beyond binary64. */
function toCanonicalJson(value: unknown): string | null {
  switch (typeof value) {
    case "string":
      return value.isWellFormed() ? JSON.stringify(value) : null;
    case "boolean":
      return String(value);
    case "number":
    case "bigint": {
      const number = Number(value);
      return Number.isFinite(number) ? String(number) : null;
    }
    default:
      break;
  }

  if (value === null) {
    return "null";
  }
  const isArray = Array.isArray(value);
  const entryList = isArray ? (value as unknown[]).map((item, index) => [String(index), item])
    : Object.entries(value as object).filter(([, item]) => item !== undefined)
      .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  const textList: string[] = [];
  for (const [key, item] of entryList as [string, unknown][]) {
    const text = toCanonicalJson(item);
    if (text === null || (!isArray && !key.isWellFormed())) {
      return null;
    }
    textList.push(isArray ? text : `${JSON.stringify(key)}:${text}`);
  }
  return isArray ? `[${textList.join(",")}]` : `{${textList.join(",")}}`;
}

/** Big integers of a value, as their digits: those past 2^53. */
function getBigIntegerSet(value: unknown, output = new Set<string>()): Set<string> {
  if (typeof value === "bigint" && (value > 2n ** 53n || value < -(2n ** 53n))) {
    output.add(value.toString());
  } else if (typeof value === "object" && value !== null) {
    for (const item of Object.values(value)) {
      getBigIntegerSet(item, output);
    }
  }
  return output;
}

/** Runs `run`; a thrown error must be one of `classList`. */
function expectRefusal(run: () => void, classList: readonly (new (...args: never[]) => Error)[]):
  boolean {
  try {
    run();
    return true;
  } catch (error) {
    assert.ok(classList.some((errorClass) => error instanceof errorClass),
      `unexpected ${String(error)}`);
    return false;
  }
}

describe("into the core", () => {
  it("arguments reach a call_decided event as the same JSON value", async () => {
    await assertChunked(fc.property(anyValueArb, (value) => {
      const isJson = isJsonValue(value);
      const isTooDeep = getDepth(value) > MAX_DEPTH;
      let eventText: string;
      try {
        eventText = buildCallDecided({ emitter: EMITTER, at: NOW, token: TOKEN,
          server: "example", resource: RESOURCE, tool: "tool", arguments: value,
          decision: ALLOWED, copyArguments: true });
      } catch (error) {
        const isNotJsonError = error instanceof NotJsonError;
        const isTooDeepError = error instanceof InvalidRequestError && error.code === "too_deep";
        assert.ok((isNotJsonError && !isJson) || (isTooDeepError && isTooDeep),
          `unexpected ${String(error)}`);
        return;
      }

      assert.ok(isJson && !isTooDeep, "a value toJsonText refuses was taken");
      const event = parseExact(eventText) as { call: { arguments: unknown;
        arguments_hash: string | null } };
      assert.deepStrictEqual(event.call.arguments, toExact(value));
      const canonical = toCanonicalJson(value);
      const hash = canonical === null ? null
        : createHash("sha256").update(canonical, "utf8").digest("hex");
      assert.equal(event.call.arguments_hash, hash);
    }), { examples: [[2 ** 60], [-(2 ** 63)], [{ a: -(2n ** 63n) }]] });
  });

  it("policy values come back as the same JSON value", async () => {
    const valueArb = fc.oneof({ weight: 4, arbitrary: fc.oneof(stringArb, numberArb, bigintArb,
      fc.boolean()) }, { weight: 1, arbitrary: anyValueArb });
    await assertChunked(fc.property(valueArb, (value) => {
      let policy: ToolPolicy | undefined;
      const isRead = expectRefusal(() => {
        policy = readToolPolicies([{ server: "example", tool: "tool",
          constraints: [{ type: "equals", path: ["text"], value }] }])[0];
      }, [NotJsonError, InvalidRequestError, PolicyError]);
      if (!isRead) {
        return;
      }

      assert.ok(["string", "number", "bigint", "boolean"].includes(typeof value)
        && (typeof value !== "string" || value.isWellFormed()), "a value the form refuses was read");
      const constraint = policy?.constraints?.[0] as { value: unknown };
      assert.deepStrictEqual(toExact(constraint.value), toExact(value));
    }), { examples: [[2 ** 63], [-(2n ** 63n)]] });
  });
});

// --- policies ----------------------------------------------------------------

const integerBoundArb = fc.oneof(fc.integer({ min: -1000, max: 1000 }), bigintArb,
  fc.constantFrom(2 ** 53, -(2 ** 53), 2 ** 63));
const decimalBoundArb = fc.oneof(fc.integer({ min: -100_000, max: 100_000 }).map((n) => n / 1000),
  fc.double({ noNaN: true }), fc.constantFrom("12.5", "-0.000001", "1e3", "0.1"));
// with Datalog's own syntax: braces, commas and spaces of set literals
const textValueArb = fc.oneof(stringArb, { weight: 3, arbitrary: fc.constantFrom("open", "closed",
  "a\"b", "\\", " {", "}", "a, b", "{\"a\"}", "\", \"") });

/** Constraints on `SCHEMA`, most of them compilable. */
const constraintArb: fc.Arbitrary<Constraint> = fc.oneof(
  fc.record({ type: fc.constant("at_most" as const), path: fc.constant(["count"]),
    max: integerBoundArb, required: fc.boolean() }),
  fc.record({ type: fc.constant("at_least" as const), path: fc.constant(["filter", "limit"]),
    min: integerBoundArb }),
  fc.record({ type: fc.constant("between" as const), path: fc.constant(["amount"]),
    min: decimalBoundArb, max: decimalBoundArb, required: fc.boolean() }),
  fc.record({ type: fc.constant("equals" as const), path: fc.constant(["count"]),
    value: integerBoundArb }),
  fc.record({ type: fc.constant("equals" as const), path: fc.constant(["text"]),
    value: textValueArb }),
  fc.record({ type: fc.constant("one_of" as const), path: fc.constant(["text"]),
    values: fc.array(textValueArb, { minLength: 1, maxLength: 4 }) }),
  fc.record({ type: fc.constant("forbid" as const), path: fc.constant(["text"]),
    value: textValueArb }),
  fc.record({ type: fc.constant("all_items_in" as const), path: fc.constant(["numbers"]),
    values: fc.array(integerBoundArb, { minLength: 1, maxLength: 4 }) }),
  fc.record({ type: fc.constant("max_items" as const), path: fc.constant(["tags"]),
    max: fc.integer({ min: 0, max: 20 }) }),
  fc.record({ type: fc.constant("max_length" as const), path: fc.constant(["text"]),
    max: fc.integer({ min: 0, max: 100 }) }),
  fc.record({ type: fc.constant("date_range" as const), path: fc.constant(["when"]),
    after: fc.constantFrom("2026-01-01T00:00:00Z", null), before: fc.constantFrom(
      "2027-01-01T00:00:00Z", "2026-06-01T12:30:00+02:00", null) }),
) as unknown as fc.Arbitrary<Constraint>;

const policyListArb = fc.array(constraintArb, { minLength: 1, maxLength: 4 })
  .map((constraints): ToolPolicy[] => [{ server: "example", tool: "tool", constraints }]);

// a string literal, or a set literal whose items are in the group; string
// literals are matched whole, so braces and commas inside them are no set's
const STRING_SOURCE = String.raw`"(?:[^"\\]|\\.)*"`;
const SET_PATTERN = new RegExp(`${STRING_SOURCE}|\\{((?:${STRING_SOURCE}|[^{}"])*)\\}`, "g");
const ITEM_PATTERN = new RegExp(`${STRING_SOURCE}|[^", ]+`, "g");

/**
 * A statement with the items of each set sorted, duplicates removed: set
 * items come in any order (section 6.6), Biscuit's being that of the block's
 * symbols, so the same set prints in another order next to other checks.
 */
function sortSets(statement: string): string {
  return statement.replace(SET_PATTERN, (match: string, items: string | undefined) =>
    items === undefined ? match
      : `{${[...new Set(items.match(ITEM_PATTERN) ?? [])].sort().join(", ")}}`);
}

/** The caveat block's statements, or null when the policies do not compile. */
function compileStatementList(token: Biscuit, policyList: readonly ToolPolicy[]): string[] | null {
  try {
    const block = compileCaveatBlock(policyList, SCHEMA_LIST, { blockIndex: token.blockCount() });
    return getBlockStatementList(token.append(block)).at(-1) ?? [];
  } catch (error) {
    assert.ok(error instanceof PolicyError, `unexpected ${String(error)}`);
    return null;
  }
}

describe("out of the core", () => {
  it("policies read back go in again unchanged, big integers exact", async () => {
    await assertChunked(fc.property(policyListArb, (policyList) => {
      let readList: ToolPolicy[] = [];
      if (!expectRefusal(() => {
        readList = readToolPolicies(policyList);
      }, [PolicyError])) {
        return;
      }

      assert.equal(toJsonText(readToolPolicies(readList)), toJsonText(readList));
      const readSet = getBigIntegerSet(readList);
      for (const digits of getBigIntegerSet(policyList)) {
        assert.ok(readSet.has(digits), `${digits} lost`);
      }
    }));
  });

  it("recognized constraints compile back to their check", async () => {
    await assertChunked(fc.property(policyListArb, (policyList) => {
      const statementList = compileStatementList(TOKEN, policyList);
      fc.pre(statementList !== null);

      for (const statement of statementList ?? []) {
        const recognized = recognizeCheck(statement, { schemas: SCHEMA_LIST, blockIndex: 1 });
        assert.notEqual(recognized, null, statement);
        if (recognized?.kind !== "constraint" || recognized.constraint === null) {
          continue;
        }

        const again = compileStatementList(TOKEN, [{ server: "example", tool: "tool",
          constraints: [recognized.constraint] }]);
        assert.ok(again?.map(sortSets).includes(sortSets(statement)),
          `${statement} not written back from ${toJsonText(recognized.constraint)}`);
      }
    }), { examples: [[[{ server: "example", tool: "tool", constraints: [
      { type: "one_of", path: ["text"], values: ["closed"] },
      { type: "one_of", path: ["text"], values: [" {", "closed"] }] }]]] });
  });

  it("argument descriptions come back as the same JSON value", async () => {
    const propertyArb = fc.record({ type: fc.constantFrom("integer", "number", "string",
      "boolean"), description: jsonValueArb });
    await assertChunked(fc.property(fc.array(propertyArb, { minLength: 1, maxLength: 4 }), (list) => {
      const properties = Object.fromEntries(list.map((property, index) => [`a${index}`,
        property]));
      fc.pre(getDepth(properties) < MAX_DEPTH);

      for (const argument of getArgumentList({ type: "object", properties })) {
        const name = argument.path[0] as string;
        assert.equal(toJsonText(argument.description),
          toJsonText(toExact(properties[name]?.description)));
        assert.deepStrictEqual(toExact(argument.description),
          toExact(properties[name]?.description));
      }
    }), { examples: [[[{ type: "integer", description: [-(2n ** 63n)] }]]] });
  });
});

// --- exact digits ------------------------------------------------------------

/** Number text of JSON's grammar: integers (some past 2^53), fractions, exponents. */
const numberTextArb = fc.oneof(
  fc.integer({ min: -2000, max: 2000 }).map(String),
  fc.bigInt({ min: -(2n ** 64n), max: 2n ** 64n }).map(String),
  fc.tuple(fc.integer({ min: -2000, max: 2000 }), fc.integer({ min: 0, max: 999_999 }),
    fc.integer({ min: 0, max: 6 })).map(([whole, fraction, zeros]) =>
    `${whole}.${String(fraction).padStart(6, "0")}${"0".repeat(zeros)}`),
  fc.tuple(fc.integer({ min: -99, max: 99 }), fc.constantFrom("e", "E", "e+", "e-", "E-"),
    fc.integer({ min: 0, max: 25 })).map(([mantissa, sign, exponent]) =>
    `${mantissa}${sign}${exponent}`),
  fc.constantFrom("-0", "0.0", "-0.0", "1e400", "9007199254740993", "100.0", "0.5e2",
    "1.0000000000000001"),
);

/** Whether `JSON.parse` keeps the number: integer text it holds exactly, or any other. */
function isKept(text: string): boolean {
  if (!/^-?\d+$/.test(text)) {
    return true;
  }
  const number = Number(text);
  return Number.isSafeInteger(number) && BigInt(number) === BigInt(text);
}

describe("exact digits", () => {
  it("parsed arguments and their JsonText are decided alike", async () => {
    const blockArb = fc.array(fc.oneof(
      fc.record({ type: fc.constant("at_most" as const), path: fc.constant(["count"]),
        max: fc.integer({ min: -100, max: 100 }), required: fc.boolean() }),
      fc.record({ type: fc.constant("at_least" as const), path: fc.constant(["count"]),
        min: fc.integer({ min: -100, max: 100 }), required: fc.boolean() }),
      fc.record({ type: fc.constant("between" as const), path: fc.constant(["amount"]),
        min: decimalBoundArb, max: decimalBoundArb, required: fc.boolean() }),
      fc.record({ type: fc.constant("one_of" as const), path: fc.constant(["filter", "limit"]),
        values: fc.array(fc.integer({ min: -5, max: 5 }), { minLength: 1, maxLength: 3 }),
        required: fc.boolean() }),
    ), { minLength: 1, maxLength: 3 }) as unknown as fc.Arbitrary<Constraint[]>;
    const memberArb = fc.record({ count: numberTextArb, amount: numberTextArb,
      limit: numberTextArb }, { requiredKeys: [] });

    await assertChunked(fc.property(blockArb, memberArb, (constraints, member) => {
      const policyList: ToolPolicy[] = [{ server: "example", tool: "tool", constraints }];
      let token: Biscuit = TOKEN;
      if (!expectRefusal(() => {
        token = TOKEN.append(compileCaveatBlock(policyList, SCHEMA_LIST, { blockIndex: 1 }));
      }, [PolicyError])) {
        return;
      }

      const memberList: string[] = [];
      for (const [key, text] of Object.entries(member)) {
        memberList.push(key === "limit" ? `"filter":{"limit":${text}}` : `"${key}":${text}`);
      }
      fc.pre(Object.values(member).every((text) => isKept(text as string)));

      const body = `{${memberList.join(",")}}`;
      const exact = decideCall(token, "example", "tool", new JsonText(body), SCHEMA, RESOURCE,
        { now: NOW });
      const parsed = decideCall(token, "example", "tool", JSON.parse(body), SCHEMA, RESOURCE,
        { now: NOW });
      assert.deepStrictEqual([parsed.cause, parsed.reason, parsed.code, parsed.path,
        parsed.failedChecks], [exact.cause, exact.reason, exact.code, exact.path,
        exact.failedChecks], body);
    }));
  });
});

// --- totality ----------------------------------------------------------------

// a trap of the instance: the global WebAssembly is not in the ES2023 types
const { RuntimeError } = (globalThis as unknown as {
  WebAssembly: { RuntimeError: new () => Error };
}).WebAssembly;

const ERROR_CLASS_LIST = [TokenError, CallDeniedError, InvalidRequestError, ServerBusyError,
  BiscuitError, SchemaError, PolicyError, TokenCompressionError, TypeError];

/** Runs `run`: it returns, or throws one of the package's errors, never a trap. */
function expectContained(run: () => unknown): void {
  try {
    run();
  } catch (error) {
    assert.ok(!(error instanceof RuntimeError), `WebAssembly trap: ${String(error)}`);
    assert.ok(ERROR_CLASS_LIST.some((errorClass) => error instanceof errorClass),
      `unexpected ${String(error)}`);
  }
}

const TOKEN_BYTES = Buffer.from(TOKEN_TEXT, "base64url");
const COMPRESSED_TEXT = compressToken(TOKEN);
const STATEMENT_LIST = compileStatementList(TOKEN, [{ server: "example", tool: "tool",
  constraints: [{ type: "at_most", path: ["count"], max: 10 },
    { type: "one_of", path: ["text"], values: ["a", "b"] },
    { type: "max_calls", max: 3 }] }]) ?? [];

/** The bytes of a token with some changed, inserted or removed. */
const mutatedBytesArb = fc.array(fc.tuple(fc.nat(), fc.integer({ min: 0, max: 255 }),
  fc.constantFrom("set", "insert", "delete")), { minLength: 1, maxLength: 4 })
  .map((editList) => {
    const byteList = [...TOKEN_BYTES];
    for (const [position, byte, edit] of editList) {
      const index = position % (byteList.length + 1);
      if (edit === "insert") {
        byteList.splice(index, 0, byte);
      } else if (edit === "delete") {
        byteList.splice(index, 1);
      } else {
        byteList[index % byteList.length] = byte;
      }
    }
    return Buffer.from(byteList);
  });

const tokenTextArb = fc.oneof(
  stringArb,
  mutatedBytesArb.map((bytes) => bytes.toString("base64url")),
  fc.uint8Array({ maxLength: 64 }).map((bytes) => Buffer.from(bytes).toString("base64url")),
  fc.uint8Array({ maxLength: 64 }).map((bytes) =>
    `leastward-deflate-2.${Buffer.from(bytes).toString("base64url")}`),
  fc.tuple(fc.nat(), fc.constantFrom(..."AZaz09-_=.!")).map(([position, character]) => {
    const index = position % COMPRESSED_TEXT.length;
    return COMPRESSED_TEXT.slice(0, index) + character + COMPRESSED_TEXT.slice(index + 1);
  }),
);

/** JSON Schemas, valid or not. */
const { schema: schemaArb } = fc.letrec<{ schema: unknown; object: object }>((tie) => ({
  schema: fc.oneof({ depthSize: "small" }, fc.boolean(), tie("object"), jsonValueArb),
  object: fc.record({
    type: fc.oneof(fc.constantFrom("object", "string", "integer", "number", "boolean", "array",
      "null"), fc.constant(["integer", "null"]), stringArb),
    properties: fc.dictionary(fc.oneof(fc.constantFrom("count", "text", "a"), keyArb),
      tie("schema"), { maxKeys: 3 }),
    items: tie("schema"),
    required: fc.array(fc.constantFrom("count", "text", "a"), { maxLength: 2 }),
    enum: fc.array(fc.oneof(stringArb, numberArb, bigintArb), { maxLength: 3 }),
    format: fc.constantFrom("date-time", "email", "uri", "hostname"),
    minimum: fc.oneof(numberArb, bigintArb),
    maxLength: fc.integer({ min: -1, max: 10 }),
    anyOf: fc.array(tie("schema"), { maxLength: 2 }),
    $ref: fc.constantFrom("#", "#/properties/a", "#/$defs/x", "#/$defs/missing", "other.json"),
    $defs: fc.dictionary(fc.constantFrom("x", "y"), tie("schema"), { maxKeys: 2 }),
    const: fc.oneof(stringArb, numberArb),
    default: jsonValueArb,
    description: stringArb,
  }, { requiredKeys: [] }),
}));

const toolNameArb = fc.oneof(fc.constantFrom("tool", "other"), stringArb);
const serverArb = fc.oneof(fc.constant("example"), stringArb);

const optionsArb = fc.record({
  // around the core's cap (2^32 s), the u64 microseconds of Biscuit's clock
  // under WebAssembly (2^64 / 1000 ms) and the largest Duration
  maxTime: fc.oneof(fc.integer({ min: -5, max: 500 }), fc.double(), fc.constantFrom(0, -0,
    2 ** 32 * 1000, 2 ** 32 * 1000 + 1, 2 ** 64 / 1000 - 1e6, 2 ** 64 / 1000, 2 ** 64 * 1000,
    Number.MAX_SAFE_INTEGER, Number.MAX_VALUE, Infinity, NaN)),
  now: fc.date(),
  ledger: fc.boolean(),
}, { requiredKeys: [] });

const caveatTokenArb = fc.constantFrom(TOKEN, verifyToken(TOKEN_TEXT, [ISSUER], { now: NOW })
  .token.append(compileCaveatBlock([{ server: "example", tool: "tool",
    constraints: [{ type: "at_most", path: ["count"], max: 10 }, { type: "max_calls", max: 3 }] }],
  SCHEMA_LIST, { blockIndex: 1 })));

describe("totality", () => {
  it("token texts", async () => {
    await assertChunked(fc.property(tokenTextArb, fc.option(serverArb, { nil: undefined }),
      fc.option(stringArb, { nil: undefined }), fc.date(),
      fc.option(fc.oneof(fc.integer({ min: -2, max: 40 }), fc.double()), { nil: undefined }),
      (text, server, resource, now, maxBlocks) => {
        expectContained(() => verifyToken(text, [ISSUER], { ...(server === undefined ? {}
          : { server }), ...(resource === undefined ? {} : { resource }), now,
          ...(maxBlocks === undefined ? {} : { maxBlocks }) }));
        expectContained(() => decompressToken(text));
        expectContained(() => verifyAuthorization([`Bearer ${text}`, text], [ISSUER]));
        expectContained(() => PublicKey.fromString(text));
        expectContained(() => PrivateKey.fromString(text));
        expectContained(() => Biscuit.fromBase64(text, PUBLIC_KEY));
        expectContained(() => Biscuit.fromBytes(Buffer.from(text, "base64url"), PUBLIC_KEY));
      }));
  });

  it("token methods", async () => {
    await assertChunked(fc.property(caveatTokenArb, fc.integer({ min: -2, max: 4 }),
      (token, index) => {
        expectContained(() => token.blockSource(index));
        expectContained(() => token.toBase64());
        expectContained(() => token.append(compileCaveatBlock([], SCHEMA_LIST)));
      }), { examples: [[TOKEN, 5]] });
  });

  it("request bodies", async () => {
    const bodyArb = fc.oneof(
      stringArb,
      fc.json(),
      fc.tuple(stringArb, anyValueArb).map(([method, params]) => {
        try {
          return `{"jsonrpc":"2.0","id":1,"method":${JSON.stringify(method)},"params":`
            + `${toJsonText(params)}}`;
        } catch {
          return "{}";
        }
      }),
      fc.tuple(toolNameArb, jsonValueArb, fc.boolean()).map(([name, args, isDuplicate]) => {
        const argsText = getDepth(args) < MAX_DEPTH ? toJsonText(args) : "{}";
        const duplicate = isDuplicate ? ',"name":"x"' : "";
        return `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":`
          + `${JSON.stringify(name)}${duplicate},"arguments":${argsText}}}`;
      }),
    );
    await assertChunked(fc.property(bodyArb, (body) => {
      expectContained(() => readToolCall(body));
    }));
  });

  it("policies, schemas and checks", async () => {
    const policyArb = fc.oneof(policyListArb, anyValueArb,
      fc.array(fc.record({ server: serverArb, tool: toolNameArb,
        constraints: fc.array(fc.dictionary(fc.constantFrom("type", "path", "max", "min",
          "value", "values", "required", "before", "after", "domains", "hosts"), anyValueArb,
        { maxKeys: 4 }), { maxLength: 3 }) }, { requiredKeys: ["server", "tool"] }),
      { maxLength: 2 }));
    const schemaListArb = fc.oneof(fc.constant(SCHEMA_LIST), fc.array(fc.record({
      server: serverArb, tool: toolNameArb, schema: schemaArb }), { maxLength: 2 }));
    const statementArb = fc.oneof(stringArb, fc.tuple(fc.constantFrom(...STATEMENT_LIST),
      fc.nat(), fc.nat({ max: 8 }), stringArb).map(([statement, start, length, insert]) => {
      const index = start % (statement.length + 1);
      return statement.slice(0, index) + insert + statement.slice(index + length);
    }));

    await assertChunked(fc.property(policyArb, schemaListArb, fc.option(fc.integer({ min: -1, max: 3 }),
      { nil: undefined }), fc.option(fc.date(), { nil: undefined }), statementArb,
    (policies, schemaList, blockIndex, expiresAt, statement) => {
      const options = { ...(blockIndex === undefined ? {} : { blockIndex }),
        ...(expiresAt === undefined ? {} : { expiresAt }) };
      expectContained(() => readToolPolicies(policies));
      expectContained(() => compileCaveatBlock(policies as ToolPolicy[],
        schemaList as ToolSchema[], options));
      expectContained(() => buildBlockAppended({ emitter: EMITTER, token: TOKEN,
        policies: policies as ToolPolicy[] }));
      expectContained(() => recognizeCheck(statement, { schemas: schemaList as ToolSchema[],
        ...(blockIndex === undefined ? {} : { blockIndex }) }));
      expectContained(() => recognizeCheck(statement));
    }));
  });

  it("argument lists", async () => {
    await assertChunked(fc.property(schemaArb, (schema) => {
      expectContained(() => getArgumentList(schema as Record<string, unknown>));
    }));
  });

  it("calls and listings", async () => {
    const toolListArb = fc.array(fc.record({ name: toolNameArb, description: stringArb,
      inputSchema: schemaArb }, { requiredKeys: ["name"] }), { maxLength: 3 });
    await assertChunked(fc.property(caveatTokenArb, serverArb, toolNameArb, anyValueArb,
      fc.option(schemaArb, { nil: null }), stringArb, optionsArb, toolListArb,
      (token, server, tool, args, schema, resource, options, toolList) => {
        expectContained(() => decideCall(token, server, tool, args,
          schema as Record<string, unknown> | null, resource, options));
        expectContained(() => decideCall(token, "example", "tool", args,
          schema as Record<string, unknown> | null, RESOURCE, options));
        expectContained(() => isToolListed(token, server, tool,
          (schema ?? {}) as Record<string, unknown>, resource, options));
        expectContained(() => getListedToolSet(token, server,
          { [tool]: (schema ?? {}) as Record<string, unknown> }, resource, options));
        expectContained(() => annotateToolList(token, server, toolList as never[]));
        expectContained(() => buildCallDecided({ emitter: EMITTER, token, server, resource, tool,
          arguments: args, decision: ALLOWED, copyArguments: true }));
      }), { examples: [[TOKEN, "example", "tool", {}, null, RESOURCE, { maxTime: 2 ** 64 * 1000 },
      []], [TOKEN, "example", "tool", {}, null, RESOURCE, { maxTime: 2 ** 64 / 1000 }, []]] });
  });
});
