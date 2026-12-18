/**
 * JSON values on their way to the core, as text.
 *
 * The core reads JSON text with its own reader, which keeps integer text
 * exact and reads other number text as the nearest binary64 (profile
 * section 2.4), so values cross the WebAssembly boundary as text. A value
 * parsed by `JSON.parse` has already lost the digits of integers past
 * 2^53; `JsonText` carries a JSON text as received (a request body's
 * arguments, from `readToolCall`), read by the core alone.
 *
 * @module
 */

import { InvalidRequestError } from "./errors.ts";

/** Nesting beyond is refused as `too_deep`, as the core's reader does. */
export const MAX_DEPTH = 1000;

/** A JSON text, read by the core as it is: numbers keep their digits. */
export class JsonText {
  readonly text: string;

  constructor(text: string) {
    this.text = text;
  }

  /** The value as `JSON.parse` reads it (integers past 2^53 rounded). */
  parse(): unknown {
    return JSON.parse(this.text);
  }

  toJSON(): unknown {
    return this.parse();
  }
}

/** A value that is no JSON value: a function, a symbol, `undefined` in an array, an object of a class. */
export class NotJsonError extends TypeError {
  override name = "NotJsonError";
}

function numberText(value: number): string {
  // as the Python binding: infinite and NaN are the out-of-range number
  if (!Number.isFinite(value)) {
    return value < 0 ? "-1e999" : "1e999";
  }
  if (Object.is(value, -0)) {
    return "-0.0";
  }
  // String(2 ** 60) is "1152921504606847000", integer text the core reads
  // as another integer than the number's: past 2^53, the exact digits
  if (Number.isInteger(value) && !Number.isSafeInteger(value) && Math.abs(value) < 1e21) {
    return BigInt(value).toString();
  }
  return String(value);
}

function isPlainObject(value: object): boolean {
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function write(value: unknown, depth: number, output: string[]): void {
  if (depth > MAX_DEPTH) {
    throw new InvalidRequestError(`nested deeper than ${MAX_DEPTH} levels`, "too_deep");
  }

  switch (typeof value) {
    case "string":
      output.push(JSON.stringify(value));
      return;
    case "boolean":
      output.push(value ? "true" : "false");
      return;
    case "number":
      output.push(numberText(value));
      return;
    case "bigint":
      output.push(value.toString());
      return;
    case "object":
      break;
    default:
      throw new NotJsonError(`unsupported JSON value type: ${typeof value}`);
  }

  if (value === null) {
    output.push("null");
    return;
  }
  if (value instanceof JsonText) {
    output.push(value.text);
    return;
  }

  if (Array.isArray(value)) {
    output.push("[");
    for (let index = 0; index < value.length; index += 1) {
      if (index > 0) {
        output.push(",");
      }
      if (value[index] === undefined) {
        throw new NotJsonError("unsupported JSON value type: undefined");
      }
      write(value[index], depth + 1, output);
    }
    output.push("]");
    return;
  }

  if (!isPlainObject(value)) {
    throw new NotJsonError(`unsupported JSON value type: ${value.constructor?.name ?? "object"}`);
  }
  output.push("{");
  let isFirst = true;
  for (const [key, item] of Object.entries(value)) {
    // as JSON.stringify: a member set to undefined is absent
    if (item === undefined) {
      continue;
    }
    if (!isFirst) {
      output.push(",");
    }
    isFirst = false;
    output.push(JSON.stringify(key), ":");
    write(item, depth + 1, output);
  }
  output.push("}");
}

/**
 * The JSON text of a value: plain objects (members in their order, those
 * set to `undefined` left out), arrays, strings, booleans, `null`, numbers
 * as their shortest text (integers as integers, those past 2^53 with the
 * digits of the integer the number holds; infinite and NaN as a number out
 * of range), `bigint` as its exact digits, and `JsonText` as it is.
 *
 * @throws {@link NotJsonError} The value holds something JSON has no type for.
 * @throws {@link InvalidRequestError} Nested deeper than `MAX_DEPTH` (`too_deep`).
 */
export function toJsonText(value: unknown): string {
  const output: string[] = [];
  write(value, 0, output);
  return output.join("");
}
