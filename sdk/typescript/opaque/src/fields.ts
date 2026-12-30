import { ChabiOpaqueError } from "./errors.js";

/** Values of the tenant's user fields, by the name of the field. A whole number must be a safe integer (Number.isSafeInteger). */
export type UserFieldsInput = Readonly<Record<string, string | number | boolean | null | undefined>>;

/** The same, as a transport gets them: what was undefined is left out. */
export type UserFieldValues = Readonly<Record<string, string | number | boolean | null>>;

function isPlain(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || Object.getPrototypeOf(prototype) === null;
}

/** Whether JSON carries the value to Chabi as it is. A fraction does arrive, and is for Chabi to refuse. */
function isFaithful(value: unknown): value is string | number | boolean | null {
  if (typeof value === "number") return Number.isSafeInteger(value) || (Number.isFinite(value) && !Number.isInteger(value));
  return value === null || typeof value === "string" || typeof value === "boolean";
}

/**
 * A copy of the values, to be sent. It refuses only what would not arrive as it is, and
 * leaves every other rule to Chabi. The errors name the field and never show the value.
 * The rule is that of `@chabi/sdk`.
 */
export function writeFields(given: unknown): UserFieldValues {
  if (!isPlain(given)) {
    throw new ChabiOpaqueError(400, "invalid_input", "fields must be a plain object: the values by the names of the fields.");
  }
  // No prototype: a name such as "__proto__" is a name like any other.
  const fields = Object.create(null) as Record<string, string | number | boolean | null>;
  for (const [name, value] of Object.entries(given)) {
    if (value === undefined) continue;
    if (!isFaithful(value)) {
      // Only a name that a field can have is repeated: another one can be any text.
      const which = /^[a-z][a-z0-9_]{0,39}$/.test(name) ? `fields.${name}` : "A value in fields";
      throw new ChabiOpaqueError(400, "invalid_input", `${which} must be a string, true, false, null or a number that is exact (Number.isSafeInteger).`);
    }
    fields[name] = value;
  }
  return fields;
}

const ESCAPES: Readonly<Record<string, string>> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };

function unescaped(text: string): string {
  return text.replace(/\\(?:u([0-9A-Fa-f]{4})|(.))/g, (_, code: string | undefined, one: string) =>
    code === undefined ? (ESCAPES[one] ?? one) : String.fromCharCode(parseInt(code, 16)),
  );
}

function percentDecoded(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/**
 * Whether a text has one of the values in it, whole: as it is, or escaped for JSON or a URL,
 * in any letter case. What answers may be a proxy that repeats the request.
 */
export function repeatsValue(text: string, fields: unknown): boolean {
  if (typeof fields !== "object" || fields === null) return false;
  const said = [text, unescaped(text), percentDecoded(text), percentDecoded(text.replaceAll("+", " "))].map((one) => one.toLowerCase());
  return Object.values(fields).some((value) => {
    if (value === null || value === "") return false;
    const secret = String(value).toLowerCase();
    return said.some((one) => one.includes(secret));
  });
}

/** Whether the code of an error can be shown: it has the form of one, and is not a value or, from 16 characters on, has none in it. */
export function isCode(code: string, fields: unknown): boolean {
  if (typeof fields !== "object" || fields === null) return true;
  const values = Object.values(fields).map(String);
  return /^[0-9A-Za-z_.-]{1,64}$/.test(code) && !values.some((value) => value === code || (value.length >= 16 && code.toLowerCase().includes(value.toLowerCase())));
}
