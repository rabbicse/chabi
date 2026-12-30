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
 * A copy of the values, to be sent; undefined when there are none, as a Chabi from before user
 * fields refuses a member `fields`. It refuses only what would not arrive as it is, and
 * leaves every other rule to Chabi. The errors name the field and never show the value.
 * The rule is that of `@chabi/sdk`.
 */
export function writeFields(given: unknown): UserFieldValues | undefined {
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
  return Object.keys(fields).length === 0 ? undefined : fields;
}

/**
 * The values of the members with these names (in upper case) in a body, as text: those of user
 * fields, unless told otherwise. Chabi matches the names of members without regard to case, so a
 * caller of a transport can spell them in another way too.
 */
export function valuesIn(body: Readonly<Record<string, unknown>>, names: readonly string[] = ["FIELDS"]): string[] {
  const left = Object.entries(body).flatMap(([name, value]) => (names.includes(name.toUpperCase()) ? [value] : []));
  const found: string[] = [];
  // Not a function that calls itself: a body can be nested deeply.
  while (left.length > 0) {
    const value = left.pop();
    if (typeof value === "object" && value !== null) for (const member of Object.values(value)) left.push(member);
    else if (value !== undefined && value !== null && value !== "") found.push(String(value));
  }
  return found;
}

// The search is that of @chabi/sdk (src/secrets.ts there): keep the two the same.

/** Percent-decoded. What is no escape stays as it is, and what is not UTF-8 becomes U+FFFD. */
function decoded(text: string): string {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (escapes) =>
    new TextDecoder("utf-8", { ignoreBOM: true }).decode(Uint8Array.from(escapes.slice(1).split("%"), (code) => parseInt(code, 16))),
  );
}

/**
 * Whether a text has one of the values in it, whole: as it is, or escaped for JSON or a URL,
 * in any letter case. What answers may be a proxy that repeats the request.
 */
export function repeatsValue(text: string, values: readonly string[]): boolean {
  const said = [text, decoded(text), decoded(text.replaceAll("+", " "))];
  const texts = [...new Set([...said, ...said.map((one) => one.toLowerCase())])];
  return values.some((value) => spellings(value).some((one) => texts.some((t) => t.includes(one) || t.includes(one.toLowerCase()))));
}

/** A value as it is, and as programs write it inside a JSON string: in ASCII only or not, with "<", ">" and "&" escaped or not, and with "/" as "\/" or not. */
function spellings(value: string): string[] {
  const unicode = (c: string): string => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`;
  const plain = JSON.stringify(value).slice(1, -1);
  const json = [plain, plain.replace(/[^\x00-\x7f]/g, unicode)].flatMap((one) => [one, one.replace(/[<>&]/g, unicode)]);
  // Half of a surrogate pair cannot be encoded, and is replaced on the way.
  return [...new Set([value, value.replace(/\p{Cs}/gu, "\ufffd"), ...json, ...json.map((one) => one.replaceAll("/", "\\/"))])];
}

/** Whether the code of an error can be shown: it has the form of one, and is not a value or, from 16 bytes on, has none in it. */
export function isCode(code: string, values: readonly string[]): boolean {
  if (values.length === 0) return true;
  const long = values.filter((value) => new TextEncoder().encode(value).byteLength >= 16);
  return /^[0-9A-Za-z_.-]{1,64}$/.test(code) && !values.includes(code) && !repeatsValue(code, long);
}
