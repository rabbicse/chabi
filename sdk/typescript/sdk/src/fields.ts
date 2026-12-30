/**
 * The values of user fields: how those of an application are read into a request, and how
 * those of an answer or a token become a result. Not exported from any entry.
 *
 * The names of fields come from a server and can be ones that every object inherits, such as
 * "constructor". So the values are always in an object without a prototype.
 *
 * New, not independently reviewed, not published yet.
 */
import type { UserFields } from "./types.js";

/**
 * The values of an answer or a token; empty when it has none. Undefined when they are not
 * what Chabi sends: a number outside the safe integers has been rounded by JSON.parse, and
 * would be handed on as another one.
 */
export function readFields(value: unknown): UserFields | undefined {
  const fields = Object.create(null) as UserFields;
  if (value === undefined || value === null) return fields;
  if (typeof value !== "object" || Array.isArray(value)) return undefined;
  for (const [name, one] of Object.entries(value)) {
    if (typeof one !== "string" && typeof one !== "boolean" && !Number.isSafeInteger(one)) return undefined;
    fields[name] = one;
  }
  return fields;
}

/** An object of members, as a literal makes it: not a list, a Map or an instance of a class, whose content JSON would lose. */
function isPlain(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  // The second is true of Object.prototype only, also that of another frame.
  return prototype === null || Object.getPrototypeOf(prototype) === null;
}

/** Whether JSON carries the value to Chabi as it is. A fraction does arrive, and is for Chabi to refuse. */
function isFaithful(value: unknown): boolean {
  if (typeof value === "number") return Number.isSafeInteger(value) || (Number.isFinite(value) && !Number.isInteger(value));
  return value === null || typeof value === "string" || typeof value === "boolean";
}

/**
 * A copy of what the application gave, to be sent, without what is undefined; undefined when
 * nothing is left, as a Chabi from before user fields refuses a member `fields`. It refuses
 * only what would not arrive as it is, and leaves every other rule to Chabi. The errors name
 * the field and never show the value.
 */
export function writeFields(given: unknown): Record<string, unknown> | undefined {
  if (!isPlain(given)) throw new TypeError("fields must be a plain object: the values by the names of the fields");
  const fields = Object.create(null) as Record<string, unknown>;
  for (const [name, value] of Object.entries(given)) {
    if (value === undefined) continue;
    if (!isFaithful(value)) {
      // Only a name that a field can have is repeated: another one can be any text.
      const which = /^[a-z][a-z0-9_]{0,39}$/.test(name) ? `fields.${name}` : "a value in fields";
      throw new TypeError(`${which} must be a string, true, false, null or a number that is exact (Number.isSafeInteger)`);
    }
    fields[name] = value;
  }
  return Object.keys(fields).length === 0 ? undefined : fields;
}
