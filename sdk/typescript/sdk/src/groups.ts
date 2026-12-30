/**
 * The operations on groups, for ConfidentialClient. Every one is an administrator's: it
 * carries the access token of one, or Chabi's root key, in place of the application's own
 * identification. Only server.ts imports this file, so that nothing here is in a bundle for
 * a browser. Not exported from any entry.
 *
 * New, not independently reviewed, not published yet.
 */
import { input, invalid, need, objectOf, optionalText, putText, text, texts } from "./api.js";
import type { AuthApi, CallExtra, Route } from "./api.js";
import type { Group, GroupInput, GroupUpdate, Page, Role } from "./types.js";

/**
 * A "." or ".." between slashes or backslashes, also when something follows that some servers
 * drop, or blanks come before it.
 */
const PART_OF_DOTS = /(?:^|[/\\])[\x00-\x20\x7f]*\.\.?(?:[/\\;?#\x00-\x20\x7f]|$)/;

/**
 * An ID as one segment of a path. Any text can be one but these, which a server on the way
 * could read as another path, or which no ID has:
 *
 * - an empty one, one with a control character, and one with half of a surrogate pair;
 * - one with a "." or ".." as a part (see PART_OF_DOTS), as it is or decoded up to three times.
 *
 * The rule is the same in the Go and the Python SDK. The errors name the ID and never show it.
 */
function segment(value: unknown, name: string): string {
  const id = need(value, name);
  if (/[\p{Cc}\p{Cs}]/u.test(id)) throw new TypeError(`${name} holds a character that cannot be sent`);
  let text = id;
  for (let i = 0; i < 4; i++) {
    if (PART_OF_DOTS.test(text)) throw new TypeError(`${name} must not have . or .. as a part of a path`);
    text = text.replace(/%([0-7][0-9A-Fa-f])/g, (_, code: string) => String.fromCharCode(parseInt(code, 16)));
  }
  return encodeURIComponent(id);
}

function pageQuery(page: Page | undefined): string {
  if (page === undefined) return "";
  const from = input(page);
  const query = new URLSearchParams();
  for (const name of ["limit", "offset"]) {
    const value = from[name];
    if (value === undefined) continue;
    if (!Number.isSafeInteger(value)) throw new TypeError(`${name} must be a whole number`);
    query.set(name, String(value));
  }
  return query.size === 0 ? "" : `?${query}`;
}

/** Calls a route with an administrator's token. `ids` go into its path, in order. */
export function manage(
  api: AuthApi,
  [method, path]: Route,
  bearer: string,
  ids: Record<string, unknown>,
  { body, page }: { body?: Record<string, unknown>; page?: Page } = {},
  extra?: CallExtra,
): Promise<unknown> {
  need(bearer, "bearer"); // without one, `request` would send the client secret
  const segments = Object.entries(ids).map(([name, id]) => segment(id, name));
  const filled = path.replace(/\{\w+\}/g, () => segments.shift() as string);
  return api.request(method, filled + pageQuery(page), { body, bearer }, extra);
}

export function newGroup(given: GroupInput): Record<string, unknown> {
  const from = input(given);
  const body: Record<string, unknown> = { name: need(from["name"], "name") };
  putText(body, "description", from["description"], "description");
  return body;
}

export function changedGroup(given: GroupUpdate): Record<string, unknown> {
  const from = input(given);
  const body: Record<string, unknown> = {};
  if (from["name"] !== undefined) body["name"] = need(from["name"], "name");
  putText(body, "description", from["description"], "description");
  return body;
}

export function toGroup(answer: unknown): Group {
  const raw = objectOf(answer, "the group");
  return {
    id: text(raw, "id"),
    tenantId: text(raw, "tenant_id"),
    name: text(raw, "name"),
    description: optionalText(raw, "description") ?? "",
    createdAt: text(raw, "created_at"),
    updatedAt: text(raw, "updated_at"),
    raw,
  };
}

export function toRole(answer: unknown): Role {
  const raw = objectOf(answer, "the role");
  return {
    id: text(raw, "id"),
    tenantId: text(raw, "tenant_id"),
    name: text(raw, "name"),
    description: optionalText(raw, "description") ?? "",
    permissions: texts(raw, "permissions"),
    createdAt: text(raw, "created_at"),
    updatedAt: text(raw, "updated_at"),
    raw,
  };
}

export function toList<T>(answer: unknown, one: (entry: unknown) => T): T[] {
  if (!Array.isArray(answer)) throw invalid("the list");
  return answer.map((entry) => one(entry));
}
