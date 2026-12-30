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
import { hasDots } from "./http.js";
import type { Group, GroupInput, GroupUpdate, Page, Role } from "./types.js";

/**
 * An ID as one segment of a path. Any text can be one but these, which a server on the way
 * could read as another path, or which no ID has:
 *
 * - an empty one, one with a control character, and one with half of a surrogate pair;
 * - one with a "." or ".." as a part (see hasDots), as it is or decoded up to three times.
 *
 * The rule is the same in the Go and the Python SDK. The errors name the ID and never show it.
 */
function segment(value: unknown, name: string): string {
  const id = need(value, name);
  if (/[\p{Cc}\p{Cs}]/u.test(id)) throw new TypeError(`${name} holds a character that cannot be sent`);
  if (hasDots(id, 3)) throw new TypeError(`${name} must not have . or .. as a part of a path`);
  return encodeURIComponent(id);
}

/** The query of a list. `filters` are the members of the page that this list takes as a text; an empty one filters nothing. */
function pageQuery(page: Page | undefined, filters: readonly string[] = []): string {
  if (page === undefined) return "";
  const from = input(page);
  const query = new URLSearchParams();
  for (const name of ["limit", "offset"]) {
    const value = from[name];
    if (value === undefined) continue;
    if (!Number.isSafeInteger(value)) throw new TypeError(`${name} must be a whole number`);
    query.set(name, String(value));
  }
  for (const name of filters) {
    const value = from[name];
    if (value !== undefined && value !== "") query.set(name, need(value, name));
  }
  return query.size === 0 ? "" : `?${query}`;
}

/** Calls a route with an administrator's token. `ids` go into its path, in order. */
export function manage(
  api: AuthApi,
  [method, path]: Route,
  bearer: string,
  ids: Record<string, unknown>,
  { body, page, filters }: { body?: Record<string, unknown>; page?: Page; filters?: readonly string[] } = {},
  extra?: CallExtra,
): Promise<unknown> {
  need(bearer, "bearer"); // without one, `request` would send the client secret
  const segments = Object.entries(ids).map(([name, id]) => segment(id, name));
  const filled = path.replace(/\{\w+\}/g, () => segments.shift() as string);
  return api.request(method, filled + pageQuery(page, filters), { body, bearer }, extra);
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
