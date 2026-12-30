import { ChabiOpaqueError } from "./errors.js";
import { isCode, repeatsValue, valuesIn } from "./fields.js";
import type { UserFieldValues } from "./fields.js";

export type Operation =
  | "login/start"
  | "login/finish"
  | "register/start"
  | "register/finish"
  | "reset/start"
  | "reset/finish"
  | "invitation/start"
  | "invitation/finish"
  | "me/start"
  | "me/finish";

/** What a transport sends as JSON. Only `fields`, in `register/start` and `invitation/start`, is not a string. */
export type TransportBody = Readonly<Record<string, string | UserFieldValues>>;

export type Transport = (
  op: Operation,
  body: TransportBody,
  accessToken?: string,
) => Promise<Record<string, unknown>>;

export const CHABI_PATHS: Readonly<Record<Operation, string>> = Object.freeze({
  "login/start": "/api/v1/auth/opaque/login/start",
  "login/finish": "/api/v1/auth/opaque/login/finish",
  "register/start": "/api/v1/auth/opaque/register/start",
  "register/finish": "/api/v1/auth/opaque/register/finish",
  "reset/start": "/api/v1/auth/opaque/reset/start",
  "reset/finish": "/api/v1/auth/opaque/reset/finish",
  "invitation/start": "/api/v1/auth/opaque/invitation/start",
  "invitation/finish": "/api/v1/auth/opaque/invitation/finish",
  "me/start": "/api/v1/users/me/opaque/start",
  "me/finish": "/api/v1/users/me/opaque/finish",
});

export interface FetchTransportOptions {
  baseUrl: string;
  clientId?: string;
  fetch?: typeof globalThis.fetch;
  headers?: Record<string, string>;
}

const WITH_CLIENT_ID: ReadonlySet<Operation> = new Set<Operation>([
  "login/start",
  "login/finish",
  "register/start",
  "register/finish",
  "reset/start",
  "invitation/start",
  "invitation/finish",
]);

/**
 * A transport that talks to Chabi directly. It sends a client id only: a
 * client secret belongs on a server, so a confidential application writes its
 * own transport to its own server, which adds the secret.
 */
export function fetchTransport(options: FetchTransportOptions): Transport {
  if (Object.hasOwn(options, "clientSecret") || Object.hasOwn(options, "client_secret")) {
    throw new TypeError(
      "fetchTransport does not take a client secret: client secrets belong on a server, never in code that runs on a user's device.",
    );
  }
  if (Object.keys(options.headers ?? {}).some((name) => name.toLowerCase() === "authorization")) {
    throw new TypeError(
      "fetchTransport does not take an Authorization header: client secrets belong on a server, never in code that runs on a user's device.",
    );
  }
  const base = options.baseUrl.replace(/\/+$/, "");
  const doFetch = options.fetch ?? globalThis.fetch;
  const clientId = options.clientId;

  return async (op, body, accessToken) => {
    const payload: Record<string, TransportBody[string]> = { ...body };
    if (WITH_CLIENT_ID.has(op) && clientId !== undefined) {
      payload.client_id = clientId;
    }
    const headers: Record<string, string> = {
      ...options.headers,
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (accessToken !== undefined) {
      headers.Authorization = `Bearer ${accessToken}`;
    }

    let res: Response;
    try {
      res = await doFetch(base + CHABI_PATHS[op], { method: "POST", headers, body: JSON.stringify(payload) });
    } catch {
      throw new ChabiOpaqueError(0, "unavailable", "The Chabi server could not be reached.");
    }
    if (res.status === 204) {
      return {};
    }
    let json: unknown;
    try {
      json = await res.json();
    } catch {
      throw new ChabiOpaqueError(res.status, "unexpected", "The Chabi server sent an answer that is not JSON.");
    }
    const obj = (typeof json === "object" && json !== null ? json : {}) as {
      data?: Record<string, unknown>;
      error?: { code?: string; message?: string; details?: Record<string, string> };
    };
    if (obj.error !== undefined && obj.error !== null) {
      const code = obj.error.code ?? "unexpected";
      const message = obj.error.message ?? "The Chabi server reported an error.";
      // What answered may be a proxy that repeats the request: no error shows a value of a user field, or the token of an invitation.
      const values = valuesIn(body, op.startsWith("invitation/") ? ["FIELDS", "TOKEN"] : undefined);
      throw new ChabiOpaqueError(
        res.status,
        isCode(String(code), values) ? code : "unexpected",
        repeatsValue(String(message), values) ? "The message of this error repeats a value of the request and is not shown." : message,
        obj.error.details ?? {},
      );
    }
    if (!res.ok || obj.data === undefined) {
      throw new ChabiOpaqueError(res.status, "unexpected", "The Chabi server sent an unexpected answer.");
    }
    if (typeof obj.data !== "object" || obj.data === null || Array.isArray(obj.data)) {
      throw new ChabiOpaqueError(502, "invalid_response", "The Chabi server sent a malformed answer.");
    }
    return obj.data;
  };
}
