import "server-only";
import { headers as requestHeaders } from "next/headers";
import { config } from "./config";
import type { TokenResponse } from "./session";

// The only module that talks to Keyora. It runs on the Next.js server, where
// the client secret lives; the browser never sees the secret or a token.

export class KeyoraError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: Record<string, string> = {},
  ) {
    super(message);
  }
}

type Options = { body?: unknown; bearer?: string; asClient?: boolean };

/**
 * Keyora records each session's IP address and user agent, and rate-limits
 * sign-in per IP. Called from this server, it would see this server for every
 * user, so the browser's user agent is passed on, and the client address as a
 * single X-Forwarded-For value: the right-most entry this server received,
 * which is the hop Next.js (or the proxy in front of it) saw. Keyora uses it
 * only with KEYORA_TRUST_PROXY_HEADERS=true, which is safe only when clients
 * cannot reach Keyora directly; otherwise they could choose their own IP.
 */
async function forwardedClient(): Promise<Record<string, string>> {
  try {
    const h = await requestHeaders();
    const out: Record<string, string> = {};
    const ua = h.get("user-agent");
    if (ua) out["User-Agent"] = ua.slice(0, 512);
    const ip = h.get("x-forwarded-for")?.split(",").at(-1)?.trim();
    if (ip) out["X-Forwarded-For"] = ip;
    return out;
  } catch {
    return {}; // outside a request scope (proxy.ts): Keyora sees this server
  }
}

async function call<T>(method: string, path: string, opts: Options = {}): Promise<T> {
  const c = config();
  const headers: Record<string, string> = { ...(await forwardedClient()), Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (opts.bearer) headers.Authorization = `Bearer ${opts.bearer}`;
  if (opts.asClient) {
    headers.Authorization = "Basic " + Buffer.from(`${c.clientId}:${c.clientSecret}`).toString("base64");
  }
  let res: Response;
  try {
    res = await fetch(c.keyoraUrl + path, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    throw new KeyoraError(503, "unavailable", "Keyora is unreachable");
  }
  if (res.status === 204) return undefined as T;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = json?.error ?? {};
    throw new KeyoraError(res.status, e.code ?? "unknown", e.message ?? res.statusText, e.details ?? {});
  }
  return json.data as T;
}

export type Profile = {
  id: string;
  email: string;
  name: string;
  email_verified: boolean;
  created_at: string;
  last_login_at?: string;
  roles: string[];
  permissions: string[];
};

export type KeyoraSession = {
  id: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_used_at: string;
  expires_at: string;
};

export const keyora = {
  register: (email: string, password: string, name: string) =>
    call<unknown>("POST", "/api/v1/auth/register", { asClient: true, body: { email, password, name } }),
  login: (email: string, password: string) =>
    call<TokenResponse>("POST", "/api/v1/auth/login", { asClient: true, body: { email, password } }),
  refresh: (refreshToken: string) =>
    call<TokenResponse>("POST", "/api/v1/auth/refresh", { asClient: true, body: { refresh_token: refreshToken } }),
  logout: (refreshToken: string) =>
    call<void>("POST", "/api/v1/auth/logout", { asClient: true, body: { refresh_token: refreshToken } }),
  me: (accessToken: string) => call<Profile>("GET", "/api/v1/users/me", { bearer: accessToken }),
  sessions: (accessToken: string) => call<KeyoraSession[]>("GET", "/api/v1/users/me/sessions", { bearer: accessToken }),
  revokeSession: (accessToken: string, id: string) =>
    call<void>("DELETE", `/api/v1/users/me/sessions/${encodeURIComponent(id)}`, { bearer: accessToken }),
};
