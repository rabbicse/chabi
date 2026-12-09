import "server-only";
import { headers as requestHeaders } from "next/headers";
import { config } from "./config";
import type { TokenResponse } from "./session";

// The only module that talks to Chabi. It runs on the Next.js server, where
// the client secret lives; the browser never sees the secret or a token.

export class ChabiError extends Error {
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
 * Chabi records each session's IP address and user agent, and rate-limits
 * sign-in per IP. Called from this server, it would see this server for every
 * user, so the browser's user agent is passed on, and the client address as a
 * single X-Forwarded-For value: the right-most entry this server received,
 * which is the hop Next.js (or the proxy in front of it) saw. Chabi uses it
 * only with CHABI_TRUST_PROXY_HEADERS=true, which is safe only when clients
 * cannot reach Chabi directly; otherwise they could choose their own IP.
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
    return {}; // outside a request scope (proxy.ts): Chabi sees this server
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
    res = await fetch(c.chabiUrl + path, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    throw new ChabiError(503, "unavailable", "Chabi is unreachable");
  }
  if (res.status === 204) return undefined as T;
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = json?.error ?? {};
    throw new ChabiError(res.status, e.code ?? "unknown", e.message ?? res.statusText, e.details ?? {});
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

export type ChabiSession = {
  id: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_used_at: string;
  expires_at: string;
};

export type MFAStatus = { enabled: boolean; recovery_codes_left: number; webauthn_credentials: number };
export type SecurityKey = { id: string; name: string; created_at: string; last_used_at?: string; backed_up: boolean };

export type Passkey = { id: string; name: string; created_at: string; last_used_at?: string; backed_up: boolean };

/** Options for navigator.credentials.get or .create, in the JSON form the browser parses. Not secret. */
export type PublicKeyOptions = Record<string, unknown>;

/**
 * Chabi answers not_found on an OPAQUE route while it has no OPAQUE key (a
 * route that does not exist answers route_not_found), so that code means
 * "not available here", whichever of the four routes was called.
 */
async function opaque<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (err instanceof ChabiError && err.code === "not_found") {
      throw new ChabiError(err.status, "opaque_unavailable", "OPAQUE sign-in is not available on this Chabi");
    }
    throw err;
  }
}

export const chabi = {
  register: (email: string, password: string, name: string) =>
    call<unknown>("POST", "/api/v1/auth/register", { asClient: true, body: { email, password, name } }),
  login: (email: string, password: string) =>
    call<TokenResponse>("POST", "/api/v1/auth/login", { asClient: true, body: { email, password } }),
  refresh: (refreshToken: string) =>
    call<TokenResponse>("POST", "/api/v1/auth/refresh", { asClient: true, body: { refresh_token: refreshToken } }),
  logout: (refreshToken: string) =>
    call<void>("POST", "/api/v1/auth/logout", { asClient: true, body: { refresh_token: refreshToken } }),
  me: (accessToken: string) => call<Profile>("GET", "/api/v1/users/me", { bearer: accessToken }),
  sessions: (accessToken: string) => call<ChabiSession[]>("GET", "/api/v1/users/me/sessions", { bearer: accessToken }),
  revokeSession: (accessToken: string, id: string) =>
    call<void>("DELETE", `/api/v1/users/me/sessions/${encodeURIComponent(id)}`, { bearer: accessToken }),
  // Sign in with Google or GitHub (new, not independently reviewed). The client
  // secret goes only from this server to Chabi; the browser is sent to the
  // provider, and the code it brings back is exchanged here.
  externalStart: (provider: string, redirectUri: string) =>
    call<{ authorization_url: string; state: string; expires_in: number }>(
      "POST",
      `/api/v1/auth/external/${encodeURIComponent(provider)}/start`,
      { asClient: true, body: { redirect_uri: redirectUri } },
    ),
  externalFinish: (provider: string, state: string, code: string) =>
    call<TokenResponse>("POST", `/api/v1/auth/external/${encodeURIComponent(provider)}/finish`, {
      asClient: true,
      body: { state, code },
    }),
  // OPAQUE sign-up and sign-in (experimental, not independently reviewed). The
  // browser sends only protocol messages; this server adds the client secret.
  opaqueLoginStart: (email: string, ke1: string) =>
    opaque(() =>
      call<{ login_id: string; ke2: string; expires_in: number }>("POST", "/api/v1/auth/opaque/login/start", {
        asClient: true,
        body: { email, ke1 },
      }),
    ),
  opaqueLoginFinish: (loginId: string, ke3: string) =>
    opaque(() =>
      call<TokenResponse>("POST", "/api/v1/auth/opaque/login/finish", { asClient: true, body: { login_id: loginId, ke3 } }),
    ),
  opaqueRegisterStart: (email: string, name: string, registrationRequest: string) =>
    opaque(() =>
      call<{ registration_id: string; registration_response: string; expires_in: number }>(
        "POST",
        "/api/v1/auth/opaque/register/start",
        { asClient: true, body: { email, name, registration_request: registrationRequest } },
      ),
    ),
  opaqueRegisterFinish: (registrationId: string, record: string) =>
    opaque(() =>
      call<unknown>("POST", "/api/v1/auth/opaque/register/finish", {
        asClient: true,
        body: { registration_id: registrationId, record },
      }),
    ),
  // Second step of sign-in. The mfa_token stays on this server (sealed in a cookie).
  loginMFA: (mfaToken: string, step: { mfa_code: string } | { webauthn_challenge_id: string; webauthn_credential: unknown }) =>
    call<TokenResponse>("POST", "/api/v1/auth/login/mfa", { asClient: true, body: { mfa_token: mfaToken, ...step } }),
  beginKeyLogin: (mfaToken: string) =>
    call<{ challenge_id: string; public_key: PublicKeyOptions }>("POST", "/api/v1/auth/login/mfa/webauthn", {
      asClient: true,
      body: { mfa_token: mfaToken },
    }),
  // Sign in with a passkey (new, not independently reviewed). The client
  // secret goes only from this server to Chabi; the browser sees the options
  // for navigator.credentials.get and sends back its answer.
  beginPasskeyLogin: () =>
    call<{ challenge_id: string; public_key: PublicKeyOptions; expires_in: number }>("POST", "/api/v1/auth/passkey/start", {
      asClient: true,
      body: {},
    }),
  finishPasskeyLogin: (challengeId: string, credential: unknown) =>
    call<TokenResponse>("POST", "/api/v1/auth/passkey/finish", {
      asClient: true,
      body: { challenge_id: challengeId, credential },
    }),
  // Managing the signed-in user's passkeys.
  passkeys: (accessToken: string) => call<Passkey[]>("GET", "/api/v1/users/me/passkeys", { bearer: accessToken }),
  beginPasskey: (accessToken: string, password: string, code: string) =>
    call<{ registration_id: string; public_key: PublicKeyOptions }>("POST", "/api/v1/users/me/passkeys", {
      bearer: accessToken,
      body: { password, mfa_code: code },
    }),
  confirmPasskey: (accessToken: string, registrationId: string, name: string, credential: unknown) =>
    call<Passkey>("POST", "/api/v1/users/me/passkeys/confirm", {
      bearer: accessToken,
      body: { registration_id: registrationId, name, credential },
    }),
  removePasskey: (accessToken: string, id: string, password: string) =>
    call<void>("POST", `/api/v1/users/me/passkeys/${encodeURIComponent(id)}/remove`, { bearer: accessToken, body: { password } }),
  // Managing the signed-in user's second factors.
  mfaStatus: (accessToken: string) => call<MFAStatus>("GET", "/api/v1/users/me/mfa", { bearer: accessToken }),
  beginTOTP: (accessToken: string, password: string) =>
    call<{ secret: string; otpauth_uri: string }>("POST", "/api/v1/users/me/mfa/totp", { bearer: accessToken, body: { password } }),
  confirmTOTP: (accessToken: string, code: string) =>
    call<{ recovery_codes: string[] }>("POST", "/api/v1/users/me/mfa/totp/confirm", { bearer: accessToken, body: { mfa_code: code } }),
  keys: (accessToken: string) => call<SecurityKey[]>("GET", "/api/v1/users/me/mfa/webauthn", { bearer: accessToken }),
  beginKey: (accessToken: string, password: string, code: string) =>
    call<{ registration_id: string; public_key: PublicKeyOptions }>("POST", "/api/v1/users/me/mfa/webauthn", {
      bearer: accessToken,
      body: { password, mfa_code: code },
    }),
  confirmKey: (accessToken: string, registrationId: string, name: string, credential: unknown) =>
    call<SecurityKey>("POST", "/api/v1/users/me/mfa/webauthn/confirm", {
      bearer: accessToken,
      body: { registration_id: registrationId, name, credential },
    }),
  removeKey: (accessToken: string, id: string, password: string) =>
    call<void>("POST", `/api/v1/users/me/mfa/webauthn/${encodeURIComponent(id)}/remove`, { bearer: accessToken, body: { password } }),
};
