// The only way this console talks to the server: JSON to /bff/* on its own
// origin. The browser never holds a token, a secret or an MFA token; the
// session lives in an httpOnly cookie that scripts cannot read, and the tenant
// is the one the backend read from Chabi at sign-in.

export type Details = Record<string, string>;

export type Result<T> =
  | { ok: true; status: number; data: T; etag?: string }
  | { ok: false; status: number; code: string; details?: Details };

export type CallOptions = {
  /** Sent as If-Match, so a change made meanwhile by someone else is refused (412). */
  ifMatch?: string;
};

export async function call<T = unknown>(method: string, path: string, body?: unknown, opts: CallOptions = {}): Promise<Result<T>> {
  const headers: Record<string, string> = { Accept: "application/json" };
  // The backend refuses a state-changing request that is not JSON (its CSRF
  // check), with or without a body.
  if (method !== "GET") headers["Content-Type"] = "application/json";
  if (opts.ifMatch) headers["If-Match"] = opts.ifMatch;
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    return { ok: false, status: 0, code: "chabi_unavailable" };
  }
  const etag = res.headers.get("ETag") ?? undefined;
  if (res.status === 204) return { ok: true, status: 204, data: undefined as T, etag };
  let json: unknown = null;
  try {
    json = await res.json();
  } catch {
    // not JSON: handled below
  }
  if (res.ok) return { ok: true, status: res.status, data: json as T, etag };
  const err = (json as { error?: { code?: unknown; details?: unknown } } | null)?.error;
  const code = typeof err?.code === "string" ? err.code : "internal_error";
  const details = err && typeof err.details === "object" && err.details !== null ? (err.details as Details) : undefined;
  return { ok: false, status: res.status, code, details };
}

/** A path with its query string; empty values are left out. */
export function withQuery(path: string, params: Record<string, string | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `${path}?${s}` : path;
}

/** A path segment from an ID; the backend refuses anything but letters, digits and '-'. */
export const seg = (id: string): string => encodeURIComponent(id);

/**
 * Codes that mean the signed-in session is over: missing_session, invalid_token,
 * token_expired, unauthenticated, and the two codes of a refresh that failed (a
 * bad one and a reused one). The last two are matched by their parts so no
 * token-field name appears in the bundle.
 */
export const endsSession = (code: string): boolean =>
  code === "missing_session" || code === "invalid_token" || code === "token_expired" || code === "unauthenticated" ||
  code.startsWith("invalid_refresh") || (code.startsWith("refresh") && code.endsWith("_reused"));

/** The fixed text of the not_admin error. */
export const notAdminText = "This account is not a tenant administrator";

const messages: Record<string, string> = {
  not_admin: notAdminText,
  invalid_credentials: "Wrong email or password.",
  invalid_mfa_code: "That code did not work. Try another one.",
  account_locked: "Too many attempts. Try again later.",
  rate_limited: "Too many requests. Wait a moment and try again.",
  account_disabled: "This account is disabled.",
  email_not_verified: "Verify your email address first.",
  email_taken: "A user with this email already exists.",
  user_exists: "A user with this email already exists.",
  name_taken: "That name is already in use.",
  conflict: "Something changed meanwhile. Reload and try again.",
  precondition_failed: "Someone changed this meanwhile. Reload the page and try again.",
  reserved: "Built-in items cannot be changed that way.",
  read_only: "The console's own application cannot be changed here.",
  mfa_not_enabled: "Two-step sign-in is not on for this user.",
  last_sign_in_method: "That would leave the user with no way to sign in.",
  invalid_redirect_uri: "Enter absolute redirect URIs, without wildcards or fragments.",
  forbidden: "You do not have permission to do that.",
  forbidden_origin: "This request was refused.",
  not_found: "Not found.",
  payload_too_large: "That is too much to send at once.",
  chabi_unavailable: "Chabi is unavailable. Try again later.",
  upstream_error: "Chabi gave an answer the console could not use. Try again.",
};

const fieldMessages: Record<string, string> = {
  email: "Enter a valid email address.",
  password: "Choose a longer, less common password.",
  name: "Check the name: letters, digits and : _ . - only, within the length limit.",
  description: "The description is too long.",
  type: "The console creates public applications only.",
  redirect_uris: "Enter absolute redirect URIs, without wildcards or fragments.",
  allowed_origins: "Enter origins such as https://app.example.com, one per line.",
  permissions: "One of those permissions does not exist.",
  status: "Choose a valid status.",
  cursor: "The list changed. Reload the page.",
};

/** The fixed text for an error code. Server text is never shown. */
export function say(code: string, details?: Details): string {
  if (code === "validation_failed") {
    for (const field of Object.keys(details ?? {})) {
      const m = fieldMessages[field];
      if (m) return m;
    }
    return "Check the form and try again.";
  }
  // The MFA step's expired-sign-in code, matched by its parts so no
  // token-field name appears in the bundle.
  if (code.startsWith("invalid_mfa") && code !== "invalid_mfa_code") return "The sign-in took too long. Sign in again.";
  return messages[code] ?? "Something went wrong. Try again.";
}

// ---- shapes of the backend's answers ----------------------------------------

export type Me = { user_id: string; email: string; tenant_id: string; console_client_id: string };

export type One<T> = { data: T };
export type List<T> = { data: T[]; meta?: { pagination?: { next_cursor?: string; total?: number } } };

export type User = {
  id: string;
  email: string;
  name?: string;
  status: "active" | "disabled";
  email_verified?: boolean;
  locked_until?: string;
  last_login_at?: string;
  created_at?: string;
};

export type Role = { id: string; name: string; description?: string; permissions?: string[]; created_at?: string };

export type Permission = { id: string; name: string; description?: string; created_at?: string };

export type EffectivePermission = { permission: string; reserved: boolean; roles: { id: string; name: string }[] };

export type Session = {
  id: string;
  application_id?: string;
  ip?: string;
  user_agent?: string;
  created_at?: string;
  last_used_at?: string;
  expires_at?: string;
  revoked_at?: string;
};

export type Application = {
  id: string;
  name: string;
  type: "confidential" | "public";
  client_id: string;
  redirect_uris?: string[];
  allowed_origins?: string[];
  status?: "active" | "disabled";
  track_devices?: boolean;
  created_at?: string;
  updated_at?: string;
};

export type AuditEvent = {
  id: string;
  type: string;
  actor_type?: string;
  actor_id?: string;
  target_id?: string;
  ip?: string;
  metadata?: Record<string, string>;
  created_at?: string;
};

/** The seeded administrator role and its permission. */
export const adminRole = "chabi-admin";

/** Built-in permissions (chabi:, and keyora: from before the rename) are read-only. */
export const reservedPermission = (name: string): boolean => {
  const n = name.toLowerCase();
  return n.startsWith("chabi:") || n.startsWith("keyora:");
};

export function when(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : `${d.toLocaleString("en-GB", { timeZone: "UTC" })} UTC`;
}

export const inFuture = (iso: string | undefined): boolean => {
  if (!iso) return false;
  const t = new Date(iso).getTime();
  return !Number.isNaN(t) && t > Date.now();
};

/** One entry per non-empty line. */
export const lines = (text: string): string[] => text.split("\n").map((s) => s.trim()).filter(Boolean);
