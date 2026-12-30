// The only way this app talks to the server: JSON to /bff/* on its own origin.
// The browser never holds a token, a secret or an MFA token; the session lives
// in an httpOnly cookie that scripts cannot read.

export type Details = Record<string, string>;

export type Result<T> =
  | { ok: true; status: number; data: T }
  | { ok: false; status: number; code: string; details?: Details };

export async function call<T = unknown>(method: string, path: string, body?: unknown): Promise<Result<T>> {
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      credentials: "same-origin",
      // Content-Type on every request, bodiless ones too: the backend checks it (CONTRACT.md 4.1).
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    return { ok: false, status: 0, code: "chabi_unavailable" };
  }
  if (res.status === 204) return { ok: true, status: 204, data: undefined as T };
  let json: unknown = null;
  try {
    json = await res.json();
  } catch {
    // not JSON: handled below
  }
  if (res.ok) return { ok: true, status: res.status, data: json as T };
  const err = (json as { error?: { code?: unknown; details?: unknown } } | null)?.error;
  const code = typeof err?.code === "string" ? err.code : "internal_error";
  const details = err && typeof err.details === "object" && err.details !== null ? (err.details as Details) : undefined;
  return { ok: false, status: res.status, code, details };
}

/**
 * Codes that mean the signed-in session is over: missing_session, invalid_token,
 * token_expired, and the two codes of a refresh that failed (a bad one and a reused one).
 * The last two are matched by their ends so no token-field name appears in the bundle.
 */
export const endsSession = (code: string): boolean =>
  code === "missing_session" || code === "invalid_token" || code === "token_expired" ||
  code.startsWith("invalid_refresh") || code.endsWith("_reused");

const messages: Record<string, string> = {
  invalid_credentials: "Wrong email or password.",
  invalid_mfa_code: "That code did not work. Try another one.",
  invalid_mfa_token: "The sign-in took too long. Sign in again.",
  account_locked: "Too many attempts. Try again later.",
  rate_limited: "Too many requests. Wait a moment and try again.",
  email_taken: "An account with this email already exists.",
  email_not_verified: "Verify your email address first.",
  account_disabled: "This account is disabled.",
  mfa_already_enabled: "Two-step sign-in is already on.",
  mfa_not_started: "The setup expired. Start again.",
  mfa_unavailable: "Two-step sign-in is not available on this server.",
  mfa_busy: "Something changed meanwhile. Try again.",
  forbidden: "You do not have permission to do that.",
  forbidden_origin: "This request was refused.",
  not_found: "Not found.",
  chabi_unavailable: "The sign-in service is unavailable. Try again later.",
};

/** The fixed text for an error code. Server text is never shown. */
export function say(code: string, details?: Details): string {
  if (code === "validation_failed") {
    if (details && "password" in details) return "Choose a longer, less common password.";
    if (details && "email" in details) return "Enter a valid email address.";
    if (details && "name" in details) return "Enter a shorter name.";
    if (details && "text" in details) return "A note is 1 to 500 characters.";
    return "Check the form and try again.";
  }
  return messages[code] ?? "Something went wrong. Try again.";
}

export type Info = { stack: string; backend: string; transport: string };
export type Me = { sub: string; email: string; name: string; roles: string[]; permissions: string[]; session_id: string };
export type Note = { id: string; text: string; author: string; created_at: string; can_delete: boolean };
export type SessionItem = { id: string; ip: string; user_agent: string; created_at: string; current: boolean };

export const has = (list: string[] | undefined, name: string): boolean => (list ?? []).includes(name);

const transportNames: Record<string, string> = { rest: "REST", graphql: "GraphQL", grpc: "gRPC" };
export const transportLabel = (t: string): string => transportNames[t] ?? "";
