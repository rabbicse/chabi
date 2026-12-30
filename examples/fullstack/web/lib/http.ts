import "server-only";
import { NextResponse } from "next/server";
import { config } from "./config";
import { ChabiError } from "./chabi";

/**
 * A 303 redirect to a path on this site. The target is built on APP_ORIGIN,
 * never on the request's Host header, which the client controls.
 */
export function redirectTo(path: string, params: Record<string, string | undefined> = {}): NextResponse {
  const url = new URL(path, config().appOrigin);
  for (const [k, v] of Object.entries(params)) if (v) url.searchParams.set(k, v);
  return NextResponse.redirect(url, 303);
}

/**
 * Accepts a post-sign-in destination only if it is a path on this site.
 * "//evil.example" and "/\evil.example" are protocol-relative URLs to another
 * host in browsers, so they are refused along with absolute URLs.
 */
export function safeReturnPath(value: unknown, fallback = "/dashboard"): string {
  if (typeof value !== "string" || !/^\/(?![/\\])/.test(value) || /[\u0000-\u001f]/.test(value)) return fallback;
  return value;
}

export function field(form: FormData, name: string, maxLength: number): string {
  const v = form.get(name);
  return typeof v === "string" ? v.slice(0, maxLength) : "";
}

/**
 * Maps a Chabi error to one of the fixed message codes the pages know. Only
 * these codes ever reach a URL, so no server text is reflected into a page.
 */
export function errorCode(err: unknown): string {
  if (!(err instanceof ChabiError)) return "unexpected";
  if (err.code === "validation_failed") {
    if ("password" in err.details) return "weak_password";
    if ("email" in err.details) return "invalid_email";
    if ("name" in err.details) return "invalid_name";
  }
  if (err.code === "invalid_mfa_token") return "mfa_expired";
  const known = [
    "invalid_credentials", "account_locked", "account_disabled", "email_not_verified", "email_taken", "rate_limited", "unavailable",
    "invalid_mfa_code", "invalid_webauthn_credential", "mfa_unavailable", "mfa_busy", "webauthn_not_available",
    "webauthn_not_configured", "webauthn_credential_exists", "too_many_webauthn_credentials", "invalid_webauthn_registration",
    "invalid_external_state", "external_sign_in_failed", "external_account_not_linked", "external_email_unverified",
    "sign_up_closed",
    "provider_not_configured", "social_login_unavailable", "opaque_unavailable",
    "invalid_passkey", "invalid_passkey_registration", "too_many_passkeys", "passkey_exists", "passkey_not_discoverable",
  ];
  return known.includes(err.code) ? err.code : "unexpected";
}

/**
 * The answer of a route that the page's script calls with fetch: a fixed
 * message code and a status, never Chabi's own text.
 */
export function jsonError(err: unknown): NextResponse {
  const status = err instanceof ChabiError && err.status >= 400 && err.status < 500 ? err.status : 502;
  return NextResponse.json({ error: errorCode(err) }, { status });
}

/** The JSON object a script posted, or an empty one. */
export async function jsonBody(request: Request): Promise<Record<string, unknown>> {
  const body: unknown = await request.json().catch(() => null);
  return body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
}

export function text(body: Record<string, unknown>, name: string, maxLength: number): string {
  const v = body[name];
  return typeof v === "string" ? v.slice(0, maxLength) : "";
}
