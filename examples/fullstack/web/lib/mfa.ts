import "server-only";
import type { NextResponse } from "next/server";
import { config } from "./config";
import { sealValue, unsealValue } from "./session";

// Between the password and the second step, the browser holds one cookie:
// Chabi's mfa_token, sealed like the session cookie but under its own context,
// so it cannot be used as a session. It lasts 5 minutes, like the token, is
// httpOnly (page scripts never see the mfa_token) and goes to this site only.

export type MfaStep = {
  mfaToken: string;
  /** Chabi said the user has a security key for this application. */
  webauthn: boolean;
  /** Where to go after sign-in. */
  next: string;
};

const MAX_AGE = 5 * 60;

export function mfaCookieName(): string {
  return config().secureCookies ? "__Host-chabi-mfa" : "chabi-mfa";
}

function options(maxAge: number) {
  return { httpOnly: true, secure: config().secureCookies, sameSite: "lax" as const, path: "/", maxAge };
}

export function setMfaCookie(res: NextResponse, step: MfaStep): void {
  res.cookies.set(mfaCookieName(), sealValue(step, mfaCookieName()), options(MAX_AGE));
}

export function clearMfaCookie(res: NextResponse): void {
  res.cookies.set(mfaCookieName(), "", options(0));
}

export function readMfaCookie(value: string | undefined): MfaStep | null {
  const s = unsealValue(value, mfaCookieName()) as Partial<MfaStep> | null;
  return s && typeof s.mfaToken === "string" && typeof s.next === "string" ? { mfaToken: s.mfaToken, webauthn: s.webauthn === true, next: s.next } : null;
}
