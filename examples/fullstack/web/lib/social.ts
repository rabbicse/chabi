import "server-only";
import { timingSafeEqual } from "node:crypto";
import type { NextResponse } from "next/server";
import { config } from "./config";
import { sealValue, unsealValue } from "./session";

// Between the click on "Continue with Google" and the provider's redirect
// back, the browser holds one cookie: the state Chabi issued, the provider and
// where to go afterwards, sealed like the session cookie under its own
// context. It is httpOnly, SameSite=Lax (the callback is a top-level GET from
// the provider, so Strict would drop it) and lasts 10 minutes, like the state.

export type SocialStart = { state: string; provider: string; next: string };

const MAX_AGE = 10 * 60;

export function socialCookieName(): string {
  return config().secureCookies ? "__Host-chabi-social" : "chabi-social";
}

function options(maxAge: number) {
  return { httpOnly: true, secure: config().secureCookies, sameSite: "lax" as const, path: "/", maxAge };
}

export function setSocialCookie(res: NextResponse, start: SocialStart): void {
  res.cookies.set(socialCookieName(), sealValue(start, socialCookieName()), options(MAX_AGE));
}

export function clearSocialCookie(res: NextResponse): void {
  res.cookies.set(socialCookieName(), "", options(0));
}

export function readSocialCookie(value: string | undefined): SocialStart | null {
  const s = unsealValue(value, socialCookieName()) as Partial<SocialStart> | null;
  return s && typeof s.state === "string" && typeof s.provider === "string" && typeof s.next === "string"
    ? { state: s.state, provider: s.provider, next: s.next }
    : null;
}

/** Equal strings, compared in constant time. */
export function sameState(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length > 0 && x.length === y.length && timingSafeEqual(x, y);
}

/** Where the provider sends the browser back to; registered with the application by configure.sh. */
export function callbackUrl(): string {
  return new URL("/auth/callback", config().appOrigin).toString();
}
