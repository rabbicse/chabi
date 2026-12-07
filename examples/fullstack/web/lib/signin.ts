import "server-only";
import type { NextResponse } from "next/server";
import { ChabiError } from "./chabi";
import { setMfaCookie } from "./mfa";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens, type TokenResponse } from "./session";

// What happens to the answer of a sign-in, shared by the password route and the
// OPAQUE finish route, so both end the same way: the tokens are sealed into the
// session cookie, or a user with two-step sign-in gets the second step.

/** Seals the tokens into the session cookie on `res` and returns it. */
export function signedIn(res: NextResponse, tokens: TokenResponse): NextResponse {
  const session = sessionFromTokens(tokens);
  res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
  return res;
}

/**
 * The password (or OPAQUE proof) was right, but the user has two-step
 * sign-in: keep the mfa_token in a sealed cookie on `res`. Returns false, and
 * touches nothing, when `err` is anything else.
 */
export function secondStep(res: NextResponse, err: unknown, next: string): boolean {
  if (err instanceof ChabiError && err.code === "mfa_required" && err.details.mfa_token) {
    setMfaCookie(res, { mfaToken: err.details.mfa_token, webauthn: err.details.webauthn === "true", next });
    return true;
  }
  return false;
}
