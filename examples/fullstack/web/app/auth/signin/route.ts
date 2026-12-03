import type { NextRequest } from "next/server";
import { errorCode, field, redirectTo, safeReturnPath } from "@/lib/http";
import { chabi, ChabiError } from "@/lib/chabi";
import { setMfaCookie } from "@/lib/mfa";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";

// The sign-in form posts here. The password goes from this server to Chabi
// with the client secret; the tokens come back here and are sealed into the
// session cookie. The browser receives only that cookie. A user with two-step
// sign-in gets a short-lived sealed cookie instead, and the second step.
export async function POST(request: NextRequest) {
  const form = await request.formData();
  const next = safeReturnPath(form.get("next"));
  try {
    const tokens = await chabi.login(field(form, "email", 254), field(form, "password", 256));
    const session = sessionFromTokens(tokens);
    const res = redirectTo(next);
    res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
    return res;
  } catch (err) {
    // The password was right, but the user has two-step sign-in: keep the
    // mfa_token in a sealed cookie and ask for the second step.
    if (err instanceof ChabiError && err.code === "mfa_required" && err.details.mfa_token) {
      const res = redirectTo("/signin/mfa");
      setMfaCookie(res, { mfaToken: err.details.mfa_token, webauthn: err.details.webauthn === "true", next });
      return res;
    }
    return redirectTo("/signin", { error: errorCode(err), next: next === "/dashboard" ? undefined : next });
  }
}
