import { cookies } from "next/headers";
import type { NextRequest } from "next/server";
import { errorCode, field, redirectTo } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { clearMfaCookie, mfaCookieName, readMfaCookie } from "@/lib/mfa";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";

// The second step with a code from an authenticator app, or a recovery code.
// The mfa_token comes from the sealed cookie, never from the form.
export async function POST(request: NextRequest) {
  const step = readMfaCookie((await cookies()).get(mfaCookieName())?.value);
  if (!step) return redirectTo("/signin", { error: "mfa_expired" });
  try {
    const tokens = await chabi.loginMFA(step.mfaToken, { mfa_code: field(await request.formData(), "code", 64) });
    const session = sessionFromTokens(tokens);
    const res = redirectTo(step.next);
    res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
    clearMfaCookie(res);
    return res;
  } catch (err) {
    const code = errorCode(err);
    // A wrong code can be tried again with the same token; anything else ends this sign-in.
    if (code === "invalid_mfa_code") return redirectTo("/signin/mfa", { error: code });
    const res = redirectTo("/signin", { error: code });
    clearMfaCookie(res);
    return res;
  }
}
