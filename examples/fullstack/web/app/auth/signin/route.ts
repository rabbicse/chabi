import type { NextRequest } from "next/server";
import { errorCode, field, redirectTo, safeReturnPath } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";

// The sign-in form posts here. The password goes from this server to Chabi
// with the client secret; the tokens come back here and are sealed into the
// session cookie. The browser receives only that cookie.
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
    return redirectTo("/signin", { error: errorCode(err), next: next === "/dashboard" ? undefined : next });
  }
}
