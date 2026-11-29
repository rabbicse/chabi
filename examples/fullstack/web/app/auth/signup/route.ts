import type { NextRequest } from "next/server";
import { errorCode, field, redirectTo } from "@/lib/http";
import { keyora, KeyoraError } from "@/lib/keyora";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";

export async function POST(request: NextRequest) {
  const form = await request.formData();
  const email = field(form, "email", 254);
  const password = field(form, "password", 256);
  try {
    await keyora.register(email, password, field(form, "name", 200));
  } catch (err) {
    return redirectTo("/signup", { error: errorCode(err) });
  }
  try {
    const session = sessionFromTokens(await keyora.login(email, password));
    const res = redirectTo("/dashboard");
    res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
    return res;
  } catch (err) {
    // When Keyora requires email verification, registering an address that
    // already has an account succeeds without creating anything, so the
    // sign-in above fails. Reporting "wrong password" here would reveal that
    // the address is taken; every such case gets the same answer instead.
    if (err instanceof KeyoraError && (err.code === "email_not_verified" || err.code === "invalid_credentials")) {
      return redirectTo("/signin", { notice: "check_email" });
    }
    return redirectTo("/signin", { error: errorCode(err) });
  }
}
