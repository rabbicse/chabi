import { cookies } from "next/headers";
import { redirectTo } from "@/lib/http";
import { chabi, ChabiError } from "@/lib/chabi";
import { forgetSession } from "@/lib/refresh";
import { sessionCookieName, sessionCookieOptions, unseal } from "@/lib/session";

// Pages send the browser here when Chabi reports the session gone. It is a
// GET, so another site could link to it; it therefore clears the cookie only
// after asking Chabi itself, and a live session is left alone. That keeps it
// from becoming a way to sign someone out against their will.
export async function GET() {
  const name = sessionCookieName();
  const session = unseal((await cookies()).get(name)?.value);
  if (session) {
    try {
      await chabi.me(session.accessToken);
      return redirectTo("/dashboard"); // still valid
    } catch (err) {
      if (!(err instanceof ChabiError) || err.status !== 401) return redirectTo("/dashboard");
    }
    forgetSession(session.sessionId);
  }
  const res = redirectTo("/signin", { error: "session_expired" });
  res.cookies.set(name, "", sessionCookieOptions(0));
  return res;
}
