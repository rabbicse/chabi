import { cookies } from "next/headers";
import { redirectTo } from "@/lib/http";
import { keyora } from "@/lib/keyora";
import { forgetSession } from "@/lib/refresh";
import { sessionCookieName, sessionCookieOptions, unseal } from "@/lib/session";

// Sign-out is a POST from a form (never a GET link, which another site could
// trigger with an <img>). Keyora revokes the session, so the refresh token is
// dead even if a copy of the cookie survives somewhere.
export async function POST() {
  const name = sessionCookieName();
  const session = unseal((await cookies()).get(name)?.value);
  if (session) {
    forgetSession(session.sessionId);
    await keyora.logout(session.refreshToken).catch(() => undefined);
  }
  const res = redirectTo("/signin", { notice: "signed_out" });
  res.cookies.set(name, "", sessionCookieOptions(0));
  return res;
}
