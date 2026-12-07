import { NextResponse } from "next/server";
import { chabi } from "@/lib/chabi";
import { safeReturnPath } from "@/lib/http";
import { opaqueRoute } from "@/lib/opaque-route";
import { secondStep, signedIn } from "@/lib/signin";

// Last OPAQUE sign-in message. The tokens are sealed into the session cookie
// here, exactly as for the password form; the browser gets only where to go.
export const POST = opaqueRoute({ login_id: 4096, ke3: 4096, next: 2048 }, async (b) => {
  const next = safeReturnPath(b.next);
  try {
    return signedIn(NextResponse.json({ redirect: next }), await chabi.opaqueLoginFinish(b.login_id, b.ke3));
  } catch (err) {
    const res = NextResponse.json({ redirect: "/signin/mfa" });
    if (secondStep(res, err, next)) return res;
    throw err;
  }
});
