import type { NextRequest } from "next/server";
import { errorCode, field, redirectTo, safeReturnPath } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { secondStep, signedIn } from "@/lib/signin";

// The sign-in form posts here. The password goes from this server to Chabi
// with the client secret; the tokens come back here and are sealed into the
// session cookie. The browser receives only that cookie. A user with two-step
// sign-in gets a short-lived sealed cookie instead, and the second step.
export async function POST(request: NextRequest) {
  const form = await request.formData();
  const next = safeReturnPath(form.get("next"));
  try {
    const tokens = await chabi.login(field(form, "email", 254), field(form, "password", 256));
    return signedIn(redirectTo(next), tokens);
  } catch (err) {
    const res = redirectTo("/signin/mfa");
    if (secondStep(res, err, next)) return res;
    return redirectTo("/signin", { error: errorCode(err), next: next === "/dashboard" ? undefined : next });
  }
}
