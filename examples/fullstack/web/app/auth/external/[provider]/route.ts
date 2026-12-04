import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { errorCode, redirectTo, safeReturnPath } from "@/lib/http";
import { config } from "@/lib/config";
import { chabi, ChabiError } from "@/lib/chabi";
import { callbackUrl, setSocialCookie } from "@/lib/social";

// "Continue with Google or GitHub" links here (a plain GET link: a form post
// could not redirect to another site under this app's form-action CSP). This
// server asks Chabi, with the client secret, where to send the user, keeps the
// state in a sealed httpOnly cookie, and redirects to the provider. The
// secret never reaches the browser.
export async function GET(request: NextRequest, ctx: { params: Promise<{ provider: string }> }) {
  const { provider } = await ctx.params;
  if (!config().socialProviders.includes(provider)) return redirectTo("/signin", { error: "provider_not_configured" });
  const next = safeReturnPath(request.nextUrl.searchParams.get("next"));
  try {
    const start = await chabi.externalStart(provider, callbackUrl());
    const res = NextResponse.redirect(start.authorization_url, 303);
    setSocialCookie(res, { state: start.state, provider, next });
    return res;
  } catch (err) {
    // Chabi answers 404 to every social route while it has no CHABI_SOCIAL_KEY.
    if (err instanceof ChabiError && err.status === 404) return redirectTo("/signin", { error: "social_login_unavailable" });
    return redirectTo("/signin", { error: errorCode(err) });
  }
}
