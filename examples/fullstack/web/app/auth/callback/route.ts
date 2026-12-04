import type { NextRequest, NextResponse } from "next/server";
import { config } from "@/lib/config";
import { errorCode, redirectTo } from "@/lib/http";
import { chabi, ChabiError } from "@/lib/chabi";
import { setMfaCookie } from "@/lib/mfa";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";
import { clearSocialCookie, readSocialCookie, sameState, socialCookieName } from "@/lib/social";

// The provider sends the browser back here with ?code and ?state. The state
// must equal the one in the sealed cookie this browser got when it started,
// or the request is refused before Chabi is called: a forged or replayed link
// never reaches the finish. The cookie is cleared whatever the outcome.
export async function GET(request: NextRequest) {
  return clear(await finish(request));
}

function clear(res: NextResponse): NextResponse {
  clearSocialCookie(res);
  return res;
}

async function finish(request: NextRequest): Promise<NextResponse> {
  const params = request.nextUrl.searchParams;
  const started = readSocialCookie(request.cookies.get(socialCookieName())?.value);
  const state = params.get("state") ?? "";
  if (!started || !sameState(state, started.state) || !config().socialProviders.includes(started.provider)) {
    // The example's own refusal, with its own message, so a test can tell it from Chabi's.
    return redirectTo("/signin", { error: "social_refused" });
  }
  const code = params.get("code") ?? "";
  if (params.get("error") || !code) return redirectTo("/signin", { error: "social_cancelled" });
  try {
    const tokens = await chabi.externalFinish(started.provider, state, code.slice(0, 2048));
    const session = sessionFromTokens(tokens);
    const res = redirectTo(started.next);
    res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
    return res;
  } catch (err) {
    // The user has two-step sign-in: continue with the second step, as the password form does.
    if (err instanceof ChabiError && err.code === "mfa_required" && err.details.mfa_token) {
      const res = redirectTo("/signin/mfa");
      setMfaCookie(res, { mfaToken: err.details.mfa_token, webauthn: err.details.webauthn === "true", next: started.next });
      return res;
    }
    return redirectTo("/signin", { error: errorCode(err) });
  }
}
