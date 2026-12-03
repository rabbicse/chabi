import { cookies } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";
import { jsonBody, jsonError, text } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { clearMfaCookie, mfaCookieName, readMfaCookie } from "@/lib/mfa";
import { seal, sessionCookieName, sessionCookieOptions, sessionFromTokens } from "@/lib/session";

// The browser posts the key's answer (credential.toJSON()) and the challenge's
// id. This server adds the mfa_token from the sealed cookie and the client
// secret, and sets the session cookie on this response.
export async function POST(request: NextRequest) {
  const step = readMfaCookie((await cookies()).get(mfaCookieName())?.value);
  if (!step) return NextResponse.json({ error: "mfa_expired" }, { status: 401 });
  const body = await jsonBody(request);
  try {
    const tokens = await chabi.loginMFA(step.mfaToken, {
      webauthn_challenge_id: text(body, "challengeId", 256),
      webauthn_credential: body.credential ?? null,
    });
    const session = sessionFromTokens(tokens);
    const res = NextResponse.json({ next: step.next });
    res.cookies.set(sessionCookieName(), seal(session), sessionCookieOptions(session.refreshTtl));
    clearMfaCookie(res);
    return res;
  } catch (err) {
    return jsonError(err);
  }
}
