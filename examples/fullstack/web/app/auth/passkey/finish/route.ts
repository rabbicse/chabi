import { NextResponse, type NextRequest } from "next/server";
import { jsonBody, jsonError, safeReturnPath, text } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { passkeysOff } from "@/lib/passkeys";
import { signedIn } from "@/lib/signin";

// The browser posts the passkey's answer (credential.toJSON()) and the
// challenge's id. This server adds the client secret, seals the tokens into the
// session cookie and answers {next} only. A passkey stands in for the second
// step, so a user with two-step sign-in gets tokens here, never a code prompt.
export async function POST(request: NextRequest) {
  const off = passkeysOff();
  if (off) return off;
  const body = await jsonBody(request);
  try {
    const tokens = await chabi.finishPasskeyLogin(text(body, "challengeId", 256), body.credential ?? null);
    return signedIn(NextResponse.json({ next: safeReturnPath(body.next) }), tokens);
  } catch (err) {
    return jsonError(err);
  }
}
