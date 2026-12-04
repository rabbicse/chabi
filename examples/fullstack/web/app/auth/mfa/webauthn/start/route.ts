import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { jsonError } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { mfaCookieName, readMfaCookie } from "@/lib/mfa";

// Asks Chabi for a challenge for the user's keys. The browser gets the options
// for navigator.credentials.get and the challenge's id, and nothing else.
export async function POST() {
  const step = readMfaCookie((await cookies()).get(mfaCookieName())?.value);
  if (!step) return NextResponse.json({ error: "mfa_expired" }, { status: 401 });
  try {
    const { challenge_id, public_key } = await chabi.beginKeyLogin(step.mfaToken);
    return NextResponse.json({ challengeId: challenge_id, publicKey: public_key });
  } catch (err) {
    return jsonError(err);
  }
}
