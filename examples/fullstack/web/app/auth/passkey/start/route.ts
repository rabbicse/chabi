import { NextResponse } from "next/server";
import { jsonError } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { passkeysOff } from "@/lib/passkeys";

// Asks Chabi for a challenge, with the client secret, which stays here. No
// email is involved: the authenticator offers the passkeys it holds. The
// browser gets the options for navigator.credentials.get and the challenge's
// id, and nothing else.
export async function POST() {
  const off = passkeysOff();
  if (off) return off;
  try {
    const { challenge_id, public_key } = await chabi.beginPasskeyLogin();
    return NextResponse.json({ challengeId: challenge_id, publicKey: public_key });
  } catch (err) {
    return jsonError(err);
  }
}
