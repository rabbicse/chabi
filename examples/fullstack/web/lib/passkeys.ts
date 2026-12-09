import "server-only";
import { NextResponse } from "next/server";
import { config } from "./config";

// Passkeys (new, not independently reviewed) are offered only when
// PASSKEY_SIGN_IN is "true". While it is off, every passkey route answers 404
// before it reads the request or calls Chabi, whatever the request holds.

/** The 404 answer of a passkey route while passkeys are off, or null when they are on. */
export function passkeysOff(): NextResponse | null {
  return config().passkeySignIn ? null : NextResponse.json({ error: "passkey_unavailable" }, { status: 404 });
}
