import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";
import { passkeysOff } from "@/lib/passkeys";

// The browser posts the new passkey's answer (credential.toJSON()) and a name for it.
export async function POST(request: Request) {
  const off = passkeysOff();
  if (off) return off;
  const body = await jsonBody(request);
  return asViewer(async ({ session }) => {
    await chabi.confirmPasskey(session.accessToken, text(body, "registrationId", 256), text(body, "name", 64), body.credential ?? null);
    return { ok: true };
  });
}
