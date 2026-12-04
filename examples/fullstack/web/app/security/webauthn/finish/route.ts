import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";

// The browser posts the new key's answer (credential.toJSON()) and a name for it.
export async function POST(request: Request) {
  const body = await jsonBody(request);
  return asViewer(async ({ session }) => {
    await chabi.confirmKey(session.accessToken, text(body, "registrationId", 256), text(body, "name", 64), body.credential ?? null);
    return { ok: true };
  });
}
