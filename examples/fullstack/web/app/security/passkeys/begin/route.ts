import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";
import { passkeysOff } from "@/lib/passkeys";

// Checks the password (and a code, for a user with two-step sign-in), and
// returns the options for navigator.credentials.create.
export async function POST(request: Request) {
  const off = passkeysOff();
  if (off) return off;
  const body = await jsonBody(request);
  return asViewer(async ({ session }) => {
    const { registration_id, public_key } = await chabi.beginPasskey(session.accessToken, text(body, "password", 256), text(body, "code", 64));
    return { registrationId: registration_id, publicKey: public_key };
  });
}
