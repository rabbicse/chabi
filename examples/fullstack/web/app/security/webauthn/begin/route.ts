import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";

// Checks the password and a code (used up), and returns the options for
// navigator.credentials.create.
export async function POST(request: Request) {
  const body = await jsonBody(request);
  return asViewer(async ({ session }) => {
    const { registration_id, public_key } = await chabi.beginKey(session.accessToken, text(body, "password", 256), text(body, "code", 64));
    return { registrationId: registration_id, publicKey: public_key };
  });
}
