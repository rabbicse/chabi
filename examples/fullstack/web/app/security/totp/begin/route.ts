import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";

// Starts setting up an authenticator app. The secret is shown once, on the page.
export async function POST(request: Request) {
  const body = await jsonBody(request);
  return asViewer(async ({ session }) => {
    const setup = await chabi.beginTOTP(session.accessToken, text(body, "password", 256));
    return { secret: setup.secret };
  });
}
