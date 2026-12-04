import { asViewer } from "@/lib/account";
import { chabi } from "@/lib/chabi";
import { jsonBody, text } from "@/lib/http";

// Turns two-step sign-in on. The recovery codes are shown once, on the page.
export async function POST(request: Request) {
  const body = await jsonBody(request);
  return asViewer(({ session }) => chabi.confirmTOTP(session.accessToken, text(body, "code", 64)));
}
