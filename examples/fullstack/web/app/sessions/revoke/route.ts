import type { NextRequest } from "next/server";
import { getViewer } from "@/lib/auth";
import { field, redirectTo } from "@/lib/http";
import { keyora } from "@/lib/keyora";
import { forgetSession } from "@/lib/refresh";
import { sessionCookieName, sessionCookieOptions } from "@/lib/session";

export async function POST(request: NextRequest) {
  const viewer = await getViewer();
  if (!viewer) return redirectTo("/signin", { error: "session_expired" });
  const id = field(await request.formData(), "id", 64);
  if (!/^[0-9a-f-]{36}$/.test(id)) return redirectTo("/sessions", { error: "unexpected" });
  try {
    await keyora.revokeSession(viewer.session.accessToken, id);
    forgetSession(id);
  } catch {
    return redirectTo("/sessions", { error: "unexpected" });
  }
  if (id === viewer.session.sessionId) {
    const res = redirectTo("/signin", { notice: "signed_out" });
    res.cookies.set(sessionCookieName(), "", sessionCookieOptions(0));
    return res;
  }
  return redirectTo("/sessions", { notice: "session_revoked" });
}
