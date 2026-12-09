import type { NextRequest } from "next/server";
import { getViewer } from "@/lib/auth";
import { errorCode, field, redirectTo } from "@/lib/http";
import { chabi } from "@/lib/chabi";
import { passkeysOff } from "@/lib/passkeys";

// A plain form post: removing a passkey needs the password.
export async function POST(request: NextRequest) {
  const off = passkeysOff();
  if (off) return off;
  const viewer = await getViewer();
  if (!viewer) return redirectTo("/signin", { error: "session_expired" });
  const form = await request.formData();
  const id = field(form, "id", 64);
  if (!/^[\w-]{1,64}$/.test(id)) return redirectTo("/security", { error: "unexpected" });
  try {
    await chabi.removePasskey(viewer.session.accessToken, id, field(form, "password", 256));
  } catch (err) {
    return redirectTo("/security", { error: errorCode(err) });
  }
  return redirectTo("/security", { notice: "passkey_removed" });
}
