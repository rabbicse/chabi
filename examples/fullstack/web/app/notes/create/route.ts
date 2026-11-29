import type { NextRequest } from "next/server";
import { api } from "@/lib/api";
import { getViewer } from "@/lib/auth";
import { field, redirectTo } from "@/lib/http";

export async function POST(request: NextRequest) {
  const viewer = await getViewer();
  if (!viewer) return redirectTo("/signin", { error: "session_expired" });
  const text = field(await request.formData(), "text", 2000).trim();
  if (!text || text.length > 500) return redirectTo("/dashboard", { error: "note_invalid" });
  // No permission check here: the API decides, and its answer is shown.
  const res = await api("POST", "/api/notes", viewer.session.accessToken, { text });
  if (res.ok) return redirectTo("/dashboard", { notice: "note_added" });
  return redirectTo("/dashboard", { error: res.status === 403 ? "forbidden" : res.status === 400 ? "note_invalid" : "unexpected" });
}
