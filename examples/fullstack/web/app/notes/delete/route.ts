import type { NextRequest } from "next/server";
import { api } from "@/lib/api";
import { getViewer } from "@/lib/auth";
import { field, redirectTo } from "@/lib/http";

export async function POST(request: NextRequest) {
  const viewer = await getViewer();
  if (!viewer) return redirectTo("/signin", { error: "session_expired" });
  const id = field(await request.formData(), "id", 64);
  if (!/^[0-9a-f]{16}$/.test(id)) return redirectTo("/dashboard", { error: "unexpected" });
  const res = await api("DELETE", `/api/notes/${id}`, viewer.session.accessToken);
  if (res.ok) return redirectTo("/dashboard", { notice: "note_deleted" });
  return redirectTo("/dashboard", { error: res.status === 403 ? "forbidden" : "unexpected" });
}
