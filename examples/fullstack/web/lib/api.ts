import "server-only";
import { config } from "./config";

// Calls the Go notes API with the user's access token. The API verifies the
// token and decides; this server only forwards it.

export type ApiResult<T> = { ok: true; status: number; data: T } | { ok: false; status: number; code: string; message: string };

export async function api<T>(method: string, path: string, accessToken: string, body?: unknown): Promise<ApiResult<T>> {
  let res: Response;
  try {
    res = await fetch(config().apiUrl + path, {
      method,
      headers: {
        Authorization: `Bearer ${accessToken}`,
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return { ok: false, status: 503, code: "unavailable", message: "the notes API is unreachable" };
  }
  if (res.status === 204) return { ok: true, status: 204, data: undefined as T };
  const json = await res.json().catch(() => ({}));
  if (!res.ok) {
    return { ok: false, status: res.status, code: json?.error?.code ?? "unknown", message: json?.error?.message ?? res.statusText };
  }
  return { ok: true, status: res.status, data: json as T };
}

export type Note = { id: string; text: string; author_id: string; author: string; created_at: string };
export type Report = { total_notes: number; notes_by_author: Record<string, number> };
