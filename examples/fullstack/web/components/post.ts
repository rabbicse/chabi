import { message } from "@/lib/messages";

/** The text for a message code, or the generic one. */
export function say(code: string | undefined): string {
  return message(code) ?? message("unexpected")!;
}

/**
 * Posts JSON to a route on this site and returns its answer: the data, or the
 * message code the route chose. A network failure becomes "unavailable".
 */
export async function post<T>(path: string, body: unknown = {}): Promise<{ data: T } | { error: string }> {
  try {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const json = await res.json().catch(() => ({}));
    if (res.ok) return { data: json as T };
    return { error: typeof json?.error === "string" ? json.error : "unexpected" };
  } catch {
    return { error: "unavailable" };
  }
}

/** A message code for a failed navigator.credentials call: the user cancelled or the browser lacks support. */
export function credentialError(err: unknown): string {
  return err instanceof DOMException && err.name === "NotAllowedError" ? "key_cancelled" : "key_unsupported";
}
