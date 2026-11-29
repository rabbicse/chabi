import "server-only";
import { createHash } from "node:crypto";
import { keyora, KeyoraError } from "./keyora";
import { sessionFromTokens, type Session } from "./session";

// Keyora rotates refresh tokens and treats a second use of one as theft: it
// revokes the whole session. A browser often sends several requests at once
// (a page and its prefetches), all carrying the same expiring cookie, so
// without care they would race to refresh and sign the user out.
//
// Concurrent refreshes of the same token therefore share one call, and the
// result is remembered briefly for requests that arrive with the old cookie
// just after it was rotated. Entries are keyed by a hash of the refresh
// token, which only the holder of the cookie knows.
//
// This map is per process. With several web instances, use sticky sessions
// or move it to a shared store such as Redis.

type Entry = { result: Promise<Session | null>; until: number; sessionId: string };
const recent = new Map<string, Entry>();
const REMEMBER_MS = 30_000;

/**
 * Returns the refreshed session, null when Keyora refused the refresh token
 * (expired, revoked or reused: the user must sign in again), and throws when
 * Keyora could not be reached (keep the current session and try later).
 */
export function refreshSession(current: Session): Promise<Session | null> {
  const now = Date.now();
  for (const [k, e] of recent) if (e.until < now) recent.delete(k);

  const key = createHash("sha256").update(current.refreshToken).digest("base64url");
  const hit = recent.get(key);
  if (hit) return hit.result;

  const result = keyora.refresh(current.refreshToken).then(
    (tokens) => sessionFromTokens(tokens),
    (err) => {
      if (err instanceof KeyoraError && err.status >= 400 && err.status < 500 && err.status !== 429) return null;
      recent.delete(key); // a transient failure must not be remembered
      throw err;
    },
  );
  recent.set(key, { result, until: now + REMEMBER_MS, sessionId: current.sessionId });
  return result;
}

/**
 * Drops remembered refreshes of a Keyora session. Called on sign-out and when
 * a session is revoked: otherwise a copy of the cookie from just before the
 * sign-out could still collect the rotated tokens from memory for a few seconds.
 */
export function forgetSession(sessionId: string): void {
  if (!sessionId) return;
  for (const [k, e] of recent) if (e.sessionId === sessionId) recent.delete(k);
}
