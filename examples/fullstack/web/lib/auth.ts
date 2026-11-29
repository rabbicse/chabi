import "server-only";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { readClaims, type AccessClaims } from "./claims";
import { sessionCookieName, unseal, type Session } from "./session";

export type Viewer = { session: Session; claims: AccessClaims };

/** The signed-in user, or null. proxy.ts has already refreshed the tokens if they were close to expiry. */
export async function getViewer(): Promise<Viewer | null> {
  const session = unseal((await cookies()).get(sessionCookieName())?.value);
  return session ? { session, claims: readClaims(session.accessToken) } : null;
}

/** The signed-in user; anyone else is sent to the sign-in page and brought back afterwards. */
export async function requireViewer(returnTo: string): Promise<Viewer> {
  const viewer = await getViewer();
  if (!viewer) redirect(`/signin?next=${encodeURIComponent(returnTo)}`);
  return viewer;
}

/**
 * Called when Keyora or the API answers 401 for the session's access token:
 * the session was revoked or the user disabled. A page cannot change cookies,
 * so this hands over to a route handler that clears a dead session.
 */
export function sessionEnded(): never {
  redirect("/auth/expired");
}
