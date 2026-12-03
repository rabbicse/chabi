import "server-only";
import { NextResponse } from "next/server";
import { getViewer, type Viewer } from "./auth";
import { jsonError } from "./http";
import { ChabiError } from "./chabi";

/**
 * Runs one call of a route that the security page's script posts to, as the
 * signed-in user. Answers with JSON: the result, or a fixed message code.
 */
export async function asViewer(run: (viewer: Viewer) => Promise<unknown>): Promise<NextResponse> {
  const viewer = await getViewer();
  if (!viewer) return NextResponse.json({ error: "session_expired" }, { status: 401 });
  try {
    return NextResponse.json(await run(viewer));
  } catch (err) {
    // Chabi answers 401 for a session that was revoked as well as for a wrong password.
    if (err instanceof ChabiError && err.status === 401 && err.code !== "invalid_credentials") {
      return NextResponse.json({ error: "session_expired" }, { status: 401 });
    }
    return jsonError(err);
  }
}
