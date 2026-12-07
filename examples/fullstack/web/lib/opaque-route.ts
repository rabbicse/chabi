import "server-only";
import { NextResponse, type NextRequest } from "next/server";
import { config } from "./config";
import { jsonError } from "./http";

// The four OPAQUE routes (experimental, not independently reviewed) call Chabi
// with the client secret, so the browser never needs it. They answer protocol
// messages only: never a token and never the user's profile.

/**
 * Wraps a route handler: 404 {error:"opaque_unavailable"} unless OPAQUE_SIGN_IN
 * is on, 400 {error:"unexpected"} for a body that is not a JSON object, has a
 * key that is not in `fields`, or has a field that is not a string within its
 * length, and `jsonError` for what `run` throws. Fields not in the body are
 * passed as empty strings.
 */
export function opaqueRoute(
  fields: Record<string, number>,
  run: (body: Record<string, string>) => Promise<NextResponse>,
): (req: NextRequest) => Promise<NextResponse> {
  return async (req) => {
    if (!config().opaqueSignIn) return NextResponse.json({ error: "opaque_unavailable" }, { status: 404 });
    const bad = () => NextResponse.json({ error: "unexpected" }, { status: 400 });
    const raw: unknown = await req.json().catch(() => null);
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return bad();
    const body: Record<string, string> = {};
    for (const name of Object.keys(fields)) body[name] = "";
    for (const [key, value] of Object.entries(raw)) {
      // The non-string check is a redundant defence: the library/Chabi refuses
      // the same input; kept so the route/SDK rejects first.
      if (!Object.hasOwn(fields, key) || typeof value !== "string" || value.length > fields[key]) return bad();
      body[key] = value;
    }
    try {
      return await run(body);
    } catch (err) {
      return jsonError(err);
    }
  };
}
