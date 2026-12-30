import { ChabiOpaqueError, type Operation, type Transport, type TransportBody } from "@chabi/opaque";
import { post } from "./post";

// Only these reach this site's OPAQUE routes: the sign-in and sign-up halves.
// Reset and password change are not offered by this example.
const ALLOWED: ReadonlySet<Operation> = new Set<Operation>(["login/start", "login/finish", "register/start", "register/finish"]);

/**
 * A Transport for the OPAQUE client that talks to this app's own server, which
 * adds the client secret before it calls Chabi. The browser never holds the
 * secret or a token: the server seals the tokens into a cookie and answers
 * login/finish with where to go next. `{error}` is one of the app's fixed
 * message codes.
 */
export function bffTransport(extra: { next?: string } = {}): Transport {
  return async (op, body) => {
    if (!ALLOWED.has(op)) throw new ChabiOpaqueError(0, "unexpected", "unexpected");
    const payload: Record<string, TransportBody[string]> = { ...body };
    if (op === "login/finish" && extra.next !== undefined) payload.next = extra.next;
    const res = await post<Record<string, unknown>>(`/auth/opaque/${op}`, payload);
    if ("error" in res) throw new ChabiOpaqueError(0, res.error, res.error);
    return res.data;
  };
}
