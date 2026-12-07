import { NextResponse, type NextRequest } from "next/server";
import { config as settings } from "@/lib/config";
import { refreshSession } from "@/lib/refresh";
import { seal, sessionCookieName, sessionCookieOptions, unseal, type Session } from "@/lib/session";

// Runs before every page and route handler (not static assets). Three jobs:
//
//  1. CSRF: a state-changing request must come from this site's own pages.
//  2. A Content-Security-Policy with a fresh nonce, so the only scripts that
//     run are the ones Next.js rendered for this response.
//  3. Transparent refresh: when the access token is about to expire, swap it
//     for a new one before the page renders, and update the cookie.

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export async function proxy(request: NextRequest) {
  const c = settings();

  // 1. The session cookie is SameSite=Lax, so browsers already leave it off
  // cross-site POSTs. Checking Origin as well covers older browsers and
  // same-site attackers (a compromised subdomain). Browsers always send
  // Origin on POST; a request without one is refused.
  if (!SAFE_METHODS.has(request.method) && request.headers.get("origin") !== c.appOrigin) {
    return withSecurityHeaders(new NextResponse("Cross-site request refused", { status: 403 }), csp(nonce(), c.appOrigin, c.opaqueSignIn));
  }

  // 3. Refresh before rendering, so pages and route handlers always see a
  // usable access token. The new cookie goes on the response for the browser
  // and into this request's headers for the page being rendered now.
  const name = sessionCookieName();
  const raw = request.cookies.get(name)?.value;
  let update: { session: Session | null } | undefined;
  if (raw) {
    const session = unseal(raw);
    if (!session) {
      update = { session: null }; // tampered or sealed with an old secret
    } else if (session.expiresAt - Date.now() / 1000 < c.refreshLeewaySeconds) {
      try {
        update = { session: await refreshSession(session) };
      } catch {
        // Chabi unreachable: keep the session; the page shows the outage.
      }
    }
  }
  if (update) {
    if (update.session) request.cookies.set(name, seal(update.session));
    else request.cookies.delete(name);
  }

  // 2. The nonce travels to the renderer in request headers; Next.js adds it
  // to the scripts it emits when it finds a CSP header on the request.
  const n = nonce();
  const policy = csp(n, c.appOrigin, c.opaqueSignIn);
  const headers = new Headers(request.headers);
  headers.set("x-nonce", n);
  headers.set("content-security-policy", policy);

  const response = withSecurityHeaders(NextResponse.next({ request: { headers } }), policy);
  if (update?.session) {
    response.cookies.set(name, request.cookies.get(name)!.value, sessionCookieOptions(update.session.refreshTtl));
  } else if (update) {
    response.cookies.set(name, "", sessionCookieOptions(0));
  }
  return response;
}

function nonce(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
}

function csp(nonce: string, origin: string, wasm: boolean): string {
  const dev = process.env.NODE_ENV !== "production";
  return [
    "default-src 'self'",
    // 'strict-dynamic' lets the nonced Next.js loader start the chunks it
    // needs; nothing else runs: no inline handlers, no injected <script>.
    // 'wasm-unsafe-eval' lets the OPAQUE client compile its WebAssembly; it
    // allows no eval of strings and is added only when OPAQUE sign-in is on.
    // Development adds 'unsafe-eval' for React's debugging and fast refresh.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${wasm ? " 'wasm-unsafe-eval'" : ""}${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self'${dev ? " 'unsafe-inline'" : ` 'nonce-${nonce}'`}`,
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src 'self'${dev ? " ws:" : ""}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(origin.startsWith("https://") ? ["upgrade-insecure-requests"] : []),
  ].join("; ");
}

function withSecurityHeaders(res: NextResponse, policy: string): NextResponse {
  res.headers.set("Content-Security-Policy", policy);
  if (settings().secureCookies) res.headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  return res;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
