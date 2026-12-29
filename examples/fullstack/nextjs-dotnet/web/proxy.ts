import { NextResponse, type NextRequest } from "next/server";

// Runs before every page and /bff request (not static files). Its one job is a
// Content-Security-Policy with a fresh nonce, so the only scripts that run are the ones
// Next.js rendered for this response. It holds no secret and never reads the session
// cookie. For /bff it adds nothing (the backend's own headers go through) except one
// refusal: Next.js drops a trailing slash and ignores case before the rewrite, so
// /bff/signin/ and /BFF/signin would reach the backend as /bff/signin; CONTRACT.md 4.1
// wants those spellings refused. Dot segments and escapes are resolved before this runs:
// server.mjs (npm run start) refuses those from the raw request target.

const refusalPolicy =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

export function proxy(request: NextRequest) {
  const path = request.nextUrl.pathname;
  const lower = path.toLowerCase();
  if (lower === "/bff" || lower.startsWith("/bff/")) {
    // Next.js matches routes without regard to case, so /BFF/signin would reach the backend's
    // /bff/signin. Only the exact lower-case spelling goes through.
    if (path.endsWith("/") || !(path === "/bff" || path.startsWith("/bff/"))) {
      return NextResponse.json(
        { error: { code: "not_found", message: "not found" } },
        { status: 404, headers: { "Content-Security-Policy": refusalPolicy, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" } },
      );
    }
    return NextResponse.next();
  }
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  const https = (process.env.APP_ORIGIN ?? "").startsWith("https://");
  const policy = csp(nonce, https);
  // The nonce travels to the renderer in request headers; Next.js adds it to the
  // scripts it emits when it finds a CSP header on the request.
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("content-security-policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  if (https) response.headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  return response;
}

function csp(nonce: string, https: boolean): string {
  const dev = process.env.NODE_ENV !== "production";
  return [
    "default-src 'self'",
    // 'strict-dynamic' lets the nonced Next.js loader start the chunks it needs; nothing
    // else runs: no inline handlers, no injected <script>. Development adds
    // 'unsafe-eval' for React's debugging and fast refresh.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self'${dev ? " 'unsafe-inline'" : ` 'nonce-${nonce}'`}`,
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src 'self'${dev ? " ws:" : ""}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(https ? ["upgrade-insecure-requests"] : []),
  ].join("; ");
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|icon.svg).*)"],
};
