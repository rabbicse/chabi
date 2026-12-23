import "server-only";
import { headers } from "next/headers";
import stack from "@/stack.json";

// Calls the backend from a server component. The backend's address is a server-side
// setting; nothing here reaches the browser. The browser's Cookie, User-Agent and
// X-Forwarded-For go along unchanged, so the backend sees the same caller as it does
// through the /bff rewrite. Responses are never cached.
//
// A server component cannot set cookies, so only calls that need no session and can
// never rotate it belong here (GET /bff/info). Everything that needs the session runs
// in the browser through the rewrite, where the backend's Set-Cookie reaches the browser.

const base = (process.env.BFF_URL || stack.bffUrl).replace(/\/+$/, "");

export async function bffGet<T>(path: string): Promise<T | null> {
  const incoming = await headers();
  const forward = new Headers({ Accept: "application/json" });
  for (const name of ["cookie", "user-agent", "x-forwarded-for"]) {
    const value = incoming.get(name);
    if (value) forward.set(name, value);
  }
  try {
    const res = await fetch(`${base}${path}`, {
      headers: forward,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}
