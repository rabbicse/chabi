import type { NextConfig } from "next";
import stack from "./stack.json";

// The one stack-specific value is the default backend address in stack.json; every
// copy of this web is otherwise byte for byte the same. `next build` evaluates the
// rewrite, so BFF_URL must be set when building, not only when starting.
const bff = (process.env.BFF_URL || stack.bffUrl).replace(/\/+$/, "");

// Headers of every page and static file. /bff responses are the backend's own and keep
// the headers it sends. The Content-Security-Policy carries a per-request nonce, so
// proxy.ts sets it.
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  // A trailing slash is a different path to the backend, which refuses it. Next.js must
  // not turn it into a redirect first (CONTRACT.md 4.1, path spellings).
  skipTrailingSlashRedirect: true,
  async rewrites() {
    // The proxy keeps the request's headers, so the backend's Origin check sees the
    // browser's own Origin.
    return [{ source: "/bff/:path*", destination: `${bff}/bff/:path*` }];
  },
  async headers() {
    return [{ source: "/((?!bff(?:/|$)).*)", headers: securityHeaders }];
  },
};

export default nextConfig;
