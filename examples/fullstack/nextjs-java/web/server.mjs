// `npm run start`: Next.js behind a small Node server that first refuses non-canonical
// spellings of /bff paths (CONTRACT.md 4.1, path spellings). Next.js resolves dot segments
// and percent-encoded dots before proxy.ts or a rewrite sees the path, so /bff/./signin or
// /bff/%2e/notes would otherwise reach the backend as /bff/signin or /bff/notes. Only the raw
// request target still shows the spelling, and only this server sees it.
import { createServer } from "node:http";

process.env.NODE_ENV = "production";
const { default: next } = await import("next");

const port = Number(process.env.PORT || 3000);
const app = next({ dev: false, port });
const handle = app.getRequestHandler();

// A /bff path is spelled exactly: segments of ASCII letters, digits, '-' and '_' (proxy.ts
// then refuses case variants), no escapes, no dot or empty segments, no ';', no backslash, no
// trailing slash.
const canonical = /^\/bff(\/[A-Za-z0-9_-]+)*$/;

// Whether any segment of the raw path names bff once decoded, cut at ';' and case-folded.
// Segments are split at '/' and at the backslash, which some servers treat as a separator.
function touchesBff(path) {
  return path.split(/[\/\\]/).some((segment) => {
    let s = segment;
    try {
      s = decodeURIComponent(segment);
    } catch {
      // a broken escape is still checked as written
    }
    return s.split(";")[0].toLowerCase() === "bff";
  });
}

const refusal = JSON.stringify({ error: { code: "not_found", message: "not found" } });
const refusalHeaders = {
  "Content-Type": "application/json",
  "Content-Length": Buffer.byteLength(refusal),
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};

await app.prepare();
createServer((req, res) => {
  const target = req.url ?? "";
  const path = target.split(/[?#]/)[0];
  if (touchesBff(path) && !canonical.test(path)) {
    res.writeHead(404, refusalHeaders);
    res.end(req.method === "HEAD" ? undefined : refusal);
    return;
  }
  handle(req, res).catch((err) => {
    console.error("request failed:", err);
    if (!res.headersSent) res.writeHead(500, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
    res.end();
  });
}).listen(port, () => {
  console.log(`ready on port ${port}`);
});
