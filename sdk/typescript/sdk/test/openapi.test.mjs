import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { ROUTES } from "../dist/api.js";
import { Codes } from "../dist/index.js";

const document = readFileSync(new URL("../../../../src/api/openapi.yaml", import.meta.url), "utf8");

/** The "METHOD path" pairs of the document: a path two spaces in, its methods four (as TestOpenAPIMatchesRoutes reads it). */
function documented() {
  const found = new Set();
  let path;
  for (const line of document.split(/\r?\n/)) {
    const asPath = /^  (\/[^:]*):$/.exec(line);
    const asMethod = /^    (get|post|put|patch|delete):$/.exec(line);
    if (asPath) path = asPath[1];
    else if (asMethod && path !== undefined) found.add(`${asMethod[1].toUpperCase()} ${path}`);
    else if (/^\S/.test(line)) path = undefined;
  }
  return found;
}

/**
 * The lines of `code` that name a path under /api/ in any other way than as `route("METHOD", "path")`
 * with the pair in ROUTES. Lines of a comment do not count.
 */
function strayPaths(code) {
  const known = new Set(ROUTES.map((pair) => pair.join(" ")));
  return code
    .replace(/\broute\("([A-Z]+)", "([^"]+)"\)/g, (whole, method, path) => (known.has(`${method} ${path}`) ? "" : whole))
    .split("\n")
    .filter((line) => line.includes("/api/") && !/^\s*(?:\*|\/\*|\/\/)/.test(line))
    .map((line) => line.trim());
}

test("the SDK matches the OpenAPI document", () => {
  const paths = documented();
  assert.equal(ROUTES.length, 22);
  for (const [method, path] of ROUTES) assert.ok(paths.has(`${method} ${path}`), `${method} ${path} is not in openapi.yaml`);

  // ROUTES is every route there is: a call with a path written out would not be looked up above.
  for (const file of readdirSync(new URL("../src/", import.meta.url)).filter((name) => name.endsWith(".ts"))) {
    const code = readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8");
    assert.deepEqual(strayPaths(code), [], `src/${file} names a path that is not in ROUTES`);
  }
  const api = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");
  const calls = [...api.matchAll(/#http\.call(?:<\w+>)?\(([^{]*)/g)].map((match) => match[1].trim());
  assert.ok(calls.length >= 5, "the calls are found");
  // `request` sends what the application names; every other call spreads a route.
  assert.deepEqual(calls.filter((given) => !/^\.\.\.\w+,$/.test(given)), ["method, path,"]);

  // The one request the verifier makes. It is not one of the clients' operations.
  assert.ok(paths.has("GET /.well-known/jwks.json"));
  assert.ok(readFileSync(new URL("../dist/verify.js", import.meta.url), "utf8").includes("/.well-known/jwks.json"));

  // The server's catch-all code for what is not a domain error has no place in the document.
  for (const code of Object.values(Codes)) {
    if (code === "internal_error" || code === "unexpected") continue;
    assert.match(document, new RegExp(`\\b${code}\\b`), `${code} is not in openapi.yaml`);
  }
});
