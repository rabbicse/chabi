import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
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

test("the SDK matches the OpenAPI document", () => {
  const paths = documented();
  assert.equal(ROUTES.length, 9);
  for (const [method, path] of ROUTES) assert.ok(paths.has(`${method} ${path}`), `${method} ${path} is not in openapi.yaml`);

  // The one request the verifier makes. It is not one of the clients' operations.
  assert.ok(paths.has("GET /.well-known/jwks.json"));
  assert.ok(readFileSync(new URL("../dist/verify.js", import.meta.url), "utf8").includes("/.well-known/jwks.json"));

  // The server's catch-all code for what is not a domain error has no place in the document.
  for (const code of Object.values(Codes)) {
    if (code === "internal_error" || code === "unexpected") continue;
    assert.match(document, new RegExp(`\\b${code}\\b`), `${code} is not in openapi.yaml`);
  }
});
