// No error shows a secret of the request, also when what answers repeats it. The rule and most
// of the cases are those of the Go SDK (TestAnErrorTextNeverQuotesASecretOfTheRequest).
import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError } from "../dist/index.js";
import { createHttp } from "../dist/http.js";

const TOKEN = "eyJhbGci.TOKEN-MARKER.c2ln";
const SECRET = 'p "w"/\u00e9&MARKER+1';
const BASIC = Buffer.from("app:CLIENT-MARKER").toString("base64");
const HIDDEN = "status 400; the message repeats a secret of the request and is not shown";

const post = (body) => ["POST", "/x", { body }];
const form = (name, value) => ["POST", "/x", { form: { client_id: "app", [name]: value } }];
const get = (path) => ["GET", path];
const bearer = ["GET", "/x", { bearer: TOKEN }];
const basic = ["POST", "/x", { authorization: `Basic ${BASIC}` }];

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

const answered = (request, status, text, headers = {}) =>
  rejection(createHttp({ baseUrl: "https://id.example.com", fetch: async () => new Response(text, { status, headers }) }).call(...request));

/** The errors for this answer, in both of Chabi's shapes. */
async function errors(request, status, code, message) {
  // A header has no character above U+00FF, and no server could send one.
  const headers = /^[\x20-\xff]*$/.test(message) ? { "X-Request-ID": message } : {};
  return [
    await answered(request, status, JSON.stringify({ error: { code, message }, meta: { request_id: message } }), headers),
    await answered(request, status, JSON.stringify({ error: code, error_description: message }), headers),
  ];
}

function assertClean(error, ...markers) {
  for (const text of [String(error), JSON.stringify(error), inspect(error, { depth: Infinity, showHidden: true }), String(error.stack)]) {
    for (const marker of markers) assert.equal(text.toLowerCase().includes(marker.toLowerCase()), false, `${marker} in ${text}`);
  }
}

test("a message or a request ID that repeats a secret of the request is not shown", async () => {
  const cases = {
    "a bearer token with its scheme": [bearer, `Bearer ${TOKEN}`],
    "a bearer token without its scheme": [bearer, TOKEN],
    "a bearer token in lower case": [bearer, TOKEN.toLowerCase()],
    "the Basic value alone": [basic, BASIC],
    "the client secret alone": [basic, "CLIENT-MARKER"],
    "a client secret in the form": [form("client_secret", "MARKER"), "MARKER"],
    "a refresh token alone, JSON": [post({ client_id: "app", refresh_token: TOKEN }), TOKEN],
    "a refresh token alone, a form": [form("refresh_token", TOKEN), TOKEN],
    "a verifier": [form("code_verifier", TOKEN), TOKEN],
    "a password": [post({ password: SECRET }), SECRET],
    "an MFA code": [post({ mfa_code: "493817" }), "493817"],
    "a code that is a number": [post({ code: 493817 }), "493817"],
    "a member this SDK does not know": [post({ new_thing: "MARKER" }), "MARKER"],
    "a member further in": [post({ a: [{ password: "MARKER" }], email: "a@example.com" }), "MARKER"],
    "JSON text of the caller": [["POST", "/x", { json: '{"password":"MARKER"}' }], "MARKER"],
    "a value of the query": [get("/x?token=MARKER%2B1&q=1"), "MARKER+1"],
    "a value with a semicolon": [get("/x?q=1&token=ab;MARKER"), "ab;MARKER"],
    "a value after a semicolon": [get("/x?scope=ab;token=MARKER"), "MARKER"],
    "a query that is only a value": [get("/x?MARKER%2B1"), "MARKER+1"],
    "the same as it was sent": [get("/x?q=1&MARKER%2B1="), "MARKER%2B1"],
    "JSON": [post({ password: SECRET }), JSON.stringify(SECRET)],
    "JSON in ASCII": [post({ password: SECRET }), JSON.stringify(SECRET).replace("\u00e9", "\\u00E9")],
    "JSON as Go writes it": [post({ password: SECRET }), JSON.stringify(SECRET).replace("&", "\\u0026")],
    "escaped as in a form": [post({ password: SECRET }), new URLSearchParams([["", SECRET]]).toString().slice(1)],
    "escaped as in a path": [post({ password: SECRET }), encodeURIComponent(SECRET).toLowerCase()],
    "escaped as Go does it in a path": [post({ password: SECRET }), encodeURIComponent(SECRET).replace("%26", "&").replace("%2B", "+")],
    "a secret beside a limit": [get("/x?limit=1&token=MARKER&offset=2"), "MARKER"],
    "after a limit and a semicolon": [get("/x?limit=1;token=MARKER"), "MARKER"],
    "a password beside a description": [post({ description: "d", limit: 1, password: "MARKER" }), "MARKER"],
    "a password beside half of a pair": [post({ other: "\ud800", password: "MARKER" }), "MARKER"],
  };
  for (const [name, [request, echo]] of Object.entries(cases)) {
    for (const error of await errors(request, 400, "invalid_input", `read ${echo}: no`)) {
      assert.ok(error instanceof ChabiApiError, `${name}: ${error}`);
      assert.deepEqual([error.code, error.message, error.requestId], ["invalid_input", HIDDEN, undefined], name);
      assertClean(error, "MARKER", "493817", BASIC);
    }
  }
});

test("a secret of the request is not taken for a code", async () => {
  const long = "rt_0123456789-MARKER";
  for (const [request, code] of [
    [form("refresh_token", "rt_MARKER"), "rt_MARKER"],
    [form("refresh_token", long), `unknown_token.${long}`],
    [form("refresh_token", long), `${long.toLowerCase()}_is_wrong`],
    [bearer, TOKEN],
    [bearer, `Bearer ${TOKEN}`],
    [post({ password: "MARKER" }), "the password MARKER is wrong"],
  ]) {
    for (const error of await errors(request, 400, code, "m")) {
      assert.deepEqual([error.code, error.status], ["unexpected", 400], code);
      assertClean(error, "MARKER");
    }
  }
  const error = await answered(bearer, 200, JSON.stringify({ error: { code: TOKEN } }));
  assert.ok(error instanceof ChabiUnavailableError);
  assertClean(error, "MARKER");
  // A short one may well be a part of a good code.
  for (const password of ["invalid", "input", "Invalid_Input"]) {
    for (const one of await errors(post({ password }), 400, "invalid_input", "m")) assert.equal(one.code, "invalid_input");
  }
});

test("what is no secret of the request is shown", async () => {
  const message = "no app_1, a@example.com, Ada, openid, d or 20; true or null";
  const body = { client_id: "app_1", email: "a@example.com", name: "Ada", scope: "openid", description: "d", limit: 20, password: "", token: null, remember_device: true };
  for (const request of [post(body), get("/x?email=&scope&client_id=app_1&limit=20")]) {
    for (const error of await errors(request, 400, "invalid_input", message)) {
      assert.deepEqual([error.message, error.requestId], [message, message]);
    }
  }
});

test("a path that holds a secret of the request is not shown", async () => {
  for (const path of [`/a/${TOKEN}/b`, `/a/x${TOKEN}`]) {
    for (const [status, text] of [[500, ""], [500, "{}"], [502, "<html>"], [200, "[]"]]) {
      assertClean(await answered(["GET", path, { bearer: TOKEN }], status, text), "MARKER");
    }
  }
  assert.match((await answered(["GET", "/a/b", { bearer: TOKEN }], 500, "")).message, /^GET \/a\/b: /);
});
