// User fields at sign-up: what goes to the server, and what is never shown.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { signUp, fetchTransport, ChabiOpaqueError } from "../dist/index.js";
import { fakeChabi } from "./fake-chabi.mjs";

const PW = "correct-horse-1234";
const MARKER = "VALUE-MARKER";
const MOST = 9007199254740991; // 2^53 - 1
const given = (extra = {}) => ({ email: "ada@example.com", password: PW, ...extra });

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

function assertClean(error, ...markers) {
  for (const text of [String(error), JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity }), String(error.stack)]) {
    for (const marker of markers) assert.equal(text.toLowerCase().includes(String(marker).toLowerCase()), false, `${marker} in ${text}`);
  }
}

test("fields go with the start of a sign-up, and only there", async () => {
  const { transport, requests } = await fakeChabi();
  const fields = { team: "Research", badge: MOST, least: -MOST, remote: false, note: null, left_out: undefined };
  await signUp(transport, given({ fields }));
  assert.deepEqual(requests.map((r) => r.op), ["register/start", "register/finish"]);
  assert.equal(JSON.stringify(requests[0].body.fields), `{"team":"Research","badge":${MOST},"least":-${MOST},"remote":false,"note":null}`);
  assert.equal("fields" in requests[1].body, false);

  requests.length = 0;
  for (const [i, none] of [undefined, {}, { team: undefined }].entries()) await signUp(transport, given({ email: `${i}@example.com`, fields: none }));
  for (const { body } of requests) assert.equal("fields" in body, false);
});

test("fetchTransport sends fields as JSON, under any name", async () => {
  const sent = [];
  const t = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async (_url, init) => (sent.push(init.body), new Response("{}", { status: 500 })) });
  const fields = JSON.parse(`{"constructor":"a","__proto__":"b","badge":${MOST}}`);
  await rejection(signUp(t, given({ fields })));
  const body = JSON.parse(sent[0]);
  assert.equal(JSON.stringify(body.fields), JSON.stringify(fields));
  assert.equal(body.client_id, "c");
});

test("a value that cannot be sent as it is, is refused before a request, by its name only", async () => {
  const { transport, requests } = await fakeChabi();
  for (const value of [NaN, Infinity, MOST + 1, -MOST - 1, 5n, Symbol(MARKER), () => MARKER, [MARKER], { a: MARKER }, new String(MARKER)]) {
    const error = await rejection(signUp(transport, given({ fields: { ok: 1, badge: value } })));
    assert.ok(error instanceof ChabiOpaqueError);
    assert.deepEqual([error.status, error.code], [400, "invalid_input"]);
    assert.match(error.message, /^fields\.badge /);
    assertClean(error, MARKER, "9007199254740992", "NaN", "Infinity");
    const unnamed = await rejection(signUp(transport, given({ fields: { [`${MARKER} x`]: value } })));
    assert.match(unnamed.message, /^A value in fields /);
    assertClean(unnamed, MARKER);
  }
  for (const fields of [null, MARKER, 7, [MARKER], new Map([["team", MARKER]])]) {
    const error = await rejection(signUp(transport, given({ fields })));
    assert.equal(error.code, "invalid_input");
    assertClean(error, MARKER);
  }
  assert.equal(requests.length, 0);
  // Every other rule is the server's.
  await signUp(transport, given({ fields: { half: 1.5, Name: "" } }));
  assert.deepEqual({ ...requests[0].body.fields }, { half: 1.5, Name: "" });
});

test("no error shows a value, also when the answer repeats the request", async () => {
  for (const [name, value] of Object.entries({ team: MARKER, email: 'a "b"/\u00e9&MARKER', half: "\ud800MARKER" })) {
    const said = String(value);
    const ascii = JSON.stringify(said).slice(1, -1).replace(/[^\x00-\x7f]|&/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`).replaceAll("/", "\\/");
    const errors = [
      ...[said, said.toLowerCase(), ascii, encodeURIComponent(said.toWellFormed()), encodeURIComponent(ascii), `%ff${encodeURIComponent(said.toWellFormed())}`, `\\${ascii}`, new URLSearchParams([["", said]]).toString().slice(1)].map((text) => ({ code: "invalid_input", message: `read ${text}: no` })),
      { code: "invalid_input", message: "m", details: { [`fields.${name}`]: `not ${said}` } },
      { code: said, message: "m" },
      { code: `it was ${said}`, message: "m" },
    ];
    for (const error of errors) {
      const t = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async () => new Response(JSON.stringify({ error }), { status: 400 }) });
      const got = await rejection(signUp(t, given({ fields: { [name]: value } })));
      assert.ok(got instanceof ChabiOpaqueError);
      assert.equal(got.status, 400);
      assertClean(got, said, "MARKER", ascii);
    }
  }
  // What repeats nothing stays, and details are a property to read.
  const error = { code: "validation_failed", message: "request validation failed", details: { "fields.team": "is required" } };
  const t = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async () => new Response(JSON.stringify({ error }), { status: 400 }) });
  const got = await rejection(signUp(t, given({ fields: { team: MARKER } })));
  assert.deepEqual([got.code, got.message, got.details["fields.team"]], ["validation_failed", "request validation failed", "is required"]);
  const down = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async (_url, init) => { throw new TypeError(`cannot send ${init.body}`); } });
  assertClean(await rejection(signUp(down, given({ fields: { team: MARKER } }))), MARKER);
});

/** The cases that the tests of the SDKs read too. */
const SHARED = JSON.parse(readFileSync(new URL("../../../testdata/cases.json", import.meta.url), "utf8")).fields;

test("the shared cases of fields are there", () => {
  for (const section of ["repeats", "bodies"]) assert.ok(Array.isArray(SHARED?.[section]) && SHARED[section].length > 0, section);
});

test("the shared messages that repeat a value", async (t) => {
  const HIDDEN = "The message of this error repeats a value of the request and is not shown.";
  const calls = [
    ...(SHARED?.repeats ?? []).map(({ fields, ...one }) => ({ ...one, call: (transport) => signUp(transport, given({ fields })) })),
    // signUp sends `fields` in this spelling only, but a transport can be called with any body.
    ...(SHARED?.bodies ?? []).map(({ body, ...one }) => ({ ...one, call: (transport) => transport("register/start", body) })),
  ];
  for (const { name, text, call } of calls) {
    await t.test(name, async () => {
      const answer = async () => new Response(JSON.stringify({ error: { code: "invalid_input", message: text } }), { status: 400 });
      const error = await rejection(call(fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: answer })));
      assert.deepEqual([error.code, error.message], ["invalid_input", HIDDEN]);
    });
  }
});
