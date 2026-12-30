// User fields: what the clients send, what they give back, and what they never show.
import { test } from "node:test";
import assert from "node:assert/strict";
import { sign as signBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { ChabiApiError, ChabiError, ChabiUnavailableError, Codes, TokenError } from "../dist/index.js";
import { PublicClient } from "../dist/client.js";
import { ConfidentialClient } from "../dist/server.js";
import { createVerifier } from "../dist/verify.js";
import { ADMIN_TOKEN, SIGN_UP_FIELDS, startFakeChabi } from "./fake-chabi.mjs";

const SECRET = "SECRET-MARKER";
const MARKER = "VALUE-MARKER";
const MOST = 9007199254740991; // 2^53 - 1
const VALUES = { team: "Research", empty: "", badge: MOST, least: -MOST, zero: 0, remote: false, newsletter: true };
/** Names that every object with a prototype has, or sets it. The server allows the first. */
const INHERITED = '{"constructor":"a","__proto__":"b","toString":7,"hasOwnProperty":true}';
const REGISTER = "/api/v1/auth/register";
const ME = "/api/v1/users/me";
const SIGN_UP = "/api/v1/auth/sign-up-fields";

/** The same members in an object without a prototype, as the SDK gives them. */
const bare = (members = {}) => Object.defineProperties(Object.create(null), Object.getOwnPropertyDescriptors(members));
const account = (extra = {}) => ({ email: "new@example.com", password: "a long enough password", ...extra });

/** Runs `run` with each of the two clients, each on a fake of its own. */
async function withClients(run) {
  for (const clientSecret of [undefined, SECRET]) {
    const chabi = await startFakeChabi({ clientSecret });
    const options = { baseUrl: chabi.url, clientId: chabi.clientId };
    try {
      await run(chabi, clientSecret === undefined ? new PublicClient(options) : new ConfidentialClient({ ...options, clientSecret }));
    } finally {
      await chabi.close();
    }
  }
}

/** Both clients, with their answers from `fetch`. */
const over = (fetch) => {
  const options = { baseUrl: "https://id.example.com", clientId: "app_test", fetch };
  return [new PublicClient(options), new ConfidentialClient({ ...options, clientSecret: SECRET })];
};
const answered = (data) => over(async () => new Response(JSON.stringify({ data })));

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** Every form that a logger could print. `details` of an error is a property to read, and is in none of them. */
const printed = (value) => [String(value), JSON.stringify(value), JSON.stringify({ ...value }), inspect(value, { depth: Infinity }), String(value.stack)];

function assertClean(value, ...markers) {
  for (const text of printed(value)) {
    for (const marker of markers) assert.equal(text.toLowerCase().includes(String(marker).toLowerCase()), false, `${marker} in ${text}`);
  }
}

test("fields go with the registration and come back with their types", () =>
  withClients(async (chabi, client) => {
    const user = await client.register(account({ fields: VALUES }));
    assert.deepEqual(chabi.requests.at(-1).body.fields, VALUES);
    assert.deepEqual(user.fields, bare(VALUES));
    const tokens = await client.login(account());
    assert.deepEqual(tokens.user.fields, bare(VALUES));
    const profile = await client.profile(tokens.accessToken);
    assert.deepEqual(profile.fields, bare(VALUES));
    assert.equal(profile.fields.badge, MOST);
    assert.equal(profile.raw.fields.badge, MOST);
  }));

test("without fields nothing is sent, and an answer without them gives an empty object", () =>
  withClients(async (chabi, client) => {
    for (const fields of [undefined, {}, { team: undefined }]) {
      await client.register({ ...account({ fields }), email: `${Math.random()}@example.com` });
      const { body } = chabi.requests.at(-1);
      assert.equal("fields" in body, false);
    }
    for (const fields of [undefined, null, {}]) {
      const { user, tokens } = await signIn(chabi, client, fields);
      assert.deepEqual([user.fields, tokens.user.fields], [bare(), bare()]);
      chabi.alterNext(ME, (data) => ({ ...data, fields }));
      assert.deepEqual((await client.profile(tokens.accessToken)).fields, bare());
      chabi.alterNext(ME, (data) => ({ ...data, fields }));
      assert.deepEqual((await client.updateProfile(tokens.accessToken, { name: "Ada" })).fields, bare());
    }
  }));

/** Registers and signs in a user, with `fields` in place of those of both answers. */
async function signIn(chabi, client, fields) {
  const given = { ...account(), email: `${Math.random()}@example.com` };
  chabi.alterNext(REGISTER, (data) => ({ ...data, fields }));
  const user = await client.register(given);
  chabi.alterNext("/api/v1/auth/login", (data) => ({ ...data, user: { ...data.user, fields } }));
  return { user, tokens: await client.login(given) };
}

test("updateProfile changes what is given, and null clears a field", () =>
  withClients(async (chabi, client) => {
    await client.register(account({ name: "New", fields: VALUES }));
    const { accessToken } = await client.login(account());
    const profile = await client.updateProfile(accessToken, { fields: { team: null, badge: -1, remote: undefined } });
    const { method, url, body, headers } = chabi.requests.at(-1);
    assert.deepEqual([method, url, body], ["PATCH", ME, { fields: { team: null, badge: -1 } }]);
    assert.equal(headers.authorization, `Bearer ${accessToken}`);
    const { team, ...rest } = VALUES;
    assert.deepEqual(profile.fields, bare({ ...rest, badge: -1 }));
    assert.deepEqual([profile.name, profile.roles, profile.permissions], ["New", [], []]);

    const renamed = await client.updateProfile(accessToken, { name: "Ada", email: "x@example.com" });
    assert.deepEqual(chabi.requests.at(-1).body, { name: "Ada" });
    assert.deepEqual([renamed.name, renamed.fields], ["Ada", profile.fields]);
    await client.updateProfile(accessToken, { name: "x", fields: { team: undefined } });
    assert.deepEqual(chabi.requests.at(-1).body, { name: "x" });
    await client.updateProfile(accessToken, { name: "" });
    assert.deepEqual(chabi.requests.at(-1).body, { name: "" });

    // That there is nothing to change is for Chabi to say.
    const empty = await rejection(client.updateProfile(accessToken, {}));
    assert.ok(empty instanceof ChabiApiError && empty.code === "validation_failed");

    const before = chabi.requests.length;
    for (const [token, given] of [["", { name: "x" }], [undefined, { name: "x" }], [accessToken, undefined], [accessToken, { name: null }], [accessToken, { name: 7 }]]) {
      assert.ok((await rejection(client.updateProfile(token, given))) instanceof TypeError);
    }
    assert.equal(chabi.requests.length, before);
  }));

test("a value that cannot be sent as it is, is refused before a request, by its name only", () =>
  withClients(async (chabi, client) => {
    class Text { toJSON() { return MARKER; } }
    const refused = [NaN, Infinity, -Infinity, MOST + 1, -MOST - 1, 1e300, 9007199254740993n, 5n, Symbol(MARKER), () => MARKER, [MARKER], { a: MARKER }, new Date(), new Text(), new String(MARKER)];
    for (const value of refused) {
      for (const call of [(fields) => client.register(account({ fields })), (fields) => client.updateProfile("a.b.c", { fields })]) {
        const error = await rejection(call({ good: 1, badge: value }));
        assert.ok(error instanceof TypeError && !(error instanceof ChabiError), String(error));
        assert.match(error.message, /^fields\.badge /);
        assertClean(error, MARKER, "9007199254740993", "9007199254740992", "1e300", "NaN", "Infinity");
        // A name that no field can have may be anything, so it is not repeated.
        const unnamed = await rejection(call({ [`${MARKER} x`]: value }));
        assert.match(unnamed.message, /^a value in fields /);
        assertClean(unnamed, MARKER);
      }
    }
    for (const fields of [null, MARKER, 7, true, [MARKER], new Map([["team", MARKER]]), new Date(), () => MARKER]) {
      const error = await rejection(client.register(account({ fields })));
      assert.ok(error instanceof TypeError);
      assert.match(error.message, /^fields must be /);
      assertClean(error, MARKER);
    }
    assert.equal(chabi.requests.length, 0);

    // Every other rule is Chabi's: these go out as they are.
    const odd = { half: 1.5, small: 1e-7, Name: "x", "": "y", half_a_pair: "\ud800" };
    chabi.alterNext(REGISTER, (data) => ({ ...data, fields: {} }));
    await client.register(account({ fields: odd }));
    assert.deepEqual(chabi.requests.at(-1).body.fields, odd);
    await client.register({ ...account({ fields: bare({ team: "x" }) }), email: "other@example.com" });
    assert.deepEqual(chabi.requests.at(-1).body.fields, { team: "x" });
  }));

test("the values that were checked are the ones that are sent", async () => {
  let sent;
  for (const client of over(async (_url, init) => ((sent = JSON.parse(init.body)), new Response("{}", { status: 500 })))) {
    let reads = 0;
    const fields = { get badge() { return reads++ === 0 ? 7 : NaN; } };
    await rejection(client.register(account({ fields })));
    assert.deepEqual([reads, sent.fields], [1, { badge: 7 }]);
  }
});

test("a name that objects inherit is a name like any other", () =>
  withClients(async (chabi, client) => {
    const plain = await client.register(account());
    for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty"]) assert.equal(plain.fields[name], undefined, name);

    const fields = JSON.parse(INHERITED);
    const user = await client.register({ ...account({ fields }), email: "other@example.com" });
    assert.equal(JSON.stringify(chabi.requests.at(-1).body.fields), INHERITED);
    for (const got of [user.fields, (await client.login({ ...account(), email: "other@example.com" })).user.fields]) {
      assert.equal(JSON.stringify(got), INHERITED);
      assert.equal(Object.getPrototypeOf(got), null);
      assert.equal(got.__proto__, "b");
      assert.equal(got.constructor, "a");
    }
    assert.equal({}.toString === Object.prototype.toString && Object.prototype.constructor === Object, true);
  }));

/** The cases that the tests of the Go and the Python SDK read too. `malformed` has JSON texts, which go out as they are: JSON.parse would round some of the numbers first. */
const SHARED = JSON.parse(readFileSync(new URL("../../../testdata/cases.json", import.meta.url), "utf8")).fields;

test("the shared cases of fields are there", () => {
  for (const section of ["malformed", "repeats", "bodies", "request_ids"]) assert.ok(Array.isArray(SHARED?.[section]) && SHARED[section].length > 0, section);
});

/** Numbers that JSON.parse has rounded: each has a neighbour that it also reads as this one. The shared cases have none so close to the limit. */
const ROUNDED = ['{"badge":9007199254740993}', '{"ok":1,"badge":-9007199254740992}'];
const MALFORMED = [...(SHARED?.malformed ?? []), ...ROUNDED];

test("an answer whose fields are not values is refused", async (t) => {
  for (const fields of MALFORMED) {
    await t.test(fields, async () => {
      const user = `{"id":"u-1","email":"ada@example.com","fields":${fields}}`;
      const from = (data) => over(async () => new Response(`{"data":${data}}`));
      const calls = from(user).flatMap((client) => [() => client.register(account()), () => client.profile("a.b.c"), () => client.updateProfile("a.b.c", { name: "x" })]);
      calls.push(...from(`{"access_token":"a.b.c","expires_in":60,"user":${user}}`).map((client) => () => client.login(account())));
      calls.push(() => from(`[${user}]`)[1].listGroupMembers(ADMIN_TOKEN, "t", "g"));
      for (const call of calls) {
        const error = await rejection(call());
        assert.ok(error instanceof ChabiUnavailableError, String(error));
        assert.equal(error.code, "invalid_response");
        assert.match(error.message, /: fields is missing or of the wrong type$/);
        assertClean(error, "MARKER", "9007199254740992");
      }
    });
  }
  const members = await answered([{ id: "u-1", email: "ada@example.com", fields: VALUES }, { id: "u-2", email: "x@example.com" }])[1].listGroupMembers(ADMIN_TOKEN, "t", "g");
  assert.deepEqual(members.map((member) => member.fields), [bare(VALUES), bare()]);
});

test("a token whose fields are not values is refused", async (t) => {
  const chabi = await startFakeChabi();
  try {
    const verifier = createVerifier({ issuer: chabi.issuer, audience: chabi.clientId, now: () => Date.now() + 1000 });
    /** A token of the fake with `fields` in its payload as this text, signed again. */
    const withFields = async (fields, claims) => {
      const [header, payload] = (await chabi.signAccessToken(claims)).split(".");
      const text = Buffer.from(payload, "base64url").toString().replace(/\}$/, () => `,"fields":${fields}}`);
      const input = `${header}.${Buffer.from(text).toString("base64url")}`;
      return `${input}.${signBytes("sha256", Buffer.from(input), chabi.keys[0].privateKey).toString("base64url")}`;
    };
    // The control: what is refused below is the fields, and not the way the token was made.
    assert.deepEqual((await verifier.verify(await withFields('{"badge":7}'))).fields, bare({ badge: 7 }));
    for (const fields of MALFORMED) {
      await t.test(fields, async () => {
        // An expired one is not worth a refresh either.
        for (const claims of [{}, { exp: Math.floor(Date.now() / 1000) - 60 }]) {
          const error = await rejection(verifier.verify(await withFields(fields, claims)));
          assert.ok(error instanceof TokenError, String(error));
          assert.deepEqual([error.code, error.reason], ["invalid_token", "claims"]);
          assertClean(error, "MARKER", "9007199254740992");
        }
      });
    }
  } finally {
    await chabi.close();
  }
});

test("the shared messages that repeat a value of a registration", async (t) => {
  for (const { name, fields, text } of SHARED?.repeats ?? []) {
    await t.test(name, async () => {
      for (const client of over(async () => new Response(JSON.stringify({ error: { code: "invalid_input", message: text } }), { status: 400 }))) {
        const error = await rejection(client.register(account({ fields })));
        assert.deepEqual([error.code, error.message], ["invalid_input", "status 400; the message repeats a secret of the request and is not shown"]);
      }
    });
  }
});

test("the shared bodies whose member is spelled in another way", async (t) => {
  for (const { name, body, text } of SHARED?.bodies ?? []) {
    await t.test(name, async () => {
      for (const client of over(async () => new Response(JSON.stringify({ error: { code: "invalid_input", message: text } }), { status: 400 }))) {
        for (const bearer of [undefined, "a.b.c"]) {
          const error = await rejection(client.request("PATCH", "/x", { bearer, body }));
          assert.deepEqual([error.code, error.message], ["invalid_input", "status 400; the message repeats a secret of the request and is not shown"]);
        }
      }
    });
  }
});

test("the shared request IDs", async (t) => {
  for (const { name, fields, request_id: id, shown } of SHARED?.request_ids ?? []) {
    await t.test(name, async () => {
      const error = { code: "invalid_input", message: "m" };
      for (const [answer, headers] of [[{ error, meta: { request_id: id } }, {}], [{ error }, { "X-Request-ID": id }]]) {
        for (const client of over(async () => new Response(JSON.stringify(answer), { status: 400, headers }))) {
          assert.equal((await rejection(client.register(account({ fields })))).requestId, shown ? id : undefined);
        }
      }
    });
  }
});

test("signUpFields gives what a form needs", () =>
  withClients(async (chabi, client) => {
    assert.deepEqual(await client.signUpFields(), [
      { name: "team", label: "Team", type: "string", options: ["Research", "Sales"], maxLength: 40, requiredAtSignUp: true, raw: SIGN_UP_FIELDS[0] },
      { name: "badge", label: "Badge", type: "integer", options: [], maxLength: 0, requiredAtSignUp: false, raw: SIGN_UP_FIELDS[1] },
    ]);
    const { method, url, headers } = chabi.requests.at(-1);
    if (client instanceof PublicClient) {
      assert.deepEqual([method, url, headers.authorization], ["GET", `${SIGN_UP}?client_id=${chabi.clientId}`, undefined]);
    } else {
      // The secret goes in the header: URLs end up in logs.
      assert.deepEqual([method, url], ["GET", SIGN_UP]);
      assert.equal(headers.authorization, `Basic ${Buffer.from(`${chabi.clientId}:${SECRET}`).toString("base64")}`);
    }
  }));

test("the client ID is one value of the query", async () => {
  const seen = [];
  const fetch = async (url) => (seen.push(url.search), new Response('{"data":[]}'));
  assert.deepEqual(await new PublicClient({ baseUrl: "https://id.example.com", clientId: "a&b=c#d/../é", fetch }).signUpFields(), []);
  assert.deepEqual([...new URLSearchParams(seen[0])], [["client_id", "a&b=c#d/../é"]]);
});

test("an answer about sign-up fields has to be one", async () => {
  const good = SIGN_UP_FIELDS[0];
  const wrong = [null, {}, MARKER, [null], [MARKER]];
  for (const name of ["name", "label", "type", "max_length", "required_at_sign_up"]) for (const value of [undefined, null, [MARKER]]) wrong.push([{ ...good, [name]: value }]);
  wrong.push([{ ...good, options: MARKER }], [{ ...good, options: [7] }], [{ ...good, required_at_sign_up: "true" }], [{ ...good, max_length: "4" }]);
  for (const data of wrong) {
    for (const client of answered(data)) {
      const error = await rejection(client.signUpFields());
      assert.ok(error instanceof ChabiUnavailableError, JSON.stringify(data));
      assert.equal(error.code, "invalid_response");
      assertClean(error, MARKER);
    }
  }
});

test("no error shows a value, also when the answer repeats the request", async () => {
  const cases = { team: MARKER, badge: MOST, remote: true };
  for (const [name, value] of Object.entries(cases)) {
    const said = String(value);
    const answers = [
      { error: { code: "invalid_input", message: `fields.${name}: ${said} is wrong` }, meta: { request_id: said } },
      { error: { code: "invalid_input", message: "m", details: { [`fields.${name}`]: `not ${said}` } } },
      { error: { code: said, message: "m" } },
      { error: "invalid_input", error_description: JSON.stringify({ fields: { [name]: value } }) },
    ];
    for (const answer of answers) {
      for (const client of over(async () => new Response(JSON.stringify(answer), { status: 400, headers: { "X-Request-ID": said } }))) {
        for (const call of [() => client.register(account({ fields: { [name]: value } })), () => client.updateProfile("a.b.c", { fields: { [name]: value } }), () => client.request("PATCH", "/x", { bearer: "a.b.c", body: { fields: { [name]: value } } })]) {
          const error = await rejection(call());
          assert.ok(error instanceof ChabiApiError, String(error));
          assertClean(error, said);
        }
      }
    }
  }
  // The names are shown, and so is what is no value.
  const [client] = over(async () => new Response('{"error":{"code":"validation_failed","message":"fields.team is Ada\'s","details":{"fields.team":"is required"}}}', { status: 400 }));
  const error = await rejection(client.register(account({ name: "Ada", fields: { team: MARKER } })));
  assert.deepEqual([error.message, error.details["fields.team"]], ["fields.team is Ada's", "is required"]);

  for (const broken of over(async (_url, init) => { throw new TypeError(`cannot send ${init.body}`); })) {
    assertClean(await rejection(broken.register(account({ fields: { team: MARKER } }))), MARKER);
  }
});

test("a client that was used shows no value", () =>
  withClients(async (chabi, client) => {
    const fields = { team: MARKER, badge: MOST };
    await client.register(account({ fields }));
    const tokens = await client.login(account());
    await client.updateProfile(tokens.accessToken, { fields });
    await client.profile(tokens.accessToken);
    assertClean(client, MARKER, MOST);
    if (client instanceof PublicClient) {
      const session = client.session();
      await session.adopt(tokens);
      assertClean(session, MARKER, MOST);
    }
  }));

test("the codes of user fields", () => {
  assert.deepEqual([Codes.userFieldLimitReached, Codes.userFieldInToken], ["user_field_limit_reached", "user_field_in_token"]);
});

test("a token gives its fields, and one without them an empty object", async () => {
  const chabi = await startFakeChabi();
  try {
    const verifier = createVerifier({ issuer: chabi.issuer, audience: chabi.clientId, now: () => Date.now() + 1000 });
    const verify = async (fields) => verifier.verify(await chabi.signAccessToken({ fields }));
    const claims = await verify(VALUES);
    assert.deepEqual(claims.fields, bare(VALUES));
    assert.deepEqual(claims.raw.fields, VALUES);
    assert.ok(Object.isFrozen(claims.fields));
    for (const none of [undefined, null, {}]) {
      const { fields } = await verify(none);
      assert.deepEqual(fields, bare());
      assert.ok(Object.isFrozen(fields));
      assert.equal(fields.constructor, undefined);
    }
    assert.equal(JSON.stringify((await verify(JSON.parse(INHERITED))).fields), INHERITED);

  } finally {
    await chabi.close();
  }
});
