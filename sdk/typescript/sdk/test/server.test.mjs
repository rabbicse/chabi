import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError, MfaRequiredError, VERSION } from "../dist/index.js";
import { createPkce } from "../dist/client.js";
import { ConfidentialClient } from "../dist/server.js";
import * as serverEntry from "../dist/server.js";
import * as browserEntry from "../dist/server.browser.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const REDIRECT = "https://app.example.com/callback";
const LOGIN = "/api/v1/auth/login";
const INTROSPECT = "/api/v1/auth/introspect";
const AUTHORIZE = "/api/v1/oauth/authorize";
const TOKEN = "/api/v1/oauth/token";
const ME = "/api/v1/users/me";
const SECRET = "SECRET-MARKER";

/** Runs `run` with a fake Chabi that has a confidential application and a client on it, and closes the fake afterwards. */
async function withClient(run, { fake = {}, client = {} } = {}) {
  const chabi = await startFakeChabi({ clientSecret: SECRET, ...fake });
  try {
    return await run(chabi, new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: chabi.clientSecret, ...client }));
  } finally {
    await chabi.close();
  }
}

/** The rejection of a promise, or a failed assertion when it resolves. */
async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

const password = (chabi, who = chabi.user) => ({ email: who.email, password: who.password });
const sent = (chabi, path) => chabi.requests.filter((r) => r.path === path);
const last = (chabi, path) => sent(chabi, path).at(-1);

/** What Chabi reads from a Basic header: the text before and after the first colon, as it is (net/http, Request.BasicAuth). */
function readBasic(header) {
  assert.match(header ?? "", /^Basic [A-Za-z0-9+/]+={0,2}$/);
  const text = Buffer.from(header.slice("Basic ".length), "base64").toString("utf8");
  const colon = text.indexOf(":");
  return { id: text.slice(0, colon), secret: text.slice(colon + 1) };
}

/** Fails when any form of the error that a logger could print holds one of the markers. */
function assertClean(error, ...markers) {
  const forms = [String(error), error.message, JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity, showHidden: true }), String(error.stack)];
  for (const marker of markers) {
    assert.ok(typeof marker === "string" && marker.length >= 6, "a marker is a string long enough to mean something");
    for (const form of forms) assert.equal(form.includes(marker), false, `${marker} in ${form}`);
  }
}

test("the confidential client authenticates with HTTP Basic", () =>
  withClient(async (chabi, client) => {
    const user = await client.register({ email: "new@example.com", password: "a long enough password", name: "New" });
    assert.equal(user.email, "new@example.com");
    const first = await client.login(password(chabi));
    assert.equal(first.user.id, chabi.user.id);
    const second = await client.refresh(first.refreshToken);
    assert.notEqual(second.refreshToken, first.refreshToken);
    assert.equal(await client.logout(second.refreshToken), undefined);
    const step = await rejection(client.login(password(chabi, chabi.mfaUser)));
    assert.ok(step instanceof MfaRequiredError);
    assert.equal((await client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode })).user.id, chabi.mfaUser.id);
    // A route the client has no method for is identified in the same way.
    assert.equal(typeof (await client.request("POST", LOGIN, { body: password(chabi) })).access_token, "string");

    assert.equal(chabi.requests.length, 7);
    for (const request of chabi.requests) {
      assert.deepEqual(readBasic(request.headers.authorization), { id: chabi.clientId, secret: SECRET }, request.path);
      assert.equal(Object.hasOwn(request.body, "client_secret"), false, request.path);
      assert.equal(Object.hasOwn(request.body, "client_id"), false, request.path);
    }
    assert.deepEqual(chabi.requests[1].body, password(chabi));

    // A call of the user carries the user's token and not the application's secret.
    const { accessToken } = await client.login(password(chabi));
    assert.deepEqual((await client.profile(accessToken)).permissions, ["notes:read"]);
    assert.equal(last(chabi, ME).headers.authorization, `Bearer ${accessToken}`);
    await client.request("GET", ME, { bearer: accessToken });
    assert.equal(last(chabi, ME).headers.authorization, `Bearer ${accessToken}`);
    await rejection(client.request("GET", ME, { identify: false }));
    assert.equal(last(chabi, ME).headers.authorization, undefined);

    const other = new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: "not the secret" });
    const refused = await rejection(other.login(password(chabi)));
    assert.ok(refused instanceof ChabiApiError);
    assert.equal(refused.code, "invalid_client");
  }));

test("HTTP Basic carries the client ID and the secret as Chabi reads them", async () => {
  // Chabi takes the text before the first colon as the ID and the rest as the secret, and decodes nothing.
  for (const [clientId, clientSecret] of [
    ["app_test", "with:colons:in:it"],
    ["app_test", "%41+%2B/=&? percent and plus"],
    ["app_test", " spaces kept "],
    ["app_t\u00e4st", "gr\u00fc\u00dfe-\u099a\u09be\u09ac\u09bf-\u{1f511}"],
    ["app_test", "\ufeffa byte order mark"],
    ["app_test", "x".repeat(8_000)],
  ]) {
    await withClient(
      async (chabi, client) => {
        await client.login(password(chabi));
        assert.deepEqual(readBasic(last(chabi, LOGIN).headers.authorization), { id: clientId, secret: clientSecret });
      },
      { fake: { clientId, clientSecret } },
    );
  }

  const options = { baseUrl: "https://id.example.com", clientId: "app_test", clientSecret: SECRET };
  assert.ok(new ConfidentialClient(options));
  // A colon in the ID would move its end; a lone surrogate has no UTF-8 form and would arrive as another
  // character; a control character has no place in Basic (RFC 7617) and is nearly always a line break
  // that came along from a file.
  for (const clientId of ["app:test", ":", "app\u0000", "app\n", "app\u007f", "app\u0085", "app\ud800", "", undefined, null, 7]) {
    assert.throws(() => new ConfidentialClient({ ...options, clientId }), (e) => e instanceof TypeError && /^clientId /.test(e.message), `clientId ${JSON.stringify(clientId)}`);
  }
  for (const clientSecret of [`${SECRET}\n`, `${SECRET}\r\n`, `\u0000${SECRET}`, `${SECRET}\u007f`, `${SECRET}\ud800`, `\udc00${SECRET}`, "", undefined, null, 7, [SECRET]]) {
    assert.throws(
      () => new ConfidentialClient({ ...options, clientSecret }),
      (e) => {
        assert.ok(e instanceof TypeError);
        assert.match(e.message, /^clientSecret /);
        assertClean(e, SECRET);
        return true;
      },
      `clientSecret ${JSON.stringify(clientSecret)}`,
    );
  }
  assert.throws(() => new ConfidentialClient(), TypeError);
  assert.throws(() => new ConfidentialClient({ ...options, baseUrl: "http://id.example.com" }), TypeError, "credentials are not sent over plain HTTP");
  assert.throws(() => new ConfidentialClient({ ...options, issuer: "" }), TypeError);
  for (const fetch of [null, 7, {}, "fetch"]) assert.throws(() => new ConfidentialClient({ ...options, fetch }), /^TypeError: fetch must be a function/);
});

test("the client secret stays in the Authorization header", async () => {
  const calls = [];
  const recording = (url, init) => {
    calls.push({ url: String(url), headers: { ...init.headers }, body: init.body });
    return fetch(url, init);
  };
  const errors = [];
  const basic = Buffer.from(`app_test:${SECRET}`).toString("base64");

  const client = await withClient(
    async (chabi, client) => {
      const forwarded = { ip: "203.0.113.9", userAgent: "UA" };
      await client.register({ email: "new@example.com", password: "a long enough password" }, { forwarded });
      const first = await client.login(password(chabi), { forwarded });
      const second = await client.refresh(first.refreshToken);
      await client.profile(second.accessToken);
      await client.introspect(second.accessToken);
      await client.clientCredentials();
      const step = await rejection(client.login(password(chabi, chabi.mfaUser)));
      errors.push(step);
      await client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode });
      const pkce = await createPkce();
      const { code } = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce });
      await client.exchangeCode({ code, redirectUri: REDIRECT, verifier: pkce.verifier });
      await client.request("POST", LOGIN, { body: password(chabi) });
      await client.request("GET", ME, { bearer: second.accessToken });
      await client.logout(second.refreshToken);

      // Failing calls: an error answer in each of the two shapes, an answer that is not one, a redirect.
      errors.push(await rejection(client.login({ email: "ada@example.com", password: "not the password" })));
      errors.push(await rejection(client.exchangeCode({ code: "spent", redirectUri: REDIRECT, verifier: pkce.verifier })));
      errors.push(await rejection(client.request("GET", "/garbage")));
      chabi.redirectNext(LOGIN, 307, "http://127.0.0.1:9/elsewhere");
      errors.push(await rejection(client.login(password(chabi))));
      assert.equal(calls.length, chabi.requests.length);
      return client;
    },
    { client: { fetch: recording } },
  );
  // The fake has stopped.
  errors.push(await rejection(client.login({ email: "ada@example.com", password: "a password" })));
  errors.push(await rejection(client.introspect("a token")));
  assert.ok(errors.at(-1) instanceof ChabiUnavailableError);
  assert.equal(errors.at(-1).code, "unavailable");
  // A fetch whose own error quotes the header it was given.
  const quoting = new ConfidentialClient({
    baseUrl: "https://id.example.com",
    clientId: "app_test",
    clientSecret: SECRET,
    fetch: async (_url, init) => {
      throw new TypeError(`cannot send ${init.headers.Authorization} for ${SECRET}`);
    },
  });
  errors.push(await rejection(quoting.clientCredentials()));

  assert.equal(calls.length, 19);
  let authenticated = 0;
  for (const { url, headers, body } of calls) {
    for (const marker of [SECRET, basic]) {
      assert.equal(url.includes(marker), false, url);
      assert.equal(String(body).includes(marker), false, url);
    }
    assert.doesNotMatch(String(body), /client_?secret/i, url);
    for (const [name, value] of Object.entries(headers)) {
      if (name === "Authorization" && value === `Basic ${basic}`) authenticated++;
      else assert.equal(value.includes(SECRET) || value.includes(basic), false, `${name} of ${url}`);
    }
  }
  assert.equal(authenticated, calls.length - 3, "every call but the two of the user and authorize");

  assert.equal(errors.length, 8);
  for (const error of errors) assertClean(error, SECRET, basic);

  // The client itself, in every form it could be printed in.
  const shown = { baseUrl: JSON.parse(JSON.stringify(client)).baseUrl, clientId: "app_test" };
  assert.match(shown.baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.deepEqual(JSON.parse(JSON.stringify(client)), shown);
  assert.equal(inspect(client), inspect(shown));
  const deep = { depth: Infinity, showHidden: true };
  const forms = [
    String(client), JSON.stringify(client), JSON.stringify({ client }), JSON.stringify({ ...client }), JSON.stringify(Object.getOwnPropertyDescriptors(client)),
    inspect(client, { depth: 5, showHidden: true }), inspect(client, { ...deep, customInspect: false }), inspect({ client }, deep), inspect({ ...client }, deep),
  ];
  for (const form of forms) {
    for (const marker of [SECRET, basic]) assert.equal(form.includes(marker), false, form);
  }
});

test("a call with the client secret does not follow a redirect", () =>
  withClient(async (chabi, client) => {
    const other = await startFakeChabi(); // the same host, another port: another origin
    try {
      const count = chabi.requests.length;
      const calls = { [LOGIN]: () => client.login(password(chabi)), [TOKEN]: () => client.clientCredentials(), [INTROSPECT]: () => client.introspect("TOKEN-MARKER") };
      for (const status of [301, 302, 303, 307, 308]) {
        for (const [path, call] of Object.entries(calls)) {
          chabi.redirectNext(path, status, `${other.url}${path}?code=LOCATION-MARKER`);
          const error = await rejection(call());
          assert.ok(error instanceof ChabiUnavailableError, `${status} ${path}: ${error}`);
          assert.equal(error.code, "unavailable");
          assert.match(error.message, /redirect/);
          assertClean(error, SECRET, "LOCATION-MARKER", "TOKEN-MARKER", new URL(other.url).host);
          assert.deepEqual(readBasic(last(chabi, path).headers.authorization), { id: chabi.clientId, secret: SECRET });
        }
      }
      assert.equal(chabi.requests.length, count + 15);
      assert.equal(other.requests.length, 0, "the other server was not called at all");
    } finally {
      await other.close();
    }
  }));

test("a request body cannot carry the client secret", () =>
  withClient(async (chabi, client) => {
    const { accessToken } = await client.login(password(chabi));
    const count = chabi.requests.length;
    const bodies = {
      "the documented name": { client_secret: "ANOTHER-MARKER" },
      "another case": { Client_Secret: "ANOTHER-MARKER" },
      "a long s": { "client_\u017fecret": "ANOTHER-MARKER" },
      "the camelCase name": { clientSecret: "ANOTHER-MARKER" },
      "the name of the single sign-on routes": { sign_in_client_secret: "ANOTHER-MARKER" },
      "its own toJSON": { toJSON: () => ({ client_secret: "ANOTHER-MARKER" }) },
      "this client's secret under another name": { sign_in_client_secret: SECRET },
      "this client's secret further down": { deep: [{ er: SECRET }] },
      "this client's secret as a name": { [SECRET]: 1 },
      "this client's secret alone": SECRET,
    };
    for (const options of [{}, { identify: false }, { bearer: accessToken }]) {
      for (const [what, body] of Object.entries(bodies)) {
        const refused = await rejection(client.request("POST", LOGIN, { body, ...options }));
        assert.ok(refused instanceof TypeError, `${what}: ${refused}`);
        assertClean(refused, SECRET, "ANOTHER-MARKER");
      }
    }
    assert.equal(chabi.requests.length, count, "nothing was sent");
  }));

test("the confidential client refuses a browser", async () => {
  const options = { baseUrl: "https://id.example.com", clientId: "app_test", clientSecret: SECRET };
  const withGlobals = (globals, run) => {
    const before = Object.keys(globals).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
    for (const [name, value] of Object.entries(globals)) Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
    try {
      return run();
    } finally {
      for (const [name, descriptor] of before) {
        if (descriptor === undefined) delete globalThis[name];
        else Object.defineProperty(globalThis, name, descriptor);
      }
    }
  };
  const refusal = (e) => e instanceof Error && e.message === "@chabi/sdk/server holds a client secret and must not run in a browser" && !inspect(e).includes(SECRET);

  withGlobals({ window: {}, document: {} }, () => assert.throws(() => new ConfidentialClient(options), refusal));
  // One of the two is not a browser: older versions of Deno have a `window`, and a worker has neither but has `self`.
  for (const globals of [{}, { window: {} }, { document: {} }, { self: globalThis }, { window: undefined, document: undefined }]) {
    withGlobals(globals, () => assert.ok(new ConfidentialClient(options), Object.keys(globals).join()));
  }

  assert.throws(() => new browserEntry.ConfidentialClient(options), refusal);
  assert.throws(() => new browserEntry.RefreshGate({ refresh: async () => undefined }), refusal);
  for (const name of Object.keys(serverEntry)) assert.ok(Object.hasOwn(browserEntry, name), `the browser's stand-in exports ${name}`);
  assert.doesNotMatch(readFileSync(new URL("../dist/server.browser.js", import.meta.url), "utf8"), /^\s*(import|export .* from)\b/m, "the stand-in loads nothing");

  const { exports } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const conditions = Object.keys(exports["./server"]);
  assert.equal(exports["./server"].workerd, "./dist/server.js");
  assert.equal(exports["./server"].browser, "./dist/server.browser.js");
  assert.equal(exports["./server"].default, "./dist/server.js");
  // The first condition that a bundler knows wins. Wrangler asks for workerd, worker and browser, and what it builds runs on a server.
  assert.ok(conditions.indexOf("workerd") < conditions.indexOf("browser"));
  assert.ok(conditions.indexOf("browser") < conditions.indexOf("default"));
});

test("introspection reports the live state", () =>
  withClient(async (chabi, client) => {
    const tokens = await client.login(password(chabi));
    const live = await client.introspect(tokens.accessToken);
    assert.equal(live.active, true);
    assert.equal(live.sub, chabi.user.id);
    assert.equal(live.tid, "tenant-1");
    assert.equal(live.clientId, chabi.clientId);
    assert.equal(live.sid, tokens.sessionId);
    assert.equal(live.email, chabi.user.email);
    assert.equal(live.iss, chabi.issuer);
    assert.equal(live.exp - live.iat, 900);
    assert.deepEqual(live.roles, ["member"]);
    assert.deepEqual(live.permissions, ["notes:read"]);
    const asked = last(chabi, INTROSPECT);
    assert.equal(asked.method, "POST");
    assert.deepEqual(asked.body, { token: tokens.accessToken });
    assert.deepEqual(readBasic(asked.headers.authorization), { id: chabi.clientId, secret: SECRET });

    // What a later Chabi adds is kept as it came.
    chabi.alterNext(INTROSPECT, (data) => ({ ...data, amr: ["pwd"], roles: null }));
    const later = await client.introspect(tokens.accessToken);
    assert.deepEqual(later.raw.amr, ["pwd"]);
    assert.deepEqual(later.roles, []);

    const inactive = async (token, why) => {
      assert.deepEqual(await client.introspect(token), { active: false, roles: [], permissions: [], raw: { active: false } }, why);
    };
    await inactive("not a token", "garbage");
    await inactive(await chabi.signAccessToken({ sid: tokens.sessionId, tid: "tenant-2" }), "another tenant");
    await inactive(await chabi.signIdToken({ sid: tokens.sessionId }), "an ID token");

    // Chabi answers for every application of the tenant (src/internal/service/auth.go, Introspect):
    // whose token it is, is in clientId, and is for the caller to compare.
    const others = await client.introspect(await chabi.signAccessToken({ sid: tokens.sessionId, aud: ["app_other"], client_id: "app_other" }));
    assert.equal(others.active, true);
    assert.equal(others.clientId, "app_other");

    await client.logout(tokens.refreshToken);
    await inactive(tokens.accessToken, "after logout");

    const count = chabi.requests.length;
    for (const token of ["", undefined, ["TOKEN-MARKER"]]) {
      const error = await rejection(client.introspect(token));
      assert.ok(error instanceof TypeError);
      assertClean(error, "TOKEN-MARKER");
    }
    assert.equal(chabi.requests.length, count, "nothing was sent");
  }));

test("client credentials", () =>
  withClient(async (chabi, client) => {
    const tokens = await client.clientCredentials();
    assert.equal(tokens.accessToken, tokens.raw.access_token);
    assert.equal(tokens.tokenType, "Bearer");
    assert.equal(tokens.expiresIn, 900);
    assert.equal(Object.hasOwn(tokens, "refreshToken"), false);
    assert.equal(Object.hasOwn(tokens, "user"), false);
    const asked = last(chabi, TOKEN);
    assert.deepEqual(asked.body, { grant_type: "client_credentials" });
    assert.match(asked.headers["content-type"], /^application\/x-www-form-urlencoded/);
    assert.deepEqual(readBasic(asked.headers.authorization), { id: chabi.clientId, secret: SECRET });
    assert.equal((await client.introspect(tokens.accessToken)).sub, chabi.clientId);

    const other = new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: "not the secret" });
    const refused = await rejection(other.clientCredentials());
    assert.ok(refused instanceof ChabiApiError);
    assert.equal(refused.code, "invalid_client");
    assert.equal(refused.status, 401);
  }));

test("the user's address and agent are passed on", () =>
  withClient(async (chabi, client) => {
    const forwarded = { ip: "203.0.113.9", userAgent: "UA" };
    const own = `chabi-sdk-typescript/${VERSION}`;
    const seen = () => {
      const { headers } = chabi.requests.at(-1);
      return [headers["x-forwarded-for"], headers["user-agent"]];
    };

    // Every call that takes `forwarded` sends it, and every call without it names the SDK.
    const pkce = await createPkce();
    const codes = [];
    const authorize = async (call) => codes.push((await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce }, call)).code);
    let tokens = await client.login(password(chabi));
    let emails = 0;
    const calls = {
      register: (call) => client.register({ email: `new${emails++}@example.com`, password: "a long enough password" }, call),
      login: (call) => client.login(password(chabi), call),
      loginMfa: async (call) => {
        const { mfaToken } = await rejection(client.login(password(chabi, chabi.mfaUser)));
        return client.loginMfa({ mfaToken, mfaCode: chabi.mfaUser.mfaCode }, call);
      },
      refresh: async (call) => (tokens = await client.refresh(tokens.refreshToken, call)),
      profile: (call) => client.profile(tokens.accessToken, call),
      authorize,
      exchangeCode: (call) => client.exchangeCode({ code: codes.pop(), redirectUri: REDIRECT, verifier: pkce.verifier }, call),
      request: (call) => client.request("POST", LOGIN, { body: password(chabi) }, call),
      "request with bearer": (call) => client.request("GET", ME, { bearer: tokens.accessToken }, call),
      logout: (call) => client.logout(tokens.refreshToken, call),
    };
    for (const [name, call] of Object.entries(calls)) {
      await call({ forwarded });
      assert.deepEqual(seen(), ["203.0.113.9", "UA"], name);
      await call();
      assert.deepEqual(seen(), [undefined, own], name);
    }
    await client.introspect(tokens.accessToken);
    assert.deepEqual(seen(), [undefined, own], "introspect");
    await client.clientCredentials();
    assert.deepEqual(seen(), [undefined, own], "clientCredentials");

    // Either one alone; an agent the user did not send is not made up, and a long one is cut.
    const login = (given) => client.login(password(chabi), { forwarded: given });
    for (const ip of ["203.0.113.9", "0.0.0.0", "::1", "2001:db8::7", "2001:DB8:0:0:0:0:0:7", "::ffff:203.0.113.9"]) {
      await login({ ip });
      assert.deepEqual(seen(), [ip, own]);
    }
    await login({ userAgent: "Mozilla/5.0 (X; caf\u00e9)" });
    assert.deepEqual(seen(), [undefined, "Mozilla/5.0 (X; caf\u00e9)"]);
    for (const nothing of [{}, undefined, { ip: undefined, userAgent: undefined }, { userAgent: "" }]) {
      await login(nothing);
      assert.deepEqual(seen(), [undefined, own]);
    }
    await login({ userAgent: "a".repeat(513) });
    assert.equal(seen()[1], "a".repeat(512));

    // Chabi reads the text after the last comma of X-Forwarded-For, and ignores one that is not an
    // address: either would record another address than the one given here, so nothing but one address passes.
    const count = chabi.requests.length;
    const badAddresses = [
      "1.1.1.1\r\nX: y", "1.1.1.1\n", "\r1.1.1.1", "", " 1.1.1.1", "1.1.1.1, 2.2.2.2", "ADDRESS-MARKER", "1.1.1", "1.1.1.256", "01.1.1.1", "0x1.1.1.1",
      "1.1.1.1:80", "[::1]", "::1%eth0", "fe80::1%25eth0", ":::", "1:2:3:4:5:6:7:8:9", "::1]/ADDRESS-MARKER[", "12345::", "::01.1.1.1", 7, null, ["1.1.1.1"],
    ];
    for (const ip of badAddresses) {
      const error = await rejection(login({ ip }));
      assert.ok(error instanceof TypeError, `${JSON.stringify(ip)}: ${error}`);
      assert.match(error.message, /forwarded\.ip/);
      assertClean(error, "ADDRESS-MARKER");
    }
    for (const userAgent of ["AGENT-MARKER\r\nX: y", "AGENT-MARKER\n", "AGENT-MARKER\u0000", "AGENT-MARKER \u099a", `${"a".repeat(600)}\r\nX: AGENT-MARKER`, 7, null, ["AGENT-MARKER"]]) {
      const error = await rejection(login({ userAgent }));
      assert.ok(error instanceof TypeError, `${JSON.stringify(userAgent)}: ${error}`);
      assertClean(error, "AGENT-MARKER");
    }
    for (const wrong of ["203.0.113.9", null, 7]) assert.ok((await rejection(login(wrong))) instanceof TypeError);
    assert.equal(chabi.requests.length, count, "nothing was sent");
  }));

test("PKCE as a confidential application", () =>
  withClient(async (chabi, client) => {
    const pkce = await createPkce();
    const authorization = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce, scope: "openid email", nonce: "n-1" });
    assert.match(authorization.code, /^code_/);
    const asked = last(chabi, AUTHORIZE);
    // Chabi takes the client ID from the body of this route and reads no Basic header there, so the secret is not sent.
    assert.equal(asked.body.client_id, chabi.clientId);
    assert.equal(asked.headers.authorization, undefined);

    const tokens = await client.exchangeCode({ code: authorization.code, redirectUri: REDIRECT, verifier: pkce.verifier });
    assert.equal(tokens.scope, "openid email");
    const id = JSON.parse(Buffer.from(tokens.idToken.split(".")[1], "base64url"));
    assert.equal(id.token_use, "id");
    assert.equal(id.nonce, "n-1");
    const exchanged = last(chabi, TOKEN);
    assert.deepEqual(Object.keys(exchanged.body).sort(), ["code", "code_verifier", "grant_type", "redirect_uri"]);
    assert.equal(createHash("sha256").update(exchanged.body.code_verifier).digest("base64url"), asked.body.code_challenge);
    assert.deepEqual(readBasic(exchanged.headers.authorization), { id: chabi.clientId, secret: SECRET });

    const plain = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce });
    assert.equal((await client.exchangeCode({ code: plain.code, redirectUri: REDIRECT, verifier: pkce.verifier })).idToken, undefined);

    // The answer is checked as it is for a public application.
    chabi.alterNext(AUTHORIZE, (data) => ({ ...data, iss: "https://elsewhere.example.com" }));
    assert.equal((await rejection(client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce }))).code, "invalid_response");

    // An unknown application is a bad request here, not a failed authentication.
    const unknown = new ConfidentialClient({ baseUrl: chabi.url, clientId: "app_other", clientSecret: SECRET });
    const refused = await rejection(unknown.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce }));
    assert.deepEqual([refused.status, refused.code], [400, "invalid_client"]);
  }));
