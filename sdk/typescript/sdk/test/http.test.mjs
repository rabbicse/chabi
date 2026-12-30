import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createServer } from "node:net";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError } from "../dist/index.js";
import { createHttp, assertSecureUrl, isRedirect, MAX_BODY_BYTES } from "../dist/http.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const LOGIN = "/api/v1/auth/login";

/** Runs `run` against a fake Chabi and closes it afterwards. */
async function withFake(run) {
  const chabi = await startFakeChabi();
  try {
    return await run(chabi, createHttp({ baseUrl: chabi.url }));
  } finally {
    await chabi.close();
  }
}

const credentials = (chabi, password = chabi.user.password) => ({ client_id: chabi.clientId, email: chabi.user.email, password });

/** The rejection of a promise, or a failed assertion when it resolves. */
async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** A port on 127.0.0.1 that nothing listens on. */
async function closedPort() {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** A fetch that answers every request with one canned response. */
const canned = (body, init) => async () => new Response(body, init);

test("the envelope's data is returned", () =>
  withFake(async (chabi, http) => {
    assert.equal(http.origin, chabi.url);
    const data = await http.call("POST", LOGIN, { body: credentials(chabi) });
    assert.equal(typeof data.access_token, "string");
    assert.equal(data.token_type, "Bearer");
    assert.equal(data.user.email, chabi.user.email);
    assert.equal(data.meta, undefined);

    assert.equal(chabi.requests.length, 1);
    const seen = chabi.requests[0];
    assert.equal(seen.method, "POST");
    assert.equal(seen.path, LOGIN);
    assert.equal(seen.headers["content-type"], "application/json");
    assert.equal(seen.headers.accept, "application/json");
    assert.equal(seen.headers.authorization, undefined);
    assert.deepEqual(seen.body, credentials(chabi));

    // A base URL with trailing slashes is the same server.
    const slashed = createHttp({ baseUrl: `${chabi.url}//` });
    assert.equal(slashed.origin, chabi.url);
    const again = await slashed.call("POST", LOGIN, { body: credentials(chabi) });
    assert.equal(chabi.requests[1].path, LOGIN);

    // A bearer token and extra headers go out as headers; the core's own headers win.
    const me = await http.call("GET", "/api/v1/users/me", { bearer: again.access_token, headers: { "X-Forwarded-For": "203.0.113.7", Accept: "text/html" } });
    assert.equal(me.email, chabi.user.email);
    const meRequest = chabi.requests[2];
    assert.equal(meRequest.headers.authorization, `Bearer ${again.access_token}`);
    assert.equal(meRequest.headers["x-forwarded-for"], "203.0.113.7");
    assert.equal(meRequest.headers.accept, "application/json");
    assert.equal(meRequest.headers["content-type"], undefined);
  }));

test("a call is refused before it is sent when it is malformed", () =>
  withFake(async (chabi, http) => {
    await assert.rejects(http.call("POST", "api/v1/auth/login", { body: {} }), TypeError);
    await assert.rejects(http.call("POST", LOGIN, { body: {}, form: {} }), TypeError);
    await assert.rejects(http.call("POST", LOGIN, { bearer: "a", authorization: "Basic b" }), TypeError);
    await assert.rejects(http.call("GET", LOGIN, { body: {} }), TypeError);
    assert.equal(chabi.requests.length, 0);
    assert.throws(() => createHttp({ baseUrl: "not a url" }), TypeError);
    assert.throws(() => createHttp({ baseUrl: "https://id.example.com/?x=1" }), TypeError);
  }));

test("a path cannot leave the base URL's own path", async () => {
  const seen = [];
  const fetch = async (url) => {
    seen.push(String(url));
    return new Response('{"data":{}}');
  };
  for (const baseUrl of ["http://localhost/chabi", "http://localhost/chabi/"]) {
    const http = createHttp({ baseUrl, fetch });
    for (const path of [
      "/../admin", "/..", "/%2e%2e/admin", "/%2E./admin", "/.%2e/admin", "/x/../../admin", "/..\\admin", "/\\..\\..\\admin",
      "/../chabi-other/x", "/.\t./admin", "/../admin?x=/chabi/",
    ]) {
      const error = await rejection(http.call("GET", path));
      assert.ok(error instanceof TypeError, `${path}: ${error}`);
    }
    assert.deepEqual(seen, [], "nothing was sent");
    for (const [path, url] of [
      ["/api/v1/users/me", "http://localhost/chabi/api/v1/users/me"],
      ["/", "http://localhost/chabi/"],
      ["/b?next=/../x", "http://localhost/chabi/b?next=/../x"],
      ["/a..b/...", "http://localhost/chabi/a..b/..."],
    ]) {
      await http.call("GET", path);
      assert.equal(seen.pop(), url);
    }
  }
  assert.ok((await rejection(createHttp({ baseUrl: "http://localhost", fetch }).call("GET", "/a/../b"))) instanceof TypeError);
  assert.deepEqual(seen, [], "the rule does not depend on the base URL");
});

test("an envelope error becomes ChabiApiError", () =>
  withFake(async (chabi, http) => {
    const e = await rejection(http.call("POST", LOGIN, { body: credentials(chabi, "wrong password") }));
    assert.ok(e instanceof ChabiApiError);
    assert.equal(e.status, 401);
    assert.equal(e.code, "invalid_credentials");
    assert.equal(e.message, "invalid email or password");
    assert.match(e.requestId, /^[0-9a-f-]{36}$/);
    assert.equal(e.retryAfter, undefined);

    // The envelope's request ID is the one that is kept, not the header's.
    const fromEnvelope = createHttp({
      baseUrl: "https://id.example.com",
      fetch: canned(JSON.stringify({ error: { code: "not_found", message: "nope" }, meta: { request_id: "from-envelope" } }), {
        status: 404,
        headers: { "X-Request-ID": "from-header" },
      }),
    });
    const notFound = await rejection(fromEnvelope.call("GET", "/api/v1/x"));
    assert.equal(notFound.requestId, "from-envelope");
    assert.equal(notFound.code, "not_found");

    // Details come through as a property (and stay out of the error's printed forms, as Task 1 pins).
    const e2 = await rejection(http.call("POST", "/api/v1/auth/register", { body: { client_id: chabi.clientId, email: "new@example.com", password: "short" } }));
    assert.equal(e2.status, 422);
    assert.equal(e2.code, "validation_failed");
    assert.deepEqual(e2.details, { password: "must be at least 8 characters" });
  }));

test("Retry-After is read", () =>
  withFake(async (chabi, http) => {
    chabi.failNext(LOGIN, 429, { code: "rate_limited", headers: { "Retry-After": "7" } });
    const e = await rejection(http.call("POST", LOGIN, { body: credentials(chabi) }));
    assert.ok(e instanceof ChabiApiError);
    assert.equal(e.status, 429);
    assert.equal(e.code, "rate_limited");
    assert.equal(e.retryAfter, 7);

    // The failure was for one call only.
    const data = await http.call("POST", LOGIN, { body: credentials(chabi) });
    assert.equal(typeof data.access_token, "string");

    // A date, or anything else that is not a whole number of seconds, is not guessed at.
    chabi.failNext(LOGIN, 423, { headers: { "Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT" } });
    const locked = await rejection(http.call("POST", LOGIN, { body: credentials(chabi) }));
    assert.equal(locked.code, "account_locked");
    assert.equal(locked.retryAfter, undefined);
  }));

test("the token endpoint's error shape is read", () =>
  withFake(async (chabi, http) => {
    const form = { grant_type: "authorization_code", client_id: chabi.clientId, code: "no-such-code", redirect_uri: "https://app.example.com/cb", code_verifier: "v".repeat(43) };
    const e = await rejection(http.call("POST", "/api/v1/oauth/token", { form }));
    assert.ok(e instanceof ChabiApiError);
    assert.equal(e.status, 400);
    assert.equal(e.code, "invalid_grant");
    assert.equal(e.message, "the authorization code or refresh token is invalid, expired or already used");
    assert.match(e.requestId, /^[0-9a-f-]{36}$/);

    const seen = chabi.requests[0];
    assert.equal(seen.headers["content-type"], "application/x-www-form-urlencoded");
    assert.equal(seen.headers.accept, "application/json");
    assert.deepEqual(seen.body, form);

    // Without a description, the code is the message.
    const bare = createHttp({ baseUrl: "https://id.example.com", fetch: canned(JSON.stringify({ error: "invalid_client" }), { status: 401 }) });
    const e2 = await rejection(bare.call("POST", "/api/v1/oauth/token", { form }));
    assert.equal(e2.code, "invalid_client");
    assert.equal(e2.message, "invalid_client");
  }));

test("a token endpoint answer is returned as it is", () =>
  withFake(async (chabi, http) => {
    const login = await http.call("POST", LOGIN, { body: credentials(chabi) });
    const tokens = await http.call("POST", "/api/v1/oauth/token", {
      form: { grant_type: "refresh_token", client_id: chabi.clientId, refresh_token: login.refresh_token },
    });
    assert.equal(typeof tokens.access_token, "string");
    assert.notEqual(tokens.refresh_token, login.refresh_token);
    assert.equal(tokens.session_id, login.session_id);
  }));

test("a 204 is undefined", () =>
  withFake(async (chabi, http) => {
    const login = await http.call("POST", LOGIN, { body: credentials(chabi) });
    const out = await http.call("POST", "/api/v1/auth/logout", { body: { client_id: chabi.clientId, refresh_token: login.refresh_token } });
    assert.equal(out, undefined);
  }));

test("an answer that is not Chabi's is invalid_response", () =>
  withFake(async (chabi, http) => {
    const e = await rejection(http.call("GET", "/garbage"));
    assert.ok(e instanceof ChabiUnavailableError);
    assert.equal(e.code, "invalid_response");
    assert.equal(e.message.includes("not json"), false);

    const invalid = async (body, init) => {
      const err = await rejection(createHttp({ baseUrl: "https://id.example.com", fetch: canned(body, init) }).call("GET", "/api/v1/x"));
      assert.ok(err instanceof ChabiUnavailableError, `${body}`.slice(0, 40));
      assert.equal(err.code, "invalid_response");
    };
    await invalid("[1,2]", { status: 200 }); // JSON, not an object
    await invalid("null", { status: 200 });
    await invalid('"data"', { status: 200 });
    await invalid('{"access_token":"x"}', { status: 200 }); // an object, not the envelope
    await invalid("<html>bad gateway</html>", { status: 502 });
    await invalid(`{"data":"${"x".repeat(MAX_BODY_BYTES)}"}`, { status: 200 }); // too large
    await invalid(`{"data":"${"x".repeat(64)}"}`, { status: 200, headers: { "Content-Length": String(MAX_BODY_BYTES + 1) } });
    assert.equal(MAX_BODY_BYTES, 1 << 20);
  }));

test("an error answer without a code is unexpected", async () => {
  const unexpected = async (body, init) => {
    const e = await rejection(createHttp({ baseUrl: "https://id.example.com", fetch: canned(body, init) }).call("GET", "/api/v1/x"));
    assert.ok(e instanceof ChabiApiError);
    assert.equal(e.status, init.status);
    assert.equal(e.code, "unexpected");
    return e;
  };
  const e = await unexpected(null, { status: 503, headers: { "X-Request-ID": "req-9", "Retry-After": "3" } });
  assert.equal(e.requestId, "req-9");
  assert.equal(e.retryAfter, 3);
  await unexpected('{"message":"teapot"}', { status: 418 });
  await unexpected('{"error":{"message":"no code"}}', { status: 500 });
});

test("no answer is unavailable", async () => {
  const dead = createHttp({ baseUrl: `http://127.0.0.1:${await closedPort()}` });
  const e = await rejection(dead.call("POST", LOGIN, { body: { email: "a@example.com", password: "p" } }));
  assert.ok(e instanceof ChabiUnavailableError);
  assert.equal(e.code, "unavailable");
  assert.equal(e.message, "POST /api/v1/auth/login: no answer");
  // What failed is named by `cause`, a stand-in that holds the name and the code and nothing else.
  assert.ok(e.cause instanceof Error);
  assert.equal(e.cause.name, "TypeError");
  assert.equal(e.cause.code, "ECONNREFUSED");
  assert.equal(e.cause.cause, undefined);

  await withFake(async (chabi) => {
    chabi.delay(LOGIN, 400);
    const http = createHttp({ baseUrl: chabi.url, timeoutMs: 50 });
    const started = Date.now();
    const slow = await rejection(http.call("POST", LOGIN, { body: credentials(chabi) }));
    assert.ok(slow instanceof ChabiUnavailableError);
    assert.equal(slow.code, "unavailable");
    assert.equal(slow.cause.name, "TimeoutError");
    assert.ok(Date.now() - started < 350, "the call ended at the timeout, not at the answer");
  });
});

test("the time limit is checked when the client is made", async () => {
  const make = (timeoutMs) => createHttp({ baseUrl: "https://id.example.com", timeoutMs, fetch: canned('{"data":1}') });
  for (const bad of [Number.NaN, 0, -1, Number.POSITIVE_INFINITY, "1000", null]) {
    assert.throws(() => make(bad), (e) => e instanceof TypeError && /timeoutMs/.test(e.message), String(bad));
  }
  // A timer holds no more than 31 bits of milliseconds, and one that is set to more ends at once.
  for (const good of [undefined, 0.5, 1000, 2 ** 31, Number.MAX_VALUE]) assert.doesNotThrow(() => make(good), String(good));
  const slow = async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
    return new Response('{"data":1}');
  };
  assert.equal(await createHttp({ baseUrl: "https://id.example.com", timeoutMs: 2 ** 31, fetch: slow }).call("GET", "/x"), 1);
});

test("a fetch that ignores its time limit does not hold the call", { timeout: 20_000 }, async () => {
  const never = () => new Promise(() => {});
  /** Whether the body of the answer that came too late was let go. */
  let released = false;
  const lateBody = new ReadableStream({ cancel: () => void (released = true) });
  const deaf = {
    "it never settles": never,
    "its body never ends": async () => new Response(new ReadableStream({ pull: never })),
    "its text never ends": async () => ({ type: "default", redirected: false, status: 200, headers: new Headers(), body: undefined, text: never }),
    "it answers too late": () => new Promise((resolve) => setTimeout(() => resolve(new Response(lateBody)), 300)),
  };
  for (const [what, fetch] of Object.entries(deaf)) {
    const http = createHttp({ baseUrl: "https://id.example.com", timeoutMs: 100, fetch });
    const started = performance.now();
    const e = await rejection(http.call("POST", LOGIN, { body: { password: "PW-MARKER" } }));
    const took = performance.now() - started;
    assert.ok(e instanceof ChabiUnavailableError, `${what}: ${e}`);
    assert.equal(e.code, "unavailable", what);
    assert.equal(e.cause.name, "TimeoutError", what);
    assert.ok(took >= 90 && took < 1500, `${what}: ended after about 100 ms (${took} ms)`);
  }
  await new Promise((resolve) => setTimeout(resolve, 400));
  assert.equal(released, true, "the late answer does not keep its connection");
});

test("the time limit of a call that ended does not keep the process alive", () => {
  const program = `
    import { createHttp } from ${JSON.stringify(new URL("../dist/http.js", import.meta.url).href)};
    const make = (fetch) => createHttp({ baseUrl: "https://id.example.com", timeoutMs: 60_000, fetch });
    await make(async () => new Response('{"data":1}')).call("GET", "/x");
    await make(async () => { throw new Error("no"); }).call("GET", "/x").catch(() => undefined);
    console.log("done");
  `;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", program], { timeout: 15_000, encoding: "utf8" });
  assert.equal(run.stdout, "done\n", run.stderr);
  assert.equal(run.signal, null, "it ended by itself");
  assert.equal(run.status, 0);
});

test("an answer without a body stream is read as text", async () => {
  // Some platforms' fetch leaves `body` undefined. `null` still means that there is no body.
  const plain = (text, init = {}) => ({ type: "default", redirected: false, status: 200, headers: new Headers(), body: undefined, text: async () => text, ...init });
  const call = (answer) => createHttp({ baseUrl: "https://id.example.com", fetch: async () => answer }).call("GET", "/x");

  assert.deepEqual(await call(plain('{"data":{"id":1}}')), { id: 1 });
  assert.equal(await call(plain("", { status: 204 })), undefined);
  const refused = await rejection(call(plain('{"error":{"code":"invalid_credentials","message":"no"}}', { status: 401 })));
  assert.ok(refused instanceof ChabiApiError, String(refused));
  assert.equal(refused.code, "invalid_credentials");

  // The limit is one of bytes, as for a stream: the second text has fewer characters than that.
  const fits = `{"data":"${"x".repeat(MAX_BODY_BYTES - 11)}"}`;
  assert.equal(fits.length, MAX_BODY_BYTES);
  assert.equal((await call(plain(fits))).length, MAX_BODY_BYTES - 11);
  for (const text of [`${fits} `, `{"data":"${"\u00e9".repeat(MAX_BODY_BYTES / 2)}"}`]) {
    const large = await rejection(call(plain(text)));
    assert.ok(large instanceof ChabiUnavailableError, String(large));
    assert.equal(large.code, "invalid_response");
    assert.match(large.message, /too large/);
  }
});

test("a redirect is an error, not followed", () =>
  withFake(async (chabi, http) => {
    const e = await rejection(http.call("POST", "/redirect", { body: { ...credentials(chabi), password: "PW-MARKER" } }));
    assert.ok(e instanceof ChabiUnavailableError, `got ${e?.name}: ${e?.code}`);
    assert.equal(e.code, "unavailable");
    assert.match(e.message, /redirect/);
    assert.deepEqual(chabi.requests.map((r) => r.path), ["/redirect"]);
  }));

test("a redirect is known in every form an answer can show it", async () => {
  const plain = { type: "basic", status: 200, redirected: false };
  for (const status of [200, 204, 300, 304, 305, 306, 400, 401, 500]) assert.equal(isRedirect({ ...plain, status }), false, String(status));
  for (const status of [301, 302, 303, 307, 308]) assert.equal(isRedirect({ ...plain, status }), true, String(status));
  // What a browser's fetch answers for a redirect, and a fetch that followed one against its orders.
  const hidden = { type: "opaqueredirect", status: 0, redirected: false, headers: new Headers(), body: null };
  const followed = Object.defineProperty(new Response(JSON.stringify({ data: { id: 1 } })), "redirected", { value: true });
  for (const answer of [hidden, followed]) {
    assert.equal(isRedirect(answer), true);
    const modes = [];
    const http = createHttp({ baseUrl: "https://id.example.com", fetch: async (_url, init) => (modes.push(init.redirect), answer) });
    const e = await rejection(http.call("GET", "/x"));
    assert.ok(e instanceof ChabiUnavailableError, String(e));
    assert.equal(e.code, "unavailable");
    assert.match(e.message, /redirect/);
    // Some platforms refuse "error" with a TypeError.
    assert.deepEqual(modes, ["manual"]);
  }
});

test("credentials are not sent over plain HTTP", async () => {
  assert.throws(() => createHttp({ baseUrl: "http://id.example.com" }), TypeError);
  assert.throws(() => createHttp({ baseUrl: "http://id.example.com", allowInsecureHttp: false }), TypeError);
  assert.throws(() => createHttp({ baseUrl: "http://localhost.example.com" }), TypeError);
  assert.throws(() => createHttp({ baseUrl: "http://127.0.0.1.example.com" }), TypeError);
  assert.throws(() => createHttp({ baseUrl: "ftp://id.example.com" }), TypeError);
  assert.throws(() => createHttp({ baseUrl: "ftp://id.example.com", allowInsecureHttp: true }), TypeError);

  for (const baseUrl of ["http://localhost:8080", "http://127.0.0.1:1", "http://[::1]:1", "http://app.localhost", "https://id.example.com"]) {
    assert.doesNotThrow(() => createHttp({ baseUrl }), baseUrl);
  }
  assert.doesNotThrow(() => createHttp({ baseUrl: "http://id.example.com", allowInsecureHttp: true }));

  // Nothing was sent: the refusal is at construction, before any fetch.
  let fetched = 0;
  const counting = async () => (fetched++, new Response("{}"));
  assert.throws(() => createHttp({ baseUrl: "http://id.example.com", fetch: counting }), TypeError);
  assert.equal(fetched, 0);

  // The same check, for the other URLs the SDK is given.
  assert.throws(() => assertSecureUrl(new URL("http://id.example.com/.well-known/jwks.json"), false, "the JWKS URL"), /the JWKS URL/);
  assert.doesNotThrow(() => assertSecureUrl(new URL("http://id.example.com/"), true, "x"));
  assert.doesNotThrow(() => assertSecureUrl(new URL("https://id.example.com/"), false, "x"));

  // A URL with a password in it is refused, and the refusal does not repeat it.
  assert.throws(() => createHttp({ baseUrl: "https://app:SECRET-MARKER@id.example.com" }), (e) => e instanceof TypeError && !e.message.includes("SECRET-MARKER"));
});

test("errors do not carry secrets", () =>
  withFake(async (chabi, http) => {
    const clean = (e, ...markers) => {
      // util.inspect follows `cause` and every enumerable member, however deep: that is what a logger prints.
      const forms = [String(e), e.message, JSON.stringify(e), JSON.stringify({ ...e }), inspect(e, { depth: Infinity }), String(e.stack)];
      for (const marker of markers) {
        for (const form of forms) assert.equal(form.includes(marker), false, `${marker} in ${form}`);
      }
    };

    // A redirect: the password that was not resent is not in the error either.
    const redirected = await rejection(
      http.call("POST", "/redirect?hint=QS-MARKER", { body: { ...credentials(chabi), password: "PW-MARKER" }, bearer: "AT-MARKER" }),
    );
    assert.ok(redirected instanceof ChabiUnavailableError);
    assert.equal(redirected.message, "POST /redirect: the answer was a redirect, which is not followed");
    clean(redirected, "PW-MARKER", "AT-MARKER", "QS-MARKER");
    assert.deepEqual(redirected.toJSON(), { name: "ChabiUnavailableError", code: "unavailable", message: redirected.message });

    // A timeout, with a client secret in the Authorization header and a refresh token in the form.
    chabi.delay("/api/v1/oauth/token", 300);
    const hurried = createHttp({ baseUrl: chabi.url, timeoutMs: 30 });
    const timedOut = await rejection(
      hurried.call("POST", "/api/v1/oauth/token", { form: { grant_type: "refresh_token", refresh_token: "RT-MARKER" }, authorization: "Basic SECRET-MARKER" }),
    );
    assert.equal(timedOut.code, "unavailable");
    clean(timedOut, "RT-MARKER", "SECRET-MARKER");

    // An answer that is not Chabi's: what it said is not repeated, whatever it was.
    const echo = createHttp({ baseUrl: "https://id.example.com", fetch: async (_url, init) => new Response(`<html>${init.body}</html>`, { status: 500 }) });
    const echoed = await rejection(echo.call("POST", LOGIN, { body: { password: "PW-MARKER" } }));
    assert.equal(echoed.code, "invalid_response");
    clean(echoed, "PW-MARKER");

    // An error answer that repeats what was typed: only in `details`, which is a property and nothing else.
    const strict = createHttp({
      baseUrl: "https://id.example.com",
      fetch: canned(JSON.stringify({ error: { code: "validation_failed", message: "request validation failed", details: { password: "PW-MARKER is too common" } } }), { status: 422 }),
    });
    const refused = await rejection(strict.call("POST", LOGIN, { body: { password: "PW-MARKER" } }));
    assert.equal(refused.details.password, "PW-MARKER is too common");
    clean(refused, "PW-MARKER");
  }));

test("a header value that cannot be sent is refused without being quoted", () =>
  withFake(async (chabi) => {
    let fetched = 0;
    const http = createHttp({ baseUrl: chabi.url, fetch: (...args) => (fetched++, fetch(...args)) });
    const calls = [
      { bearer: "AT\nMARKER" },
      { bearer: "AT\rMARKER" },
      { bearer: "AT\0MARKER" },
      { bearer: "MARKER\u2603" },
      { authorization: "Basic x\r\nMARKER" },
      { authorization: "Basic MARKER\n" },
      { headers: { "X-Forwarded-For": "203.0.113.7\r\nX-MARKER: 1" } },
      { headers: { "User-Agent": "MARKER\u0001" } },
      { headers: { "X-MARKER\r\nX-Other": "1" } },
      { headers: { "X MARKER": "1" } },
      { headers: { "": "MARKER" } },
    ];
    for (const options of calls) {
      const e = await rejection(http.call("GET", "/api/v1/auth/me", options));
      assert.ok(e instanceof TypeError, `${JSON.stringify(options)} gave ${e?.name}: ${e?.message}`);
      for (const form of [String(e), e.message, JSON.stringify(e), String(e.stack), inspect(e, { depth: Infinity, showHidden: true })]) {
        assert.equal(form.includes("MARKER"), false, `the value is in ${form}`);
      }
    }
    assert.equal(fetched, 0, "nothing was handed to fetch");
    assert.equal(chabi.requests.length, 0, "nothing was sent");

    // What can be sent still is: a tab, and the bytes above ASCII that a header may hold.
    await http.call("POST", LOGIN, { body: credentials(chabi), headers: { "X-Note": "a\tb \u00e9" } });
    assert.equal(chabi.requests.length, 1);
  }));

test("a failed fetch's error is not kept as the cause", async () => {
  const everyForm = (e) => [String(e), e.message, JSON.stringify(e), String(e.stack), inspect(e, { depth: Infinity, showHidden: true }), inspect(e.cause, { depth: Infinity, showHidden: true })];

  // What undici and other fetches hang on their errors: the unparsed bytes of the answer, the request, a nested cause.
  const inner = Object.assign(new Error("parse error near MARKER"), { code: "HPE_INVALID_CONSTANT", data: "HTTP/1.1 200 OK\r\n\r\n{\"access_token\":\"MARKER\"}" });
  const thrown = Object.assign(new TypeError("fetch failed for Bearer MARKER", { cause: inner }), {
    data: Buffer.from("MARKER"),
    request: { headers: { authorization: "Bearer MARKER" } },
    response: { body: "MARKER" },
  });
  const failing = createHttp({ baseUrl: "https://id.example.com", fetch: async () => Promise.reject(thrown) });
  const e = await rejection(failing.call("POST", LOGIN, { body: { password: "p" }, bearer: "MARKER" }));
  assert.ok(e instanceof ChabiUnavailableError);
  assert.equal(e.code, "unavailable");
  assert.notEqual(e.cause, thrown);
  assert.ok(e.cause instanceof Error);
  assert.equal(e.cause.name, "TypeError");
  assert.equal(e.cause.code, "HPE_INVALID_CONSTANT", "the code is read from the chain of causes");
  assert.equal(e.cause.cause, undefined);
  assert.equal(e.cause.data, undefined);
  assert.deepEqual(Object.keys(e.cause).sort(), ["code", "name"]);
  for (const form of everyForm(e)) assert.equal(form.includes("MARKER"), false, `MARKER in ${form}`);

  // A code on the error itself wins over a deeper one.
  const own = Object.assign(new Error("x", { cause: inner }), { code: "ECONNRESET" });
  const reset = await rejection(createHttp({ baseUrl: "https://id.example.com", fetch: () => Promise.reject(own) }).call("GET", "/x"));
  assert.equal(reset.cause.code, "ECONNRESET");
  assert.equal(reset.cause.name, "Error");

  // A name or a code that is not a plain identifier is not kept: it could be anything.
  const odd = [
    "Bearer MARKER",
    { message: "MARKER", name: "Bearer MARKER", code: "token=MARKER" },
    Object.assign(new Error("MARKER"), { name: "MARKER leaked", code: 23 }),
    Object.assign(new Error("MARKER"), { name: "E".repeat(200), code: "C".repeat(200) }),
    { get name() { throw new Error("MARKER"); }, get code() { throw new Error("MARKER"); }, get cause() { throw new Error("MARKER"); } },
    null,
    undefined,
  ];
  for (const value of odd) {
    const http = createHttp({ baseUrl: "https://id.example.com", fetch: () => Promise.reject(value) });
    const failed = await rejection(http.call("GET", "/x", { bearer: "MARKER" }));
    assert.ok(failed instanceof ChabiUnavailableError);
    assert.ok(failed.cause instanceof Error);
    assert.equal(failed.cause.name, "Error");
    assert.equal(failed.cause.code, undefined);
    for (const form of everyForm(failed)) assert.equal(form.includes("MARKER"), false, `MARKER in ${form}`);
  }

  // A cause chain that never ends is not followed forever.
  const loop = new Error("MARKER");
  loop.cause = loop;
  const looped = await rejection(createHttp({ baseUrl: "https://id.example.com", fetch: () => Promise.reject(loop) }).call("GET", "/x"));
  assert.equal(looped.cause.code, undefined);

  // The same holds when the answer breaks off while its body is read.
  const body = new ReadableStream({
    pull(controller) {
      controller.error(Object.assign(new Error("terminated after MARKER"), { code: "UND_ERR_SOCKET", data: "MARKER" }));
    },
  });
  const cut = createHttp({ baseUrl: "https://id.example.com", fetch: async () => new Response(body, { status: 200 }) });
  const broken = await rejection(cut.call("GET", "/x"));
  assert.equal(broken.code, "unavailable");
  assert.equal(broken.cause.code, "UND_ERR_SOCKET");
  for (const form of everyForm(broken)) assert.equal(form.includes("MARKER"), false, `MARKER in ${form}`);
});

// The fake is what the other tests stand on, so the parts of it they rely on are pinned here.

test("the fake's refresh tokens are single use", () =>
  withFake(async (chabi, http) => {
    const refresh = (refresh_token) => http.call("POST", "/api/v1/auth/refresh", { body: { client_id: chabi.clientId, refresh_token } });
    const login = await http.call("POST", LOGIN, { body: credentials(chabi) });
    const second = await refresh(login.refresh_token);
    assert.equal(second.session_id, login.session_id);
    assert.notEqual(second.refresh_token, login.refresh_token);

    assert.equal((await rejection(refresh("rt_unknown"))).code, "invalid_refresh_token");
    const reused = await rejection(refresh(login.refresh_token));
    assert.equal(reused.status, 401);
    assert.equal(reused.code, "refresh_token_reused");
    // The reuse ended the session: the newest token is gone with it.
    assert.equal((await rejection(refresh(second.refresh_token))).code, "invalid_refresh_token");
    assert.equal((await rejection(http.call("GET", "/api/v1/users/me", { bearer: second.access_token }))).code, "invalid_token");
  }));

test("the fake signs in with MFA and with PKCE", () =>
  withFake(async (chabi, http) => {
    const mfa = await rejection(http.call("POST", LOGIN, { body: { client_id: chabi.clientId, email: chabi.mfaUser.email, password: chabi.mfaUser.password } }));
    assert.equal(mfa.name, "MfaRequiredError");
    assert.equal(mfa.expiresIn, 300);
    const wrong = await rejection(http.call("POST", "/api/v1/auth/login/mfa", { body: { client_id: chabi.clientId, mfa_token: mfa.mfaToken, mfa_code: "000000" } }));
    assert.equal(wrong.code, "invalid_mfa_code");
    const tokens = await http.call("POST", "/api/v1/auth/login/mfa", { body: { client_id: chabi.clientId, mfa_token: mfa.mfaToken, mfa_code: chabi.mfaUser.mfaCode } });
    assert.equal(tokens.user.email, chabi.mfaUser.email);

    const verifier = "v".repeat(43);
    const challenge = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))).toString("base64url");
    const redirect_uri = "https://app.example.com/callback";
    const authorization = await http.call("POST", "/api/v1/oauth/authorize", {
      body: { ...credentials(chabi), redirect_uri, response_type: "code", state: "st-1", scope: "openid", code_challenge: challenge, code_challenge_method: "S256" },
    });
    assert.equal(authorization.state, "st-1");
    assert.equal(authorization.iss, chabi.issuer);
    assert.equal(new URL(authorization.redirect_to).searchParams.get("code"), authorization.code);
    const form = { grant_type: "authorization_code", client_id: chabi.clientId, code: authorization.code, redirect_uri, code_verifier: verifier };
    const exchanged = await http.call("POST", "/api/v1/oauth/token", { form });
    assert.equal(exchanged.scope, "openid");
    assert.equal(typeof exchanged.id_token, "string");
    assert.equal((await rejection(http.call("POST", "/api/v1/oauth/token", { form }))).code, "invalid_grant");
  }));

test("the fake publishes each key once per algorithm", async () => {
  const chabi = await startFakeChabi({ clientSecret: "s3cret" });
  try {
    const keySet = async () => (await fetch(`${chabi.url}/.well-known/jwks.json`)).json();
    const first = await keySet();
    assert.deepEqual(first.keys.map((k) => [k.kid, k.alg, k.kty, k.use]), [
      ["key-1", "RS256", "RSA", "sig"],
      ["key-1-rs384", "RS384", "RSA", "sig"],
      ["key-1-rs512", "RS512", "RSA", "sig"],
    ]);
    assert.equal(chabi.jwks.fetches, 1);
    chabi.jwks.rotate();
    assert.equal((await keySet()).keys.length, 6);
    chabi.jwks.fail();
    assert.equal((await fetch(`${chabi.url}/.well-known/jwks.json`)).status, 503);
    chabi.jwks.fail(false);
    assert.equal(chabi.jwks.fetches, 3);

    // Introspection needs the application's secret, and tells an access token from an ID token.
    const http = createHttp({ baseUrl: chabi.url });
    const authorization = `Basic ${Buffer.from(`${chabi.clientId}:s3cret`).toString("base64")}`;
    const introspect = (token, auth = authorization) => http.call("POST", "/api/v1/auth/introspect", { body: { token }, authorization: auth });
    const access = await introspect(await chabi.signAccessToken({ sub: "user-9" }, { alg: "RS512" }));
    assert.equal(access.active, true);
    assert.equal(access.sub, "user-9");
    assert.deepEqual(await introspect(await chabi.signIdToken()), { active: false });
    assert.equal((await rejection(http.call("POST", "/api/v1/auth/introspect", { body: { client_id: chabi.clientId, token: "x" } }))).code, "invalid_client");
    const machine = await http.call("POST", "/api/v1/oauth/token", { form: { grant_type: "client_credentials" }, authorization });
    assert.equal(machine.refresh_token, undefined);
    assert.equal((await introspect(machine.access_token)).active, true);
  } finally {
    await chabi.close();
  }
});

test("an answer that is cut short is not taken for the answer, not even when it is whole JSON", async () => {
  const whole = '{"data":{"ok":true}}';
  const heads = {
    "a Content-Length that is not reached": `Content-Length: 100\r\n\r\n${whole}`,
    "chunks that do not end": `Transfer-Encoding: chunked\r\n\r\n${whole.length.toString(16)}\r\n${whole}\r\n`,
  };
  for (const [what, rest] of Object.entries(heads)) {
    const server = createServer((socket) => {
      socket.once("data", () => socket.end(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n${rest}`));
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const error = await rejection(createHttp({ baseUrl: `http://127.0.0.1:${server.address().port}` }).call("GET", "/api/v1/x"));
      assert.ok(error instanceof ChabiUnavailableError, `${what}: ${error}`);
      assert.equal(error.code, "unavailable", what);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  }
});
