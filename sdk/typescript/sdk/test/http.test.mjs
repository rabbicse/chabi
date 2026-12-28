import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError } from "../dist/index.js";
import { createHttp, assertSecureUrl, MAX_BODY_BYTES } from "../dist/http.js";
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
    const form = { grant_type: "authorization_code", client_id: chabi.clientId, code: "no-such-code", redirect_uri: "https://app.example.com/cb", code_verifier: "v" };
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
  assert.ok(e.cause instanceof Error);

  await withFake(async (chabi) => {
    chabi.delay(LOGIN, 400);
    const http = createHttp({ baseUrl: chabi.url, timeoutMs: 50 });
    const started = Date.now();
    const slow = await rejection(http.call("POST", LOGIN, { body: credentials(chabi) }));
    assert.ok(slow instanceof ChabiUnavailableError);
    assert.equal(slow.code, "unavailable");
    assert.ok(Date.now() - started < 350, "the call ended at the timeout, not at the answer");
  });
});

test("a redirect is an error, not followed", () =>
  withFake(async (chabi, http) => {
    const e = await rejection(http.call("POST", "/redirect", { body: { ...credentials(chabi), password: "PW-MARKER" } }));
    assert.ok(e instanceof ChabiUnavailableError, `got ${e?.name}: ${e?.code}`);
    assert.equal(e.code, "unavailable");
    assert.deepEqual(chabi.requests.map((r) => r.path), ["/redirect"]);
  }));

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
      const forms = [String(e), e.message, JSON.stringify(e), inspect(e, { depth: 8 }), String(e.stack), String(e.cause?.message), String(e.cause?.cause?.message)];
      for (const marker of markers) {
        for (const form of forms) assert.equal(form.includes(marker), false, `${marker} in ${form}`);
      }
    };

    // A redirect: the password that was not resent is not in the error either.
    const redirected = await rejection(
      http.call("POST", "/redirect?hint=QS-MARKER", { body: { ...credentials(chabi), password: "PW-MARKER" }, bearer: "AT-MARKER" }),
    );
    assert.ok(redirected instanceof ChabiUnavailableError);
    assert.equal(redirected.message, "POST /redirect: no answer");
    clean(redirected, "PW-MARKER", "AT-MARKER", "QS-MARKER");
    assert.deepEqual(redirected.toJSON(), { name: "ChabiUnavailableError", code: "unavailable", message: "POST /redirect: no answer" });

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
