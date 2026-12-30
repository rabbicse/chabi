import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError, MfaRequiredError } from "../dist/index.js";
import { PublicClient, createPkce } from "../dist/client.js";
import { toAuthorization, toIntrospection, toProfile, toTokens, toUser } from "../dist/api.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const REDIRECT = "https://app.example.com/callback";
/** What a user without values has. */
const NO_FIELDS = Object.create(null);
const AUTHORIZE = "/api/v1/oauth/authorize";
const TOKEN = "/api/v1/oauth/token";
const LOGIN = "/api/v1/auth/login";

/** Runs `run` with a fake Chabi and a public client on it, and closes the fake afterwards. */
async function withClient(run, { fake = {}, client = {} } = {}) {
  const chabi = await startFakeChabi(fake);
  try {
    return await run(chabi, new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId, ...client }));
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

function assertInvalidResponse(error, what = "the call") {
  assert.ok(error instanceof ChabiUnavailableError, `${what}: expected a ChabiUnavailableError, got ${error?.name}: ${error?.message}`);
  assert.equal(error.code, "invalid_response", what);
}

/** Fails when any form of the error that a logger could print holds one of the markers. */
function assertClean(error, ...markers) {
  const forms = [String(error), error.message, JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity }), String(error.stack)];
  for (const marker of markers) {
    assert.ok(typeof marker === "string" && marker.length >= 6, "a marker is a string long enough to mean something");
    for (const form of forms) assert.equal(form.includes(marker), false, `${marker} in ${form}`);
  }
}

test("register, login, profile, logout", () =>
  withClient(async (chabi, client) => {
    assert.equal(client.origin, chabi.url);

    const user = await client.register({ email: "new@example.com", password: "a long enough password", name: "New" });
    assert.equal(typeof user.id, "string");
    assert.equal(user.email, "new@example.com");
    assert.equal(user.name, "New");
    assert.equal(user.emailVerified, false);
    assert.equal(user.raw.email_verified, false);
    assert.equal(user.raw.status, "active");
    assert.deepEqual(last(chabi, "/api/v1/auth/register").body, { email: "new@example.com", password: "a long enough password", name: "New", client_id: chabi.clientId });

    const taken = await rejection(client.register({ email: "new@example.com", password: "a long enough password" }));
    assert.ok(taken instanceof ChabiApiError);
    assert.equal(taken.code, "email_taken");
    assert.equal(taken.status, 409);
    assert.deepEqual(last(chabi, "/api/v1/auth/register").body, { email: "new@example.com", password: "a long enough password", client_id: chabi.clientId }, "no name: no member");

    const before = Date.now();
    const tokens = await client.login(password(chabi));
    const after = Date.now();
    assert.equal(tokens.accessToken, tokens.raw.access_token);
    assert.equal(tokens.accessToken.split(".").length, 3);
    assert.equal(tokens.tokenType, "Bearer");
    assert.equal(tokens.expiresIn, 900);
    assert.ok(tokens.expiresAt >= before + 900_000 && tokens.expiresAt <= after + 900_000, "expiresAt is the client's clock plus expiresIn");
    assert.equal(tokens.refreshToken, tokens.raw.refresh_token);
    assert.match(tokens.refreshToken, /^rt_/);
    assert.equal(tokens.refreshExpiresIn, 2592000);
    assert.equal(tokens.sessionId, tokens.raw.session_id);
    assert.equal(tokens.idToken, undefined);
    assert.equal(tokens.device, undefined);
    assert.deepEqual({ ...tokens.user, raw: undefined }, { id: chabi.user.id, email: chabi.user.email, name: "Ada", emailVerified: true, fields: NO_FIELDS, raw: undefined });
    assert.deepEqual(last(chabi, LOGIN).body, { ...password(chabi), client_id: chabi.clientId });

    const wrong = await rejection(client.login({ email: chabi.user.email, password: "not the password" }));
    assert.ok(wrong instanceof ChabiApiError);
    assert.equal(wrong.code, "invalid_credentials");
    assert.equal(wrong.status, 401);

    await client.login({ ...password(chabi), deviceToken: "dev_1" });
    assert.deepEqual(last(chabi, LOGIN).body, { ...password(chabi), device_token: "dev_1", client_id: chabi.clientId });

    const profile = await client.profile(tokens.accessToken);
    assert.equal(profile.id, chabi.user.id);
    assert.equal(profile.email, chabi.user.email);
    assert.equal(profile.emailVerified, true);
    assert.deepEqual(profile.roles, ["member"]);
    assert.deepEqual(profile.permissions, ["notes:read"]);
    assert.deepEqual(profile.raw.roles, ["member"]);
    const me = last(chabi, "/api/v1/users/me");
    assert.equal(me.method, "GET");
    assert.equal(me.headers.authorization, `Bearer ${tokens.accessToken}`);
    assert.deepEqual(me.body, {});

    assert.equal(await client.logout(tokens.refreshToken), undefined);
    assert.deepEqual(last(chabi, "/api/v1/auth/logout").body, { refresh_token: tokens.refreshToken, client_id: chabi.clientId });
    assert.equal((await rejection(client.profile(tokens.accessToken))).code, "invalid_token");
    assert.equal((await rejection(client.refresh(tokens.refreshToken))).code, "invalid_refresh_token");

    // Every call named the application by its client ID alone; only the profile carried a header.
    assert.ok(chabi.requests.length >= 8);
    for (const request of chabi.requests) {
      if (request.path === "/api/v1/users/me") continue;
      assert.equal(request.body.client_id, chabi.clientId, request.path);
      assert.equal(Object.hasOwn(request.body, "client_secret"), false, request.path);
      assert.equal(request.headers.authorization, undefined, request.path);
    }

    // What the application passed in beyond the documented options is not sent on: Chabi refuses a member it does not know.
    await client.login({ ...password(chabi), remember: true, client_id: "another" });
    assert.deepEqual(last(chabi, LOGIN).body, { ...password(chabi), client_id: chabi.clientId });
  }));

test("the public client takes a function as fetch, or nothing", async () => {
  const options = { baseUrl: "https://id.example.com", clientId: "app_test" };
  for (const fetch of [null, 7, {}, "fetch"]) assert.throws(() => new PublicClient({ ...options, fetch }), /^TypeError: fetch must be a function/);
  assert.ok(new PublicClient({ ...options, fetch: undefined }).session());
});

test("the public client refuses a client secret", async () => {
  const options = { baseUrl: "https://id.example.com", clientId: "app_test" };
  assert.ok(new PublicClient(options));
  for (const name of ["clientSecret", "client_secret", "authorization"]) {
    for (const value of ["SECRET-MARKER", "", undefined]) {
      assert.throws(
        () => new PublicClient({ ...options, [name]: value }),
        (e) => e instanceof TypeError && e.message.includes(name) && !inspect(e).includes("SECRET-MARKER"),
        `${name}: ${value}`,
      );
    }
  }
  for (const clientId of ["", undefined, null, 7]) assert.throws(() => new PublicClient({ ...options, clientId }), TypeError, `clientId ${clientId}`);
  assert.throws(() => new PublicClient(), TypeError);
  assert.throws(() => new PublicClient({ ...options, baseUrl: "http://id.example.com" }), TypeError, "credentials are not sent over plain HTTP");
  assert.throws(() => new PublicClient({ ...options, issuer: "" }), TypeError);

  await withClient(async (chabi, client) => {
    // Everything the client can do, once.
    await client.register({ email: "new@example.com", password: "a long enough password" });
    const first = await client.login(password(chabi));
    const second = await client.refresh(first.refreshToken);
    await client.profile(second.accessToken);
    const third = await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT, scope: "openid" });
    const pkce = await createPkce();
    const authorization = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce });
    await client.exchangeCode({ code: authorization.code, redirectUri: REDIRECT, verifier: pkce.verifier });
    const step = await rejection(client.login(password(chabi, chabi.mfaUser)));
    await client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode });
    await client.request("GET", "/api/v1/users/me", { bearer: second.accessToken });
    await client.request("POST", LOGIN, { body: password(chabi) });
    await client.logout(second.refreshToken);
    await client.logout(third.refreshToken);

    // The escape hatch does not carry a secret either, and says so before anything is sent.
    const count = chabi.requests.length;
    for (const body of [{ client_secret: "SECRET-MARKER" }, { clientSecret: "SECRET-MARKER" }]) {
      const refused = await rejection(client.request("POST", LOGIN, { body: { ...password(chabi), ...body } }));
      assert.ok(refused instanceof TypeError);
      assertClean(refused, "SECRET-MARKER");
      const withBearer = await rejection(client.request("POST", LOGIN, { body, bearer: second.accessToken }));
      assert.ok(withBearer instanceof TypeError);
    }
    assert.equal(chabi.requests.length, count, "nothing was sent");

    assert.ok(chabi.requests.length >= 14);
    for (const request of chabi.requests) {
      const where = `${request.method} ${request.path}`;
      assert.equal(Object.hasOwn(request.body, "client_secret"), false, where);
      assert.doesNotMatch(JSON.stringify(request.body), /secret/i, where);
      const header = request.headers.authorization;
      assert.ok(header === undefined || /^Bearer [A-Za-z0-9._-]+$/.test(header), `${where}: no header but a bearer token`);
      if (request.path !== "/api/v1/users/me") assert.equal(header, undefined, where);
    }
  });
});

test("a second step is reported as MfaRequiredError", () =>
  withClient(async (chabi, client) => {
    const step = await rejection(client.login(password(chabi, chabi.mfaUser)));
    assert.ok(step instanceof MfaRequiredError, `expected MfaRequiredError, got ${step?.name}`);
    assert.equal(step.code, "mfa_required");
    assert.equal(step.status, 401);
    assert.match(step.mfaToken, /^mfa_/);
    assert.equal(step.expiresIn, 300);

    const wrong = await rejection(client.loginMfa({ mfaToken: step.mfaToken, mfaCode: "000000" }));
    assert.ok(wrong instanceof ChabiApiError && !(wrong instanceof MfaRequiredError));
    assert.equal(wrong.code, "invalid_mfa_code");
    assert.deepEqual(last(chabi, "/api/v1/auth/login/mfa").body, { mfa_token: step.mfaToken, mfa_code: "000000", client_id: chabi.clientId });

    // The same mfaToken is still good after a wrong code.
    const tokens = await client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode, deviceToken: "dev_1", rememberDevice: true });
    assert.equal(tokens.user.email, chabi.mfaUser.email);
    assert.equal(typeof tokens.accessToken, "string");
    assert.match(tokens.refreshToken, /^rt_/);
    assert.deepEqual(last(chabi, "/api/v1/auth/login/mfa").body, {
      mfa_token: step.mfaToken, mfa_code: chabi.mfaUser.mfaCode, device_token: "dev_1", remember_device: true, client_id: chabi.clientId,
    });
    assert.equal((await client.profile(tokens.accessToken)).email, chabi.mfaUser.email);

    const spent = await rejection(client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode }));
    assert.equal(spent.code, "invalid_mfa_token");
  }));

test("refresh rotates", () =>
  withClient(async (chabi, client) => {
    const first = await client.login(password(chabi));
    const second = await client.refresh(first.refreshToken);
    assert.notEqual(second.refreshToken, first.refreshToken);
    assert.match(second.refreshToken, /^rt_/);
    assert.equal(second.sessionId, first.sessionId);
    assert.equal(second.expiresIn, 900);
    assert.equal(second.user, undefined);
    assert.deepEqual(last(chabi, "/api/v1/auth/refresh").body, { refresh_token: first.refreshToken, client_id: chabi.clientId });
    assert.equal((await client.profile(second.accessToken)).id, chabi.user.id);

    const reused = await rejection(client.refresh(first.refreshToken));
    assert.ok(reused instanceof ChabiApiError);
    assert.equal(reused.code, "refresh_token_reused");
    assert.equal(reused.status, 401);

    const unknown = await rejection(client.refresh("rt_nobody-has-this"));
    assert.ok(unknown instanceof ChabiApiError);
    assert.equal(unknown.code, "invalid_refresh_token");

    // The client sends what it is given once and does not retry: three calls, three requests.
    assert.equal(sent(chabi, "/api/v1/auth/refresh").length, 3);
    for (const missing of [undefined, null, "", 7]) assert.ok((await rejection(client.refresh(missing))) instanceof TypeError);
    assert.equal(sent(chabi, "/api/v1/auth/refresh").length, 3, "a refresh token that is not one is not sent");
  }));

test("PKCE sign-in", () =>
  withClient(async (chabi, client) => {
    const tokens = await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT });
    assert.equal(typeof tokens.accessToken, "string");
    assert.match(tokens.refreshToken, /^rt_/);
    assert.equal(tokens.idToken, undefined);
    assert.equal(tokens.scope, undefined);
    assert.equal((await client.profile(tokens.accessToken)).id, chabi.user.id);

    assert.deepEqual(chabi.requests.slice(0, 2).map((r) => `${r.method} ${r.path}`), [`POST ${AUTHORIZE}`, `POST ${TOKEN}`]);
    const [asked, exchanged] = chabi.requests;
    assert.equal(asked.headers["content-type"], "application/json");
    assert.equal(asked.headers.authorization, undefined);
    assert.deepEqual(Object.keys(asked.body).sort(), ["client_id", "code_challenge", "code_challenge_method", "email", "password", "redirect_uri", "response_type", "state"]);
    assert.equal(asked.body.client_id, chabi.clientId);
    assert.equal(asked.body.response_type, "code");
    assert.equal(asked.body.redirect_uri, REDIRECT);
    assert.equal(asked.body.code_challenge_method, "S256");
    assert.match(asked.body.code_challenge, /^[A-Za-z0-9_-]{43}$/);
    assert.match(asked.body.state, /^[A-Za-z0-9_-]{22}$/, "16 random bytes");

    assert.match(exchanged.headers["content-type"], /^application\/x-www-form-urlencoded/);
    assert.equal(exchanged.headers.authorization, undefined);
    assert.deepEqual(Object.keys(exchanged.body).sort(), ["client_id", "code", "code_verifier", "grant_type", "redirect_uri"]);
    assert.equal(exchanged.body.grant_type, "authorization_code");
    assert.equal(exchanged.body.client_id, chabi.clientId);
    assert.equal(exchanged.body.redirect_uri, REDIRECT);
    assert.match(exchanged.body.code, /^code_/);
    assert.match(exchanged.body.code_verifier, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(createHash("sha256").update(exchanged.body.code_verifier).digest("base64url"), asked.body.code_challenge);
    assert.equal(Object.hasOwn(exchanged.body, "client_secret"), false);

    // Each sign-in has its own state and its own verifier.
    await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT });
    assert.notEqual(chabi.requests[3].body.state, asked.body.state);
    assert.notEqual(chabi.requests[3].body.code_challenge, asked.body.code_challenge);
    assert.notEqual(chabi.requests[4].body.code_verifier, exchanged.body.code_verifier);

    // The openid scope gives an ID token.
    const withId = await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT, scope: "openid email" });
    assert.equal(last(chabi, AUTHORIZE).body.scope, "openid email");
    assert.equal(withId.scope, "openid email");
    assert.equal(withId.idToken.split(".").length, 3);
    assert.equal(withId.idToken, withId.raw.id_token);
    assert.equal(JSON.parse(Buffer.from(withId.idToken.split(".")[1], "base64url")).token_use, "id");

    // A user with MFA: the first call asks for the second step, and no code is exchanged.
    let exchanges = sent(chabi, TOKEN).length;
    const step = await rejection(client.signInWithPkce({ ...password(chabi, chabi.mfaUser), redirectUri: REDIRECT }));
    assert.ok(step instanceof MfaRequiredError, `expected MfaRequiredError, got ${step?.name}`);
    assert.match(step.mfaToken, /^mfa_/);
    assert.equal(sent(chabi, TOKEN).length, exchanges);
    const wrong = await rejection(client.signInWithPkce({ mfaToken: step.mfaToken, mfaCode: "000000", redirectUri: REDIRECT }));
    assert.equal(wrong.code, "invalid_mfa_code");
    assert.equal(sent(chabi, TOKEN).length, exchanges);
    const second = await client.signInWithPkce({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode, redirectUri: REDIRECT });
    assert.equal((await client.profile(second.accessToken)).email, chabi.mfaUser.email);
    assert.deepEqual(Object.keys(last(chabi, AUTHORIZE).body).sort(), ["client_id", "code_challenge", "code_challenge_method", "mfa_code", "mfa_token", "redirect_uri", "response_type", "state"]);

    // The second step goes without the password even when the application still passes it: Chabi refuses a request with both.
    const again = await rejection(client.signInWithPkce({ ...password(chabi, chabi.mfaUser), redirectUri: REDIRECT }));
    const both = await client.signInWithPkce({ ...password(chabi, chabi.mfaUser), mfaToken: again.mfaToken, mfaCode: chabi.mfaUser.mfaCode, redirectUri: REDIRECT });
    assert.equal(typeof both.accessToken, "string");
    assert.equal(Object.hasOwn(last(chabi, AUTHORIZE).body, "password"), false);
    assert.equal(Object.hasOwn(last(chabi, AUTHORIZE).body, "email"), false);

    // The two halves, by hand.
    const pkce = await createPkce();
    const authorization = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce, scope: "openid", nonce: "n-1", deviceToken: "dev_1", rememberDevice: false });
    const body = last(chabi, AUTHORIZE).body;
    assert.deepEqual(
      { scope: body.scope, nonce: body.nonce, device_token: body.device_token, remember_device: body.remember_device, code_challenge: body.code_challenge },
      { scope: "openid", nonce: "n-1", device_token: "dev_1", remember_device: false, code_challenge: pkce.challenge },
    );
    assert.match(authorization.code, /^code_/);
    assert.equal(authorization.state, body.state);
    assert.equal(authorization.redirectUri, REDIRECT);
    assert.equal(authorization.iss, chabi.issuer);
    assert.equal(authorization.expiresIn, 60);
    const to = new URL(authorization.redirectTo);
    assert.equal(to.origin + to.pathname, REDIRECT);
    assert.equal(to.searchParams.get("code"), authorization.code);
    assert.equal(authorization.raw.redirect_to, authorization.redirectTo);

    // The code is good only with the verifier of its challenge, and only once.
    const other = await rejection(client.exchangeCode({ code: authorization.code, redirectUri: REDIRECT, verifier: (await createPkce()).verifier }));
    assert.ok(other instanceof ChabiApiError);
    assert.equal(other.code, "invalid_grant");
    assert.equal(other.status, 400);
    assert.equal((await rejection(client.exchangeCode({ code: authorization.code, redirectUri: REDIRECT, verifier: pkce.verifier }))).code, "invalid_grant");

    const fresh = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce, scope: "openid", nonce: "n-1" });
    const byHand = await client.exchangeCode({ code: fresh.code, redirectUri: REDIRECT, verifier: pkce.verifier });
    assert.equal(JSON.parse(Buffer.from(byHand.idToken.split(".")[1], "base64url")).nonce, "n-1");

    // Only S256, and nothing is sent for anything else.
    const requests = chabi.requests.length;
    for (const bad of [{ ...pkce, method: "plain" }, { ...pkce, challenge: "" }, undefined]) {
      assert.ok((await rejection(client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce: bad }))) instanceof TypeError);
    }
    assert.ok((await rejection(client.authorize({ ...password(chabi), pkce }))) instanceof TypeError, "no redirect URI");
    assert.equal(chabi.requests.length, requests);
  }));

test("the device of a sign-in reaches the application", () =>
  withClient(
    async (chabi, client) => {
      const first = await client.login(password(chabi));
      assert.match(first.device.token, /^dev_/);
      assert.equal(typeof first.device.id, "string");
      const known = await client.login({ ...password(chabi), deviceToken: first.device.token });
      assert.deepEqual(known.device, { id: first.device.id });

      // With PKCE, Chabi names the device in the authorization answer and not in the token answer.
      const pkce = await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT });
      assert.equal(pkce.raw.device, undefined);
      assert.match(pkce.device.token, /^dev_/, "a new device's token is shown once: it must not be lost between the two calls");
      const again = await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT, deviceToken: pkce.device.token });
      assert.deepEqual(again.device, { id: pkce.device.id });
      assert.equal(last(chabi, AUTHORIZE).body.device_token, pkce.device.token);

      const authorization = await client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce: await createPkce(), deviceToken: pkce.device.token });
      assert.deepEqual(authorization.device, { id: pkce.device.id });
    },
    { fake: { trackDevices: true } },
  ));

test("the authorization answer must match the request", async () => {
  await withClient(async (chabi, client) => {
    const cases = [
      ["another state", (d) => ({ ...d, state: "another-state" })],
      ["a longer state", (d) => ({ ...d, state: `${d.state}x` })],
      ["a state in another case", (d) => ({ ...d, state: d.state.toUpperCase() === d.state ? d.state.toLowerCase() : d.state.toUpperCase() })],
      ["no state", (d) => ({ ...d, state: undefined })],
      ["a state that is not a string", (d) => ({ ...d, state: [d.state] })],
      ["another issuer", (d) => ({ ...d, iss: "https://id.attacker.example" })],
      ["the issuer with a slash", (d) => ({ ...d, iss: `${d.iss}/` })],
      ["no issuer", (d) => ({ ...d, iss: undefined })],
    ];
    for (const [what, change] of cases) {
      for (const call of ["signInWithPkce", "authorize"]) {
        let issued;
        chabi.alterNext(AUTHORIZE, (d) => {
          issued = d;
          return change(d);
        });
        const input = { ...password(chabi), redirectUri: REDIRECT, pkce: await createPkce() };
        const error = await rejection(client[call](input));
        assertInvalidResponse(error, `${call}, ${what}`);
        assert.match(issued.code, /^code_/, "Chabi did issue a code");
        // The error tells the application nothing it could exchange or replay.
        assertClean(error, issued.code, issued.state, chabi.user.password);
      }
    }
    assert.equal(sent(chabi, AUTHORIZE).length, cases.length * 2);
    assert.equal(sent(chabi, TOKEN).length, 0, "a code from an answer that does not match is never exchanged");

    // And an answer that does match is exchanged.
    await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT });
    assert.equal(sent(chabi, TOKEN).length, 1);
  });

  // The issuer is the base URL without trailing slashes, or what the application said.
  await withClient(
    async (chabi, client) => {
      assert.equal(typeof (await client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })).accessToken, "string");
      const slashed = new PublicClient({ baseUrl: `${chabi.url}//`, clientId: chabi.clientId, issuer: "https://id.example.com" });
      assert.equal(typeof (await slashed.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })).accessToken, "string");
      // Chabi drops the slashes at the end of its CHABI_ISSUER, and so does the verifier.
      const typed = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId, issuer: "https://id.example.com//" });
      assert.equal(typeof (await typed.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })).accessToken, "string");
      assert.throws(() => new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId, issuer: "//" }), TypeError);

      const exchanges = sent(chabi, TOKEN).length;
      const assumed = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId });
      assertInvalidResponse(await rejection(assumed.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })), "an issuer that is not the base URL");
      assert.equal(sent(chabi, TOKEN).length, exchanges);
    },
    { fake: { issuer: "https://id.example.com" }, client: { issuer: "https://id.example.com" } },
  );
  await withClient(async (chabi) => {
    const slashed = new PublicClient({ baseUrl: `${chabi.url}/`, clientId: chabi.clientId });
    assert.equal(typeof (await slashed.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })).accessToken, "string");
  });
});

test("a malformed answer is invalid_response", () =>
  withClient(async (chabi, client) => {
    chabi.alterNext(LOGIN, () => ({}));
    assertInvalidResponse(await rejection(client.login(password(chabi))), "an empty answer");

    const logins = [
      ["no access token", (d) => ({ ...d, access_token: undefined })],
      ["an empty access token", (d) => ({ ...d, access_token: "" })],
      ["an access token that is not a string", (d) => ({ ...d, access_token: ["AT-MARKER"] })],
      ["no lifetime", (d) => ({ ...d, expires_in: undefined })],
      ["a lifetime that is not a number", (d) => ({ ...d, expires_in: "900" })],
      ["a negative lifetime", (d) => ({ ...d, expires_in: -1 })],
      ["a token of another type", (d) => ({ ...d, token_type: "mac" })],
      ["a refresh token that is not a string", (d) => ({ ...d, refresh_token: { value: "RT-MARKER" } })],
      ["a user with no ID", (d) => ({ ...d, user: { email: "ada@example.com" } })],
      ["a user that is not an object", (d) => ({ ...d, user: "ada@example.com" })],
      ["a device with no ID", (d) => ({ ...d, device: { token: "DEVICE-MARKER" } })],
      ["a list", () => ["AT-MARKER"]],
      ["a string", () => "AT-MARKER"],
      ["nothing", () => null],
    ];
    for (const [what, change] of logins) {
      chabi.alterNext(LOGIN, (d) => change({ ...d, refresh_token: "RT-MARKER", session_id: "SESSION-MARKER" }));
      const error = await rejection(client.login(password(chabi)));
      assertInvalidResponse(error, what);
      // The answer is not repeated: one of the wrong shape can still hold a token.
      assertClean(error, "AT-MARKER", "RT-MARKER", "SESSION-MARKER", "DEVICE-MARKER", "ada@example.com", chabi.user.password);
    }

    const tokens = await client.login(password(chabi));
    chabi.alterNext("/api/v1/auth/register", (d) => ({ ...d, id: undefined }));
    assertInvalidResponse(await rejection(client.register({ email: "a@example.com", password: "a long enough password" })), "a user with no ID");
    chabi.alterNext("/api/v1/auth/register", (d) => ({ ...d, email: 7 }));
    assertInvalidResponse(await rejection(client.register({ email: "b@example.com", password: "a long enough password" })), "a user with no email");
    chabi.alterNext("/api/v1/users/me", (d) => ({ ...d, roles: "admin" }));
    assertInvalidResponse(await rejection(client.profile(tokens.accessToken)), "roles that are not a list");
    chabi.alterNext("/api/v1/users/me", (d) => ({ ...d, permissions: ["notes:read", 7] }));
    assertInvalidResponse(await rejection(client.profile(tokens.accessToken)), "a permission that is not a string");
    chabi.alterNext("/api/v1/auth/refresh", (d) => ({ ...d, access_token: 7 }));
    assertInvalidResponse(await rejection(client.refresh(tokens.refreshToken)), "a refresh with no access token");
    chabi.alterNext("/api/v1/auth/login/mfa", () => ({}));
    const step = await rejection(client.login(password(chabi, chabi.mfaUser)));
    assertInvalidResponse(await rejection(client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.mfaUser.mfaCode })), "an MFA step with no tokens");
    chabi.alterNext(AUTHORIZE, (d) => ({ ...d, code: undefined }));
    assertInvalidResponse(await rejection(client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce: await createPkce() })), "an authorization with no code");
    chabi.alterNext(TOKEN, (d) => ({ ...d, access_token: undefined }));
    assertInvalidResponse(await rejection(client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT })), "a token answer with no access token");

    // Members Chabi leaves out, or sends as null, are simply absent.
    chabi.alterNext(LOGIN, (d) => ({ access_token: d.access_token, expires_in: 60, refresh_token: null, user: null, device: null, added_later: true }));
    const bare = await client.login(password(chabi));
    assert.deepEqual(Object.keys(bare).sort(), ["accessToken", "expiresAt", "expiresIn", "raw", "tokenType"]);
    assert.equal(bare.raw.added_later, true, "a member this version does not name is still in raw");
    chabi.alterNext("/api/v1/users/me", (d) => ({ id: d.id, email: d.email, roles: null }));
    const thin = await client.profile(tokens.accessToken);
    assert.deepEqual({ ...thin, raw: undefined }, { id: chabi.user.id, email: chabi.user.email, name: "", emailVerified: false, fields: NO_FIELDS, roles: [], permissions: [], raw: undefined });
  }));

test("answers are converted or refused", () => {
  const now = 1_800_000_000_000;
  const raw = {
    access_token: "a.b.c", token_type: "bearer", expires_in: 900, refresh_token: "rt_1", refresh_expires_in: 2592000, session_id: "s-1",
    scope: "openid", id_token: "d.e.f", device: { id: "dev-1", token: "dev_t" }, user: { id: "u-1", email: "ada@example.com", name: "Ada", email_verified: true },
  };
  assert.deepEqual(toTokens(raw, now), {
    accessToken: "a.b.c", tokenType: "Bearer", expiresIn: 900, expiresAt: now + 900_000, refreshToken: "rt_1", refreshExpiresIn: 2592000, sessionId: "s-1",
    scope: "openid", idToken: "d.e.f", device: { id: "dev-1", token: "dev_t" },
    user: { id: "u-1", email: "ada@example.com", name: "Ada", emailVerified: true, fields: NO_FIELDS, raw: raw.user }, raw,
  });
  assert.equal(toTokens(raw, now).raw, raw);
  assert.deepEqual(toTokens({ access_token: "a.b.c", expires_in: 0 }, now), { accessToken: "a.b.c", tokenType: "Bearer", expiresIn: 0, expiresAt: now, raw: { access_token: "a.b.c", expires_in: 0 } });
  for (const bad of [undefined, null, "a.b.c", [], {}, { access_token: "a.b.c" }, { expires_in: 900 }, { ...raw, expires_in: Infinity }, { ...raw, expires_in: NaN }, { ...raw, scope: 7 }, { ...raw, device: "dev-1" }]) {
    assert.throws(() => toTokens(bad, now), (e) => e instanceof ChabiUnavailableError && e.code === "invalid_response" && e.cause === undefined);
  }

  assert.deepEqual(toUser({ id: "u-1", email: "ada@example.com" }), { id: "u-1", email: "ada@example.com", name: "", emailVerified: false, fields: NO_FIELDS, raw: { id: "u-1", email: "ada@example.com" } });
  assert.equal(toUser({ id: "u-1", email: "ada@example.com", email_verified: "true" }).emailVerified, false, "only true is true");
  for (const bad of [undefined, null, "u-1", [], {}, { id: "u-1" }, { email: "ada@example.com" }, { id: 1, email: "ada@example.com" }, { id: "u-1", email: "ada@example.com", name: 7 }]) {
    assert.throws(() => toUser(bad), (e) => e instanceof ChabiUnavailableError && e.code === "invalid_response");
    assert.throws(() => toProfile(bad), (e) => e instanceof ChabiUnavailableError && e.code === "invalid_response");
  }
  assert.deepEqual(toProfile({ id: "u-1", email: "ada@example.com", roles: ["admin"] }).roles, ["admin"]);
  assert.deepEqual(toProfile({ id: "u-1", email: "ada@example.com" }).permissions, []);

  const answer = { code: "c-1", state: "s-1", redirect_uri: "https://app.example.com/cb", redirect_to: "https://app.example.com/cb?code=c-1", expires_in: 60, iss: "https://id.example.com", device: { id: "dev-1" } };
  assert.deepEqual(toAuthorization(answer), {
    code: "c-1", state: "s-1", redirectUri: "https://app.example.com/cb", redirectTo: "https://app.example.com/cb?code=c-1", expiresIn: 60, iss: "https://id.example.com", device: { id: "dev-1" }, raw: answer,
  });
  for (const member of ["code", "state", "iss"]) {
    for (const value of [undefined, null, "", 7]) {
      assert.throws(() => toAuthorization({ ...answer, [member]: value }), (e) => e instanceof ChabiUnavailableError && e.code === "invalid_response", `${member}: ${value}`);
    }
  }
  assert.throws(() => toAuthorization({ ...answer, redirect_to: 7 }), ChabiUnavailableError);

  assert.deepEqual(toIntrospection({ active: false }), { active: false, roles: [], permissions: [], raw: { active: false } });
  const live = { active: true, sub: "u-1", tid: "t-1", client_id: "app_test", sid: "s-1", email: "ada@example.com", roles: ["member"], permissions: ["notes:read"], iss: "https://id.example.com", exp: 1_800_000_900, iat: 1_800_000_000 };
  assert.deepEqual(toIntrospection(live), {
    active: true, sub: "u-1", tid: "t-1", clientId: "app_test", sid: "s-1", email: "ada@example.com", roles: ["member"], permissions: ["notes:read"], iss: "https://id.example.com", exp: 1_800_000_900, iat: 1_800_000_000, raw: live,
  });
  for (const bad of [undefined, null, {}, { active: "true" }, { active: 1 }, { active: true, roles: "admin" }, { active: true, exp: "soon" }]) {
    assert.throws(() => toIntrospection(bad), (e) => e instanceof ChabiUnavailableError && e.code === "invalid_response");
  }

  // The error names the member, a name from the SDK, and nothing of the answer.
  try {
    toTokens({ access_token: ["AT-MARKER"], expires_in: 900, refresh_token: "RT-MARKER" }, now);
    assert.fail("expected an error");
  } catch (e) {
    assert.match(e.message, /access_token/);
    assertClean(e, "AT-MARKER", "RT-MARKER");
  }
});

test("request reaches other routes with the same errors", () =>
  withClient(async (chabi, client) => {
    const tokens = await client.login(password(chabi));

    const me = await client.request("GET", "/api/v1/users/me", { bearer: tokens.accessToken });
    assert.deepEqual(me, { id: chabi.user.id, email: chabi.user.email, name: "Ada", email_verified: true, status: "active", fields: {}, roles: ["member"], permissions: ["notes:read"] });
    assert.equal(last(chabi, "/api/v1/users/me").headers.authorization, `Bearer ${tokens.accessToken}`);

    const bad = await rejection(client.request("GET", "/api/v1/users/me", { bearer: "not-a-token" }));
    assert.ok(bad instanceof ChabiApiError);
    assert.equal(bad.code, "invalid_token");
    assert.equal(bad.status, 401);
    const none = await rejection(client.request("GET", "/api/v1/users/me"));
    assert.equal(none.code, "unauthenticated");
    assert.deepEqual(last(chabi, "/api/v1/users/me").body, {}, "a call with no body gets none");
    const missing = await rejection(client.request("GET", "/api/v1/nothing-here"));
    assert.ok(missing instanceof ChabiApiError);
    assert.equal(missing.code, "not_found");
    assert.equal(missing.status, 404);

    // Without a bearer token, a JSON body gets the application's client ID, and the application's own body is not changed.
    const body = password(chabi);
    const data = await client.request("POST", LOGIN, { body });
    assert.equal(typeof data.access_token, "string");
    assert.deepEqual(last(chabi, LOGIN).body, { ...body, client_id: chabi.clientId });
    assert.deepEqual(body, password(chabi));
    assert.equal(last(chabi, LOGIN).headers.authorization, undefined);
    // Chabi refuses a member it does not know, so a route that takes no client ID can be called without one.
    const anonymous = await rejection(client.request("POST", LOGIN, { body, identify: false }));
    assert.equal(anonymous.code, "invalid_client");
    assert.deepEqual(last(chabi, LOGIN).body, body);
    // With a bearer token the call is the user's, and the body goes as it is.
    await rejection(client.request("POST", LOGIN, { body, bearer: tokens.accessToken }));
    assert.deepEqual(last(chabi, LOGIN).body, body);
    assert.equal(last(chabi, LOGIN).headers.authorization, `Bearer ${tokens.accessToken}`);

    assert.equal(await client.request("POST", "/api/v1/auth/logout", { body: { refresh_token: tokens.refreshToken } }), undefined);
    const wrong = await rejection(client.request("POST", LOGIN, { body: { email: chabi.user.email, password: "not the password" } }));
    assert.ok(wrong instanceof ChabiApiError);
    assert.equal(wrong.code, "invalid_credentials");

    const count = chabi.requests.length;
    assert.ok((await rejection(client.request("TRACE", "/api/v1/users/me"))) instanceof TypeError);
    assert.ok((await rejection(client.request("GET", "api/v1/users/me"))) instanceof TypeError);
    assert.ok((await rejection(client.request("GET", "/api/v1/users/me", { bearer: "" }))) instanceof TypeError);
    assert.equal(chabi.requests.length, count);
  }));

test("a request body cannot smuggle a client secret", () =>
  withClient(async (chabi, client) => {
    const { accessToken } = await client.login(password(chabi));
    const count = chabi.requests.length;
    class Inherited {
      toJSON() {
        return { ...password(chabi), client_secret: "SECRET-MARKER" };
      }
    }
    // The second reading of this body differs from the first: what was checked has to be what is sent.
    const changing = () => {
      let reads = 0;
      return { ...password(chabi), toJSON: () => (reads++ === 0 ? {} : { client_secret: "SECRET-MARKER" }) };
    };
    const bodies = {
      // Go matches the members of a JSON object without regard to case, by Unicode folding: U+017F is an s.
      "another case": () => ({ ...password(chabi), Client_Secret: "SECRET-MARKER" }),
      "upper case": () => ({ ...password(chabi), CLIENT_SECRET: "SECRET-MARKER" }),
      "a long s": () => ({ ...password(chabi), "client_\u017fecret": "SECRET-MARKER" }),
      "the camelCase name in another case": () => ({ ...password(chabi), CLIENTSECRET: "SECRET-MARKER" }),
      "the name of the single sign-on routes": () => ({ sign_in_client_id: "app_1", sign_in_client_secret: "SECRET-MARKER" }),
      "that name in another case": () => ({ "Sign_In_Client_\u017fecret": "SECRET-MARKER" }),
      "that name in camelCase": () => ({ signInClientSecret: "SECRET-MARKER" }),
      "its own toJSON": () => ({ ...password(chabi), toJSON: () => ({ client_secret: "SECRET-MARKER" }) }),
      "a toJSON on its prototype": () => new Inherited(),
    };
    const ways = { "with the client ID": {}, "without identification": { identify: false }, "with a bearer token": { bearer: accessToken } };
    for (const [way, options] of Object.entries(ways)) {
      for (const [what, body] of Object.entries(bodies)) {
        const refused = await rejection(client.request("POST", LOGIN, { body: body(), ...options }));
        assert.ok(refused instanceof TypeError, `${what}, ${way}: ${refused}`);
        assertClean(refused, "SECRET-MARKER");
      }
    }
    assert.equal(chabi.requests.length, count, "nothing was sent");
    for (const options of Object.values(ways)) {
      await rejection(client.request("POST", LOGIN, { body: changing(), ...options }));
      assert.doesNotMatch(JSON.stringify(last(chabi, LOGIN).body), /secret/i);
    }
  }));

test("a request body is sent as JSON.stringify writes it", () =>
  withClient(async (chabi, client) => {
    const { accessToken } = await client.login(password(chabi));
    class Login {
      #held = password(chabi);
      note = "not part of the JSON form";
      toJSON() {
        return this.#held;
      }
    }
    for (const [options, extra] of [[{}, { client_id: chabi.clientId }], [{ identify: false }, {}], [{ bearer: accessToken }, {}]]) {
      await client.request("POST", LOGIN, { body: new Login(), ...options }).catch(() => undefined);
      assert.deepEqual(last(chabi, LOGIN).body, { ...password(chabi), ...extra });
      assert.equal(last(chabi, LOGIN).headers["content-type"], "application/json");
    }
    const count = chabi.requests.length;
    assert.ok((await rejection(client.request("POST", LOGIN, { body: () => 1 }))) instanceof TypeError, "no JSON form");
    assert.equal(chabi.requests.length, count);
  }));

test("authorize names a missing pkce", () =>
  withClient(async (chabi, client) => {
    for (const pkce of [undefined, null, "text"]) {
      const error = await rejection(client.authorize({ ...password(chabi), redirectUri: REDIRECT, pkce }));
      assert.ok(error instanceof TypeError);
      assert.match(error.message, /^pkce /);
    }
    assert.equal(chabi.requests.length, 0);
  }));

test("the client's errors do not carry secrets", () =>
  withClient(async (chabi) => {
    // A fetch that fails the way the worst one could: its error quotes the whole request and carries it.
    const loud = async (url, init) => {
      const error = new TypeError(`fetch failed for ${url} with ${init.body} and ${JSON.stringify(init.headers)}`);
      error.cause = Object.assign(new Error(`cannot send ${init.body}`), { code: "ECONNRESET", request: init });
      error.request = init;
      throw error;
    };
    const dead = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId, fetch: loud });
    const pkce = await createPkce();
    const calls = [
      [() => dead.register({ email: "EMAIL-MARKER@example.com", password: "PW-MARKER" }), ["PW-MARKER", "EMAIL-MARKER"]],
      [() => dead.login({ email: "EMAIL-MARKER@example.com", password: "PW-MARKER", deviceToken: "DEVICE-MARKER" }), ["PW-MARKER", "EMAIL-MARKER", "DEVICE-MARKER"]],
      [() => dead.loginMfa({ mfaToken: "MFATOKEN-MARKER", mfaCode: "CODE-MARKER" }), ["MFATOKEN-MARKER", "CODE-MARKER"]],
      [() => dead.refresh("RT-MARKER"), ["RT-MARKER"]],
      [() => dead.logout("RT-MARKER"), ["RT-MARKER"]],
      [() => dead.profile("AT-MARKER"), ["AT-MARKER"]],
      [() => dead.authorize({ email: "EMAIL-MARKER@example.com", password: "PW-MARKER", redirectUri: REDIRECT, pkce }), ["PW-MARKER", "EMAIL-MARKER", pkce.challenge]],
      [() => dead.authorize({ mfaToken: "MFATOKEN-MARKER", mfaCode: "CODE-MARKER", redirectUri: REDIRECT, pkce }), ["MFATOKEN-MARKER", "CODE-MARKER"]],
      [() => dead.exchangeCode({ code: "AUTHCODE-MARKER", redirectUri: REDIRECT, verifier: "VERIFIER-MARKER" }), ["AUTHCODE-MARKER", "VERIFIER-MARKER"]],
      [() => dead.signInWithPkce({ email: "EMAIL-MARKER@example.com", password: "PW-MARKER", redirectUri: REDIRECT }), ["PW-MARKER", "EMAIL-MARKER"]],
      [() => dead.request("POST", "/api/v1/users/me/password", { body: { current_password: "PW-MARKER" }, bearer: "AT-MARKER" }), ["PW-MARKER", "AT-MARKER"]],
    ];
    for (const [call, markers] of calls) {
      const error = await rejection(call());
      assert.ok(error instanceof ChabiUnavailableError, `expected a ChabiUnavailableError, got ${error?.name}: ${error?.message}`);
      assert.equal(error.code, "unavailable");
      assertClean(error, ...markers);
      assert.equal(error.cause.code, "ECONNRESET", "the cause keeps the name and the code of the failure");
      assert.deepEqual(Object.keys(error.cause).sort(), ["code", "name"], "and nothing else");
    }

    // The exchange fails after a real authorization: the code, the state and the verifier of that sign-in are in no error.
    const seen = [];
    let failAt = "error";
    const watching = async (url, init) => {
      if (String(url).endsWith(TOKEN)) {
        seen.push(Object.fromEntries(new URLSearchParams(init.body)));
        if (failAt === "network") return loud(url, init);
        if (failAt === "garbage") return new Response(`<html>${init.body}</html>`, { status: 200 });
      }
      return fetch(url, init);
    };
    const client = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId, fetch: watching });
    for (const [mode, code] of [["error", "internal_error"], ["network", "unavailable"], ["garbage", "invalid_response"]]) {
      failAt = mode;
      if (mode === "error") chabi.failNext(TOKEN, 500);
      const error = await rejection(client.signInWithPkce({ ...password(chabi), redirectUri: REDIRECT }));
      assert.equal(error.code, code);
      const form = seen.at(-1);
      const asked = last(chabi, AUTHORIZE).body;
      assert.match(form.code, /^code_/);
      assertClean(error, form.code, form.code_verifier, asked.state, asked.code_challenge, chabi.user.password);
    }
    assert.equal(seen.length, 3);

    // An argument of the wrong type is named, not shown.
    const real = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId });
    const wrong = [
      () => real.login({ email: "ada@example.com", password: ["PW-MARKER"] }),
      () => real.loginMfa({ mfaToken: "MFATOKEN-MARKER", mfaCode: 987654321 }),
      () => real.loginMfa({ mfaToken: ["MFATOKEN-MARKER"], mfaCode: "CODE-MARKER" }),
      () => real.refresh(["RT-MARKER"]),
      () => real.logout({ refreshToken: "RT-MARKER" }),
      () => real.profile(["AT-MARKER"]),
      () => real.exchangeCode({ code: ["AUTHCODE-MARKER"], redirectUri: REDIRECT, verifier: "VERIFIER-MARKER" }),
      () => real.exchangeCode({ code: "AUTHCODE-MARKER", redirectUri: REDIRECT, verifier: ["VERIFIER-MARKER"] }),
      () => real.login({ email: "ada@example.com", password: "PW-MARKER", deviceToken: ["DEVICE-MARKER"] }),
    ];
    const count = chabi.requests.length;
    for (const call of wrong) {
      const error = await rejection(call());
      assert.ok(error instanceof TypeError, `expected a TypeError, got ${error?.name}: ${error?.message}`);
      assertClean(error, "PW-MARKER", "MFATOKEN-MARKER", "CODE-MARKER", "987654321", "RT-MARKER", "AT-MARKER", "AUTHCODE-MARKER", "VERIFIER-MARKER", "DEVICE-MARKER");
    }
    assert.equal(chabi.requests.length, count, "nothing was sent");
  }));
