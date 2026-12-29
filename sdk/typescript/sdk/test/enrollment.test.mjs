// The set-up of MFA that a tenant requires, at the sign-in (401 mfa_enrollment_required).
import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { ChabiApiError, ChabiUnavailableError, Codes, MfaEnrollmentRequiredError, MfaRequiredError } from "../dist/index.js";
import { PublicClient, createPkce } from "../dist/client.js";
import { ConfidentialClient } from "../dist/server.js";
import { startFakeChabi } from "./fake-chabi.mjs";

const REDIRECT = "https://app.example.com/callback";
const ENROLL = "/api/v1/auth/login/mfa/enroll";
const LOGIN_MFA = "/api/v1/auth/login/mfa";
const AUTHORIZE = "/api/v1/oauth/authorize";

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

const last = (chabi, path) => chabi.requests.filter((r) => r.path === path).at(-1);
const password = (who) => ({ email: who.email, password: who.password });

/** Runs `run` with a fake Chabi and each of the two clients on it. */
async function withBoth(run) {
  for (const make of [
    (chabi) => new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId }),
    (chabi) => new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: chabi.clientSecret }),
  ]) {
    const confidential = make.toString().includes("Confidential");
    const chabi = await startFakeChabi(confidential ? { clientSecret: "a client secret" } : {});
    try {
      await run(chabi, make(chabi), confidential);
    } finally {
      await chabi.close();
    }
  }
}

async function enrollmentOf(promise) {
  const error = await rejection(promise);
  assert.ok(error instanceof MfaEnrollmentRequiredError, `${error}`);
  return error;
}

test("a sign-in of a user who must set up MFA gets a typed error with the token", () =>
  withBoth(async (chabi, client) => {
    const error = await enrollmentOf(client.login(password(chabi.enrollee)));
    assert.ok(error instanceof ChabiApiError);
    assert.ok(!(error instanceof MfaRequiredError));
    assert.deepEqual([error.name, error.status, error.code, error.expiresIn], ["MfaEnrollmentRequiredError", 401, Codes.mfaEnrollmentRequired, 600]);
    const token = error.enrollmentToken;
    assert.ok(token.startsWith("enr_"));
    for (const form of [String(error), JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity }), error.stack]) {
      assert.ok(!form.includes(token), form);
    }
  }));

test("the set-up: enrol, then the second step with the enrollment token", () =>
  withBoth(async (chabi, client, confidential) => {
    const { enrollmentToken } = await enrollmentOf(client.login(password(chabi.enrollee)));
    const setup = await client.beginMfaEnrollment({ enrollmentToken });
    assert.equal(setup.secret, chabi.enrollee.secret);
    assert.ok(setup.otpauthUri.startsWith("otpauth://"));
    assert.equal(setup.expiresIn, 600);
    const enroll = last(chabi, ENROLL);
    assert.deepEqual(enroll.body, confidential ? { enrollment_token: enrollmentToken } : { client_id: chabi.clientId, enrollment_token: enrollmentToken });
    assert.equal(enroll.headers.authorization !== undefined, confidential);

    const wrong = await rejection(client.loginMfa({ enrollmentToken, mfaCode: "000000" }));
    assert.equal(wrong.code, Codes.invalidMfaCode);
    const tokens = await client.loginMfa({ enrollmentToken, mfaCode: chabi.enrollmentCode, rememberDevice: true });
    assert.equal(tokens.recoveryCodes.length, 10);
    assert.ok(tokens.accessToken && tokens.refreshToken);
    assert.equal(last(chabi, LOGIN_MFA).body.enrollment_token, enrollmentToken);
    assert.equal("mfa_token" in last(chabi, LOGIN_MFA).body, false);

    const spent = await rejection(client.beginMfaEnrollment({ enrollmentToken }));
    assert.equal(spent.code, Codes.invalidEnrollmentToken);
    // From now on it is the usual second step.
    const step = await rejection(client.login(password(chabi.enrollee)));
    assert.ok(step instanceof MfaRequiredError, `${step}`);
    const again = await client.loginMfa({ mfaToken: step.mfaToken, mfaCode: chabi.enrollmentCode });
    assert.equal(again.recoveryCodes, undefined);
  }));

test("the set-up through authorize keeps the state and iss checks and hands on the recovery codes", () =>
  withBoth(async (chabi, client) => {
    const pkce = await createPkce();
    const given = { ...password(chabi.enrollee), redirectUri: REDIRECT, pkce };
    const { enrollmentToken } = await enrollmentOf(client.authorize(given));
    await client.beginMfaEnrollment({ enrollmentToken });
    const second = { enrollmentToken, mfaCode: chabi.enrollmentCode, redirectUri: REDIRECT, pkce };
    for (const change of [(d) => ({ ...d, state: "another" }), (d) => ({ ...d, iss: "https://evil.example" })]) {
      chabi.alterNext(AUTHORIZE, change);
      const error = await rejection(client.authorize(second));
      assert.ok(error instanceof ChabiUnavailableError && error.code === "invalid_response", `${error}`);
      chabi.forgetEnrollment();
      await client.beginMfaEnrollment({ enrollmentToken });
    }
    // Sent with the password, the token takes its place.
    const authorization = await client.authorize({ ...second, ...password(chabi.enrollee) });
    assert.equal(authorization.recoveryCodes.length, 10);
    const { body } = last(chabi, AUTHORIZE);
    assert.equal(body.enrollment_token, enrollmentToken);
    assert.equal("password" in body || "mfa_token" in body, false);
    const tokens = await client.exchangeCode({ code: authorization.code, redirectUri: REDIRECT, verifier: pkce.verifier });
    assert.ok(tokens.accessToken);
  }));

test("signInWithPkce takes the set-up and keeps the recovery codes", async () => {
  const chabi = await startFakeChabi();
  try {
    const client = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId });
    const { enrollmentToken } = await enrollmentOf(client.signInWithPkce({ ...password(chabi.enrollee), redirectUri: REDIRECT }));
    await client.beginMfaEnrollment({ enrollmentToken });
    const tokens = await client.signInWithPkce({ enrollmentToken, mfaCode: chabi.enrollmentCode, redirectUri: REDIRECT });
    assert.equal(tokens.recoveryCodes.length, 10);
    const session = client.session();
    await session.adopt(tokens);
    assert.ok((await session.accessToken({ rejected: tokens.accessToken })) !== tokens.accessToken);
  } finally {
    await chabi.close();
  }
});

test("the set-up checks what it is given, and what it is answered", async () => {
  const chabi = await startFakeChabi();
  try {
    const client = new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId });
    for (const input of [{}, { enrollmentToken: "" }, { enrollmentToken: 5 }]) {
      assert.ok((await rejection(client.beginMfaEnrollment(input))) instanceof TypeError);
    }
    assert.ok((await rejection(client.loginMfa({ enrollmentToken: "", mfaCode: "1" }))) instanceof TypeError);
    assert.equal(chabi.requests.length, 0);
    const { enrollmentToken } = await enrollmentOf(client.login(password(chabi.enrollee)));
    for (const change of [(d) => ({ ...d, secret: undefined }), (d) => ({ ...d, otpauth_uri: 5 })]) {
      chabi.alterNext(ENROLL, change);
      assert.equal((await rejection(client.beginMfaEnrollment({ enrollmentToken }))).code, "invalid_response");
    }
    // Two tokens are for Chabi to refuse.
    const both = await rejection(client.loginMfa({ enrollmentToken, mfaToken: "mfa_x", mfaCode: "000000" }));
    assert.equal(both.code, Codes.invalidRequest);
  } finally {
    await chabi.close();
  }
});
