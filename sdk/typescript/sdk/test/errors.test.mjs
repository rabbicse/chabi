import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import {
  VERSION,
  Codes,
  ChabiError,
  ChabiApiError,
  MfaRequiredError,
  ChabiUnavailableError,
  SignedOutError,
  TokenError,
  ForbiddenError,
  KeysUnavailableError,
} from "../dist/index.js";
import { apiError } from "../dist/errors.js";

const mfaRequired = () =>
  apiError({
    status: 401,
    code: "mfa_required",
    message: "MFA is required",
    details: { mfa_token: "MFA-MARKER", expires_in: "300" },
  });

test("errors keep Chabi's code and status", () => {
  const e = apiError({ status: 409, code: "email_taken", message: "m" });
  assert.ok(e instanceof ChabiApiError);
  assert.ok(e instanceof ChabiError);
  assert.ok(e instanceof Error);
  assert.equal(e.code, "email_taken");
  assert.equal(e.status, 409);
  assert.equal(e.name, "ChabiApiError");
  assert.equal(e.message, "m");
  assert.equal(e.requestId, undefined);
  assert.equal(e.retryAfter, undefined);
  assert.deepEqual(e.details, {});

  const unknown = apiError({ status: 418, code: "brand_new_code", message: "m" });
  assert.equal(unknown.code, "brand_new_code");
  assert.equal(unknown.constructor, ChabiApiError);

  const limited = apiError({ status: 429, code: "rate_limited", message: "slow down", requestId: "req-1", retryAfter: 17 });
  assert.equal(limited.retryAfter, 17);
  assert.equal(limited.requestId, "req-1");
  assert.deepEqual(limited.toJSON(), {
    name: "ChabiApiError",
    code: "rate_limited",
    message: "slow down",
    status: 429,
    requestId: "req-1",
    retryAfter: 17,
  });
  assert.deepEqual(e.toJSON(), { name: "ChabiApiError", code: "email_taken", message: "m", status: 409 });
});

test("mfa_required becomes MfaRequiredError", () => {
  const e = mfaRequired();
  assert.ok(e instanceof MfaRequiredError);
  assert.ok(e instanceof ChabiApiError);
  assert.equal(e.name, "MfaRequiredError");
  assert.equal(e.code, "mfa_required");
  assert.equal(e.status, 401);
  assert.equal(e.mfaToken, "MFA-MARKER");
  assert.equal(e.expiresIn, 300);

  for (const details of [undefined, {}, { expires_in: "300" }, { mfa_token: "" }]) {
    const plain = apiError({ status: 401, code: "mfa_required", message: "m", details });
    assert.equal(plain.constructor, ChabiApiError);
    assert.equal(plain.code, "mfa_required");
  }
  // Another code with an mfa_token in its details is not the MFA step.
  const other = apiError({ status: 401, code: "invalid_credentials", message: "m", details: { mfa_token: "x" } });
  assert.equal(other.constructor, ChabiApiError);
  // A lifetime that is not a number is 0, not NaN.
  const odd = apiError({ status: 401, code: "mfa_required", message: "m", details: { mfa_token: "t", expires_in: "soon" } });
  assert.equal(odd.expiresIn, 0);
});

test("errors do not carry secrets", () => {
  const withPassword = apiError({
    status: 400,
    code: "validation_failed",
    message: "validation failed",
    details: { password: "PW-MARKER" },
  });
  for (const e of [mfaRequired(), withPassword]) {
    const forms = {
      string: String(e),
      message: e.message,
      json: JSON.stringify(e),
      spread: JSON.stringify({ ...e }),
      nested: JSON.stringify({ error: e }),
      inspect: inspect(e, { depth: Infinity }),
      stack: e.stack,
    };
    for (const [form, text] of Object.entries(forms)) {
      assert.equal(typeof text, "string", form);
      assert.ok(!text.includes("MFA-MARKER"), `${e.name} ${form} carries the mfa_token`);
      assert.ok(!text.includes("PW-MARKER"), `${e.name} ${form} carries details`);
    }
    assert.ok(!Object.keys(e).includes("details"));
    assert.ok(!Object.keys(e).includes("mfaToken"));
    assert.ok(!("details" in e.toJSON()));
    assert.ok(!("mfaToken" in e.toJSON()));
    assert.ok(Object.isFrozen(e.details));
    assert.throws(() => {
      e.details = {};
    }, TypeError);
  }
  assert.equal(withPassword.details.password, "PW-MARKER");
  assert.equal(mfaRequired().details.mfa_token, "MFA-MARKER");
  assert.equal(mfaRequired().mfaToken, "MFA-MARKER");

  // The session's end names its cause without printing what the cause keeps private.
  const signedOut = new SignedOutError(withPassword);
  assert.equal(signedOut.cause, withPassword);
  for (const text of [String(signedOut), JSON.stringify(signedOut), inspect(signedOut, { depth: Infinity }), signedOut.stack]) {
    assert.ok(!text.includes("PW-MARKER"));
  }

  // The two errors that stand for an outage take a cause from outside the SDK (a fetch error,
  // which can hold the request or the bytes of an answer). They keep its name and code only.
  const outside = Object.assign(new TypeError("fetch failed for Bearer AT-MARKER", { cause: Object.assign(new Error("AT-MARKER"), { code: "ECONNREFUSED" }) }), {
    data: "AT-MARKER",
  });
  for (const e of [new ChabiUnavailableError("unavailable", "no answer", { cause: outside }), new KeysUnavailableError(undefined, { cause: outside })]) {
    assert.notEqual(e.cause, outside);
    assert.equal(e.cause.name, "TypeError");
    assert.equal(e.cause.code, "ECONNREFUSED");
    for (const text of [String(e), JSON.stringify(e), inspect(e, { depth: Infinity, showHidden: true }), e.stack]) {
      assert.ok(!text.includes("AT-MARKER"), `${e.name} carries its cause: ${text}`);
    }
  }
  assert.equal(new ChabiUnavailableError("unavailable", "no answer").cause, undefined);
  assert.equal(new KeysUnavailableError().cause, undefined);
});

test("token errors have the statuses the examples use", () => {
  const expired = new TokenError("token_expired", "exp");
  assert.ok(expired instanceof ChabiError);
  assert.equal(expired.name, "TokenError");
  assert.equal(expired.status, 401);
  assert.equal(expired.code, "token_expired");
  assert.equal(expired.reason, "exp");
  assert.ok(!expired.message.includes("exp"));
  const invalid = new TokenError("invalid_token", "signature");
  assert.equal(invalid.code, "invalid_token");
  assert.equal(invalid.message, expired.message);
  assert.ok(!invalid.message.includes("signature"));
  assert.ok(!JSON.stringify(invalid).includes("signature"));
  assert.ok(!String(invalid).includes("signature"));
  assert.deepEqual(invalid.toJSON(), { name: "TokenError", code: "invalid_token", message: invalid.message, status: 401 });
  assert.equal(new TokenError("missing_token", "no header").code, "missing_token");

  const forbidden = new ForbiddenError();
  assert.ok(forbidden instanceof ChabiError);
  assert.equal(forbidden.name, "ForbiddenError");
  assert.equal(forbidden.status, 403);
  assert.equal(forbidden.code, "forbidden");

  const keys = new KeysUnavailableError();
  assert.ok(keys instanceof ChabiError);
  assert.equal(keys.name, "KeysUnavailableError");
  assert.equal(keys.status, 503);
  assert.equal(keys.code, "identity_unavailable");

  const down = new ChabiUnavailableError("unavailable", "no answer");
  assert.ok(down instanceof ChabiError);
  assert.ok(!(down instanceof ChabiApiError));
  assert.equal(down.name, "ChabiUnavailableError");
  assert.equal(down.code, "unavailable");
  assert.equal(new ChabiUnavailableError("invalid_response", "m").code, "invalid_response");

  const signedOut = new SignedOutError();
  assert.ok(signedOut instanceof ChabiError);
  assert.equal(signedOut.name, "SignedOutError");
  assert.equal(signedOut.code, "signed_out");
  assert.equal(signedOut.cause, undefined);
});

test("Codes are frozen snake_case strings", () => {
  assert.ok(Object.isFrozen(Codes));
  for (const [name, value] of Object.entries(Codes)) {
    assert.match(value, /^[a-z_]+$/, name);
    // The name is the code in camelCase.
    assert.equal(name, value.replace(/_([a-z])/g, (_, c) => c.toUpperCase()));
  }
  assert.equal(Codes.mfaRequired, "mfa_required");
  for (const name of [
    "invalidJson", "validationFailed", "invalidInput", "invalidRequest", "unauthenticated", "invalidToken",
    "invalidClient", "invalidCredentials", "mfaRequired", "invalidMfaToken", "invalidMfaCode",
    "invalidRefreshToken", "refreshTokenReused", "forbidden", "originNotAllowed", "accountDisabled",
    "emailNotVerified", "notFound", "emailTaken", "accountLocked", "rateLimited", "invalidGrant",
    "unsupportedGrantType", "invalidRedirectUri", "internalError",
  ]) {
    assert.equal(typeof Codes[name], "string", name);
  }
});

test("VERSION equals package.json", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(VERSION, pkg.version);
});
