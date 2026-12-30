import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, createPublicKey, generateKeyPairSync, sign as signBytes } from "node:crypto";
import { inspect } from "node:util";
import { setTimeout as sleep } from "node:timers/promises";
import { KeysUnavailableError, TokenError } from "../dist/index.js";
import { Claims, MAX_LEEWAY_SECONDS, MAX_TOKEN_BYTES, createVerifier } from "../dist/verify.js";
import { startFakeChabi } from "./fake-chabi.mjs";
import { newRsaKey } from "./keys.mjs";

/** No test here waits longer than this: a rule that is broken fails its test by name instead of hanging the run. */
const LIMIT = { timeout: 20_000 };

/**
 * Runs `run` with a fake Chabi, a verifier for its application and the clock the
 * verifier reads. `verifier(options)` makes another verifier on the same fake and clock.
 */
async function withVerifier(run, options = {}) {
  const chabi = await startFakeChabi();
  // The fake stamps tokens with the real time as it signs them. The verifier's clock stands
  // still, a little ahead of that, so that no token of a test is "not yet valid" by a second.
  const clock = { t: Date.now() + 30_000 };
  const verifier = (extra = {}) =>
    createVerifier({
      issuer: chabi.issuer,
      audience: chabi.clientId,
      timeoutMs: 2000,
      staleWaitMs: 20,
      now: () => clock.t,
      ...extra,
    });
  try {
    return await run({ chabi, clock, verifier, v: verifier(options), seconds: () => Math.floor(clock.t / 1000) });
  } finally {
    chabi.jwks.stall(false);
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

/** Asserts that `promise` rejects with a TokenError of this code (and reason, when given), and returns it. */
async function refused(promise, code = "invalid_token", reason) {
  const error = await rejection(promise);
  assert.ok(error instanceof TokenError, `expected a TokenError, got ${error?.name}: ${error?.message}`);
  assert.equal(error.code, code, `reason: ${error.reason}`);
  assert.equal(error.status, 401);
  if (reason !== undefined) assert.equal(error.reason, reason);
  return error;
}

const b64url = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");

/** The payload of a token, unverified. */
const payloadOf = (token) => JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());

test("a valid access token verifies and its claims are read", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const token = await chabi.signAccessToken({ sid: "session-1" });
    const signed = payloadOf(token);
    const claims = await v.verify(token);

    assert.ok(claims instanceof Claims);
    assert.equal(claims.iss, chabi.issuer);
    assert.equal(claims.sub, chabi.user.id);
    assert.deepEqual(claims.aud, [chabi.clientId]);
    assert.equal(claims.exp, signed.exp);
    assert.equal(claims.nbf, signed.nbf);
    assert.equal(claims.iat, signed.iat);
    assert.equal(claims.jti, signed.jti);
    assert.equal(claims.sid, "session-1");
    assert.equal(claims.tid, "tenant-1");
    assert.equal(claims.clientId, chabi.clientId);
    assert.equal(claims.email, chabi.user.email);
    assert.deepEqual(claims.roles, ["member"]);
    assert.deepEqual(claims.permissions, ["notes:read"]);
    assert.equal(claims.raw.token_use, "access");
    assert.deepEqual(claims.raw, signed);
    assert.ok(Object.isFrozen(claims.raw));
    assert.ok(Object.isFrozen(claims.raw.roles));
    assert.equal(chabi.jwks.fetches, 1);

    // `aud` as one string is read as a list of one.
    assert.deepEqual((await v.verify(await chabi.signAccessToken({ aud: chabi.clientId }))).aud, [chabi.clientId]);

    // The shape of a client-credentials token: no session, no email, the application as the subject.
    const machine = await v.verify(
      await chabi.signAccessToken({ sub: chabi.clientId, email: undefined, roles: undefined, permissions: undefined }),
    );
    assert.equal(machine.sub, chabi.clientId);
    assert.equal(machine.sid, undefined);
    assert.equal(machine.email, undefined);
    assert.deepEqual(machine.roles, []);
    assert.deepEqual(machine.permissions, []);

    assert.equal(chabi.jwks.fetches, 1);
  });
});

test("the verifier's options are checked when it is made", LIMIT, () => {
  const base = { issuer: "https://id.example.com", audience: "app" };
  assert.ok(createVerifier(base));
  for (const bad of [
    { issuer: "" },
    { issuer: undefined },
    { issuer: 7 },
    { issuer: "///" },
    { issuer: "not a url" },
    { cacheTtlSeconds: 0 },
    { cacheTtlSeconds: Number.NaN },
    { timeoutMs: -1 },
    { staleWaitMs: -1 },
    { jwksUrl: "http://id.example.com/.well-known/jwks.json" },
  ]) {
    assert.throws(() => createVerifier({ ...base, ...bad }), TypeError, JSON.stringify(bad));
  }
  assert.throws(() => createVerifier(undefined), TypeError);
});

test("only the three RSA algorithms are accepted", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier, v }) => {
    const key = chabi.keys[0];
    const claims = payloadOf(await chabi.signAccessToken());
    const input = (alg) => `${b64url({ alg, typ: "JWT", kid: "key-1" })}.${b64url(claims)}`;
    const pem = createPublicKey(key.privateKey).export({ type: "spki", format: "pem" });
    const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });

    const none = `${input("none")}.`;
    const hs256 = `${input("HS256")}.${createHmac("sha256", pem).update(input("HS256")).digest("base64url")}`;
    // A real RSASSA-PSS signature by the very key the fake publishes.
    const ps256 = `${input("PS256")}.${signBytes("sha256", Buffer.from(input("PS256")), { key: key.privateKey, padding: 6, saltLength: 32 }).toString("base64url")}`;
    const es256 = `${input("ES256")}.${signBytes("sha256", Buffer.from(input("ES256")), { key: ec.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;

    for (const [name, token] of Object.entries({ none, hs256, ps256, es256 })) {
      await refused(v.verify(token), "invalid_token", "algorithm");
      assert.equal(chabi.jwks.fetches, 0, `${name}: refused before any key is looked up or fetched`);
    }
    // Header members that are not an algorithm name at all.
    for (const alg of [undefined, null, 256, ["RS256"], "rs256", ""]) {
      await refused(v.verify(`${input(alg)}.AAAA`), "invalid_token", "algorithm");
    }
    assert.equal(chabi.jwks.fetches, 0);

    // A token with no usable key ID is refused before the key set is asked, too.
    for (const kid of [undefined, "", 7]) {
      const header = b64url({ alg: "RS256", typ: "JWT", kid });
      await refused(v.verify(`${header}.${b64url(claims)}.AAAA`), "invalid_token", "kid");
    }
    assert.equal(chabi.jwks.fetches, 0);

    const base = { issuer: chabi.issuer, audience: chabi.clientId };
    for (const algorithms of [["HS256"], [], ["RS256", "none"], ["PS256"], ["ES256"], "RS256", [undefined]]) {
      assert.throws(() => createVerifier({ ...base, algorithms }), TypeError, JSON.stringify(algorithms));
    }

    // A verifier told to accept one algorithm refuses a valid token of another, again without a fetch.
    const rs512only = verifier({ algorithms: ["RS512"] });
    await refused(rs512only.verify(await chabi.signAccessToken()), "invalid_token", "algorithm");
    assert.equal(chabi.jwks.fetches, 0);
    assert.ok(await rs512only.verify(await chabi.signAccessToken({}, { alg: "RS512" })));

    for (const alg of ["RS256", "RS384", "RS512"]) {
      assert.equal((await v.verify(await chabi.signAccessToken({}, { alg }))).sub, chabi.user.id, alg);
    }
  });
});

test("a key verifies only the algorithm it is published for", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    // The RSA key is the same one; only the algorithm it is published for differs.
    const crossed = await chabi.signAccessToken({}, { alg: "RS256", kid: "key-1-rs512" });
    await refused(v.verify(crossed), "invalid_token", "unknown key");
    await refused(v.verify(await chabi.signAccessToken({}, { alg: "RS512", kid: "key-1" })), "invalid_token", "unknown key");
    await refused(v.verify(await chabi.signAccessToken({}, { alg: "RS384", kid: "key-1-rs512" })), "invalid_token", "unknown key");
    assert.ok(await v.verify(await chabi.signAccessToken({}, { alg: "RS512", kid: "key-1-rs512" })));
    // The crossed token is still refused once the key has been used for its own algorithm.
    await refused(v.verify(crossed), "invalid_token", "unknown key");
  });
});

test("every key shape the key set accepts verifies a real token", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier }) => {
    const { n, e } = chabi.keys[0].publicJwk;
    assert.equal(e, "AQAB");
    const zeroPadded = Buffer.concat([Buffer.alloc(1), Buffer.from(n, "base64url")]).toString("base64url");
    const other = newRsaKey();
    const jwks = {
      keys: [
        { kty: "RSA", kid: "bare", n, e },
        { kty: "RSA", kid: "sig", use: "sig", n, e },
        { kty: "RSA", kid: "named", use: "sig", alg: "RS384", n, e },
        { kty: "RSA", kid: "padded-n", n: zeroPadded, e }, // a leading zero byte, as a signed big integer is written
        { kty: "RSA", kid: "padded-n-named", alg: "RS512", n: zeroPadded, e },
        { kty: "RSA", kid: "padded-e", n, e: "AAEAAQ" }, // 00 01 00 01
        { kty: "RSA", kid: "extra", use: "sig", alg: "RS256", n, e, key_ops: ["verify"], ext: true, x5t: "abc", d: "AAAA" },
        { kty: "RSA", kid: "other", n: other.publicJwk.n, e: other.publicJwk.e },
      ],
    };
    let fetches = 0;
    const v = verifier({
      fetch: async () => {
        fetches++;
        return new Response(JSON.stringify(jwks), { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });

    for (const alg of ["RS256", "RS384", "RS512"]) {
      for (const kid of ["bare", "sig", "padded-n", "padded-e"]) {
        assert.equal((await v.verify(await chabi.signAccessToken({}, { alg, kid }))).sub, chabi.user.id, `${kid} ${alg}`);
      }
    }
    assert.ok(await v.verify(await chabi.signAccessToken({}, { alg: "RS384", kid: "named" })));
    assert.ok(await v.verify(await chabi.signAccessToken({}, { alg: "RS512", kid: "padded-n-named" })));
    assert.ok(await v.verify(await chabi.signAccessToken({}, { alg: "RS256", kid: "extra" })));
    assert.ok(await v.verify(await chabi.signAccessToken({}, { key: { kid: "other", privateKey: other.privateKey } })));
    // The key ID picks the key: the right signature under another key's ID is refused.
    await refused(v.verify(await chabi.signAccessToken({}, { kid: "other" })), "invalid_token", "signature");
    assert.equal(fetches, 1);
  });
});

test("a token of another issuer is refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier, v }) => {
    await refused(v.verify(await chabi.signAccessToken({ iss: chabi.issuer + "/" })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ iss: "https://other.example.com" })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ iss: chabi.issuer.toUpperCase() })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ iss: undefined })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ iss: [chabi.issuer] })), "invalid_token", "claims");

    // Trailing slashes of the configured issuer are dropped; the token's are not.
    const slashed = verifier({ issuer: chabi.issuer + "//" });
    assert.ok(await slashed.verify(await chabi.signAccessToken()));
    await refused(slashed.verify(await chabi.signAccessToken({ iss: chabi.issuer + "//" })), "invalid_token", "iss");
  });
});

test("a token for another application is refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier, v }) => {
    await refused(v.verify(await chabi.signAccessToken({ aud: "app_other" })), "invalid_token", "aud");
    await refused(v.verify(await chabi.signAccessToken({ aud: ["app_other", "app_third"] })), "invalid_token", "aud");
    await refused(v.verify(await chabi.signAccessToken({ aud: undefined })), "invalid_token", "aud");
    await refused(v.verify(await chabi.signAccessToken({ aud: [] })), "invalid_token", "aud");

    const base = { issuer: chabi.issuer };
    for (const audience of [undefined, "", [], [""], ["a", ""], ["a", 7], 7, null]) {
      assert.throws(() => createVerifier({ ...base, audience }), TypeError, JSON.stringify(audience));
    }

    const either = verifier({ audience: ["a", "b"] });
    assert.deepEqual((await either.verify(await chabi.signAccessToken({ aud: "b" }))).aud, ["b"]);
    await refused(either.verify(await chabi.signAccessToken()), "invalid_token", "aud");

    assert.deepEqual((await v.verify(await chabi.signAccessToken({ aud: ["x", chabi.clientId] }))).aud, ["x", chabi.clientId]);
  });
});

test("an ID token is not an access token", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    // Same key, algorithm, issuer and audience: only `token_use` tells the two apart.
    await refused(v.verify(await chabi.signIdToken()), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signAccessToken({ token_use: undefined })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signAccessToken({ token_use: "refresh" })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signAccessToken({ token_use: ["access"] })), "invalid_token", "claims");
    await refused(v.verify(await chabi.signAccessToken({ token_use: "Access" })), "invalid_token", "token_use");
    assert.ok(await v.verify(await chabi.signAccessToken()));
  });
});

test("a token bound to a key is refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, v, seconds }) => {
    assert.ok(await v.verify(await chabi.signAccessToken()));
    const bound = { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" };
    // What names no key is no bearer token either: Chabi signs none like these.
    const odd = [null, {}, { jkt: "" }, { jkt: null }, { jkt: 7 }, { "x5t#S256": "x" }, "x", "", 7, 0, false, []];
    for (const cnf of [bound, ...odd]) {
      const error = await refused(v.verify(await chabi.signAccessToken({ cnf })));
      assert.equal(error.reason, "cnf", JSON.stringify(cnf));
    }
    // A refresh would give another token that is refused here.
    await refused(v.verify(await chabi.signAccessToken({ cnf: bound, exp: seconds() - 60 })), "invalid_token", "cnf");
    await refused(v.verify(await chabi.signAccessToken({ cnf: bound, nbf: seconds() + 60 })), "invalid_token", "cnf");
    await refused(v.verify(await chabi.signIdToken({ cnf: bound })), "invalid_token", "token_use");

    const token = await chabi.signAccessToken({ cnf: bound });
    await refused(v.authenticate(`Bearer ${token}`), "invalid_token", "cnf");
    await refused(v.authenticate(`DPoP ${token}`), "missing_token");
  });
});

test("expiry and not-before are enforced", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier, v, seconds }) => {
    const t = seconds();
    await refused(v.verify(await chabi.signAccessToken({ exp: t - 1 })), "token_expired", "exp");
    await refused(v.verify(await chabi.signAccessToken({ exp: t })), "token_expired", "exp");
    assert.ok(await v.verify(await chabi.signAccessToken({ exp: t + 1 })));
    await refused(v.verify(await chabi.signAccessToken({ exp: undefined })), "invalid_token", "exp");
    await refused(v.verify(await chabi.signAccessToken({ exp: String(t + 600) })), "invalid_token", "claims");
    await refused(v.verify(await chabi.signAccessToken({ nbf: t + 60 })), "invalid_token", "nbf");
    await refused(v.verify(await chabi.signAccessToken({ nbf: t + 1 })), "invalid_token", "nbf");
    assert.ok(await v.verify(await chabi.signAccessToken({ nbf: undefined })), "nbf is checked only when it is there");
    await refused(v.verify(await chabi.signAccessToken({ sub: undefined })), "invalid_token", "sub");
    await refused(v.verify(await chabi.signAccessToken({ sub: "" })), "invalid_token", "sub");
    await refused(v.verify(await chabi.signAccessToken({ sub: 7 })), "invalid_token", "claims");

    // An expired token that is wrong in another way is invalid, not expired: only a token that is otherwise good is worth refreshing.
    const exp = t - 1;
    await refused(v.verify(await chabi.signAccessToken({ exp, iss: "https://other.example.com" })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ exp, aud: "app_other" })), "invalid_token", "aud");
    await refused(v.verify(await chabi.signAccessToken({ exp, sub: "" })), "invalid_token", "sub");
    await refused(v.verify(await chabi.signAccessToken({ exp, token_use: undefined })), "invalid_token", "token_use");
    const idToken = await chabi.signIdToken({ exp });
    await refused(v.verify(idToken), "invalid_token", "token_use");
    // The signature comes before all of it: nothing is said about the claims of a token that Chabi did not sign.
    const [head, body] = idToken.split(".");
    const [, , otherSignature] = (await chabi.signAccessToken({ exp })).split(".");
    await refused(v.verify([head, body, otherSignature].join(".")), "invalid_token", "signature");

    const lenient = verifier({ leewaySeconds: 120 });
    assert.ok(await lenient.verify(await chabi.signAccessToken({ nbf: t + 60 })));
    assert.ok(await lenient.verify(await chabi.signAccessToken({ exp: t - 60 })));
    await refused(lenient.verify(await chabi.signAccessToken({ exp: t - 121 })), "token_expired", "exp");
    await refused(lenient.verify(await chabi.signAccessToken({ nbf: t + 121 })), "invalid_token", "nbf");

    assert.equal(MAX_LEEWAY_SECONDS, 300);
    assert.ok(verifier({ leewaySeconds: 300 }));
    for (const leewaySeconds of [301, -1, Number.NaN, Infinity, "60"]) {
      assert.throws(() => verifier({ leewaySeconds }), TypeError, String(leewaySeconds));
    }
  });
});

test("tampered tokens are refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const token = await chabi.signAccessToken();
    const [head, payload, signature] = token.split(".");
    assert.ok(await v.verify(token));

    // One character of the signature changed, as examples/verify.py does it.
    const flipped = signature[10] !== "A" ? "A" : "B";
    await refused(v.verify(`${head}.${payload}.${signature.slice(0, 10)}${flipped}${signature.slice(11)}`), "invalid_token", "signature");

    // The payload replaced, the old signature kept.
    const admin = b64url({ ...payloadOf(token), roles: ["admin"] });
    assert.notEqual(admin, payload);
    await refused(v.verify(`${head}.${admin}.${signature}`), "invalid_token", "signature");

    // The header changed (it is signed too), the signature removed, the signature of another token.
    const header = b64url({ alg: "RS256", kid: "key-1", typ: "JWT", extra: 1 });
    await refused(v.verify(`${header}.${payload}.${signature}`), "invalid_token", "signature");
    await refused(v.verify(`${head}.${payload}.`));
    await refused(v.verify(`${head}.${payload}`));
    const another = (await chabi.signAccessToken({ roles: ["admin"] })).split(".");
    await refused(v.verify(`${head}.${another[1]}.${signature}`), "invalid_token", "signature");

    // A key of the attacker's own under the published key ID.
    const forged = await chabi.signAccessToken({ roles: ["admin"] }, { key: { kid: "key-1", privateKey: newRsaKey().privateKey } });
    await refused(v.verify(forged), "invalid_token", "signature");
  });
});

test("an oversized token is refused unparsed", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    assert.equal(MAX_TOKEN_BYTES, 16 * 1024);
    // Properly signed and otherwise acceptable: only its size refuses it.
    const big = await chabi.signAccessToken({ pad: "x".repeat(17 * 1024) });
    assert.ok(big.length > 17 * 1024);
    await refused(v.verify(big), "invalid_token", "size");
    await refused(v.verify("x".repeat(17 * 1024)), "invalid_token", "size");
    await refused(v.verify("x".repeat(MAX_TOKEN_BYTES + 1)), "invalid_token", "size");
    assert.equal(chabi.jwks.fetches, 0);

    // A token of exactly the limit is read.
    // (An extra header member, because with the plain header no payload length gives exactly the limit.)
    const header = { x: "1" };
    const overhead = (await chabi.signAccessToken({ pad: "" }, { header })).length;
    const estimate = Math.floor(((MAX_TOKEN_BYTES - overhead) * 3) / 4);
    let fits;
    for (let pad = estimate + 8; fits === undefined && pad > estimate - 8; pad--) {
      const token = await chabi.signAccessToken({ pad: "x".repeat(pad) }, { header });
      if (token.length === MAX_TOKEN_BYTES) fits = token;
    }
    assert.ok(fits, "a token of exactly the limit could be built");
    assert.ok(await v.verify(fits));
  });
});

test("the caller is not told why a token was refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, v, seconds }) => {
    const good = await chabi.signAccessToken();
    const [head, payload, signature] = good.split(".");
    const cases = {
      issuer: await chabi.signAccessToken({ iss: "https://other.example.com" }),
      audience: await chabi.signAccessToken({ aud: "app_other" }),
      signature: `${head}.${payload}.${signature.slice(0, 10)}${signature[10] !== "A" ? "A" : "B"}${signature.slice(11)}`,
      tokenUse: await chabi.signIdToken(),
      algorithm: `${b64url({ alg: "HS256", typ: "JWT", kid: "key-1" })}.${payload}.${signature}`,
      unknownKey: await chabi.signAccessToken({}, { kid: "made-up-key-id" }),
      notBefore: await chabi.signAccessToken({ nbf: seconds() + 600 }),
      garbage: "not-a-token",
    };
    const errors = {};
    for (const [name, token] of Object.entries(cases)) errors[name] = await refused(v.verify(token));
    const expired = await refused(v.verify(await chabi.signAccessToken({ exp: seconds() - 5 })), "token_expired");

    const messages = new Set(Object.values(errors).map((error) => error.message));
    assert.equal(messages.size, 1, "one message for every cause");
    assert.equal(expired.message, errors.issuer.message);

    const reasons = Object.values(errors).map((error) => error.reason);
    assert.equal(new Set(reasons).size, reasons.length, `a reason per cause: ${reasons}`);
    assert.deepEqual(
      [errors.issuer.reason, errors.audience.reason, errors.signature.reason, errors.tokenUse.reason, errors.algorithm.reason],
      ["iss", "aud", "signature", "token_use", "algorithm"],
    );

    // Nothing of the token, the configuration or the library's own wording is in any form of the error.
    const secrets = [
      chabi.issuer, "other.example.com", chabi.clientId, "app_other", "key-1", "made-up-key-id", chabi.user.email, chabi.user.id,
      head, payload, signature, "JWT", "jose", "ERR_", "claim", "HS256",
    ];
    for (const [name, error] of Object.entries({ ...errors, expired })) {
      assert.equal(error.cause, undefined, `${name}: no cause`);
      assert.deepEqual(Object.keys(error).sort(), ["code", "status"], `${name}: the reason is not enumerable`);
      assert.deepEqual(JSON.parse(JSON.stringify(error)), { name: "TokenError", code: error.code, message: error.message, status: 401 });
      const forms = [error.message, String(error), JSON.stringify(error), inspect(error, { depth: Infinity }), error.stack];
      for (const form of forms) {
        for (const secret of secrets) assert.ok(!form.includes(secret), `${name}: "${secret}" in ${form}`);
      }
      // With hidden members shown, the reason is there and still nothing of the token.
      const hidden = inspect(error, { depth: Infinity, showHidden: true });
      for (const secret of [chabi.issuer, "other.example.com", chabi.clientId, "made-up-key-id", chabi.user.email, head, payload, signature]) {
        assert.ok(!hidden.includes(secret), `${name}: "${secret}" in the hidden members`);
      }
    }
  });
});

test("an outage does not turn valid tokens into invalid ones", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier, v, clock }) => {
    const token = await chabi.signAccessToken({ exp: Math.floor(clock.t / 1000) + 3600 });

    // No keys yet and none to be had: that is not a verdict on the token.
    chabi.jwks.fail(true);
    const error = await rejection(v.verify(token));
    assert.ok(error instanceof KeysUnavailableError, `expected a KeysUnavailableError, got ${error?.name}`);
    assert.ok(!(error instanceof TokenError));
    assert.equal(error.status, 503);
    assert.equal(error.code, "identity_unavailable");
    const shown = inspect(error, { depth: Infinity, showHidden: true }) + JSON.stringify(error) + String(error);
    for (const secret of [...token.split("."), chabi.user.email, "upstream is down"]) assert.ok(!shown.includes(secret));
    // A made-up key ID gets the same answer: nothing can be said about it either.
    assert.ok((await rejection(v.verify(await chabi.signAccessToken({}, { kid: "made-up" })))) instanceof KeysUnavailableError);

    // A key set that does not answer at all: the same, within the fetch's own time limit.
    chabi.jwks.fail(false);
    chabi.jwks.stall(true);
    const slow = verifier({ timeoutMs: 150 });
    assert.ok((await rejection(slow.verify(token))) instanceof KeysUnavailableError);
    chabi.jwks.stall(false);

    // Chabi is back, then gone again: the keys that are known keep verifying past their lifetime.
    assert.ok(await v.verify(token));
    const fetched = chabi.jwks.fetches;
    chabi.jwks.fail(true);
    clock.t += 301_000;
    assert.equal((await v.verify(token)).sub, chabi.user.id);
    for (let i = 0; i < 400 && chabi.jwks.fetches < fetched + 1; i++) await sleep(5);
    assert.equal(chabi.jwks.fetches, fetched + 1, "the stale key set was asked for again");
    clock.t += 301_000;
    assert.equal((await v.verify(token)).sub, chabi.user.id);
    // Still an outage; a token that is really bad is still refused as such.
    await refused(v.verify(await chabi.signAccessToken({ aud: "app_other" })), "invalid_token", "aud");
    // A key ID that is not known may be that of a new key: no verdict while the key set cannot be fetched.
    const madeUp = await chabi.signAccessToken({}, { kid: "made-up" });
    const unknown = await rejection(v.verify(madeUp));
    assert.ok(unknown instanceof KeysUnavailableError, `expected a KeysUnavailableError, got ${unknown?.name}`);
    assert.equal(unknown.status, 503);
    chabi.jwks.fail(false);
    clock.t += 31_000;
    await refused(v.verify(madeUp), "invalid_token", "unknown key");
    chabi.jwks.stall(true);
    clock.t += 301_000;
    assert.equal((await v.verify(token)).sub, chabi.user.id, "a key set that hangs is waited for only briefly");
  });
});

test("a key change is picked up by the verifier", LIMIT, async () => {
  await withVerifier(async ({ chabi, v, clock }) => {
    const old = await chabi.signAccessToken();
    assert.ok(await v.verify(old));
    chabi.jwks.rotate();
    clock.t += 31_000;
    assert.ok(await v.verify(await chabi.signAccessToken()), "a token of the new key");
    assert.ok(await v.verify(old), "the old key is still published");
    assert.equal(chabi.jwks.fetches, 2);

    // The old keys are retired and a new key takes over an old key ID: the imported key is not kept past its set.
    const replaced = chabi.jwks.rotate({ retire: true });
    replaced.kid = "key-1";
    clock.t += 301_000;
    assert.ok(await v.verify(await chabi.signAccessToken({ exp: Math.floor(clock.t / 1000) + 60 })));
    await refused(v.verify(old), "invalid_token", "signature");
  });
});

test("garbage is invalid_token", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const token = await chabi.signAccessToken();
    const [head, payload, signature] = token.split(".");
    for (const garbage of [
      "not-a-token", "a.b.c", "", undefined, null, 42, {}, [token], "..", ".", "a.b", " ", `Bearer ${token}`, ` ${token}`, `${token} `,
      `${token}.`, `${head}.${payload}.${signature}.x.y`, `${b64url("[]")}.${payload}.${signature}`, `${b64url("null")}.${payload}.${signature}`,
      `${b64url("{")}.${payload}.${signature}`, `${head}.${b64url("[1]")}.${signature}`, `${head}.!!.${signature}`,
    ]) {
      await refused(v.verify(garbage));
    }
    await refused(v.verify(""), "invalid_token", "size");
    await refused(v.verify(undefined), "invalid_token", "size");
    await refused(v.verify("not-a-token"), "invalid_token", "malformed");
    await refused(v.verify("a.b.c"), "invalid_token", "malformed");
    assert.ok(await v.verify(token));
  });
});

/** A compact RS256 token over these two segments exactly as they are given, signed by the fake's first key. */
function signSegments(chabi, header, payload) {
  const signature = signBytes("sha256", Buffer.from(`${header}.${payload}`), chabi.keys[0].privateKey).toString("base64url");
  return `${header}.${payload}.${signature}`;
}

const RS256_HEADER = { alg: "RS256", typ: "JWT", kid: "key-1" };

/** A token of this payload, whatever the types of its members: no library looks at them on the way. */
const signPayload = (chabi, payload) => signSegments(chabi, b64url(RS256_HEADER), b64url(payload));

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/**
 * The segment written the other ways a lenient decoder reads as the same bytes: with the
 * lowest and with the highest of the unused bits of its last character flipped.
 */
function otherSpellings(segment) {
  const rest = segment.length % 4;
  assert.ok(rest === 2 || rest === 3, "the segment has unused bits");
  // 4 bits are unused after 2 characters of a group, 2 after 3.
  return [1, rest === 2 ? 8 : 2].map((bit) => {
    const flipped = segment.slice(0, -1) + ALPHABET[ALPHABET.indexOf(segment.at(-1)) ^ bit];
    assert.notEqual(flipped, segment);
    assert.deepEqual(Buffer.from(flipped, "base64url"), Buffer.from(segment, "base64url"));
    return flipped;
  });
}

/** base64url of `value` with a filler member long enough to make the length `rest` modulo 4. */
function withRest(value, rest) {
  for (let filler = ""; ; filler += "x") {
    const segment = b64url({ ...value, filler });
    if (segment.length % 4 === rest) return segment;
  }
}

/** The segment lengthened to 1 modulo 4, a length that no bytes are written as. "A" stands for six zero bits. */
function oneTooLong(segment) {
  let longer = segment;
  while (longer.length % 4 !== 1) longer += "A";
  return longer;
}

test("a segment that is not canonical base64url is refused", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const claims = payloadOf(await chabi.signAccessToken());

    // The key set has not been asked for: a length that cannot be is refused before that.
    const header = b64url(RS256_HEADER);
    const [, payload, signature] = signPayload(chabi, claims).split(".");
    await refused(v.verify(`${header}.${payload}.${oneTooLong(signature)}`), "invalid_token", "malformed");
    await refused(v.verify(signSegments(chabi, header, oneTooLong(payload))), "invalid_token", "malformed");
    await refused(v.verify(signSegments(chabi, oneTooLong(header), payload)), "invalid_token", "malformed");
    assert.equal(chabi.jwks.fetches, 0);

    for (const rest of [2, 3]) {
      const header = withRest(RS256_HEADER, rest);
      const payload = withRest(claims, rest);
      const token = signSegments(chabi, header, payload);
      assert.ok(await v.verify(token), "the canonical form verifies");

      const [, , signature] = token.split(".");
      for (const other of otherSpellings(signature)) {
        await refused(v.verify(`${header}.${payload}.${other}`), "invalid_token", "malformed");
      }
      // Signed over the altered text, so only the encoding is wrong.
      for (const other of otherSpellings(payload)) {
        await refused(v.verify(signSegments(chabi, header, other)), "invalid_token", "malformed");
      }
      for (const other of otherSpellings(header)) {
        await refused(v.verify(signSegments(chabi, other, payload)), "invalid_token", "malformed");
      }
    }
  });
});

test("a claim of the wrong type is refused, as Chabi's guard refuses it", LIMIT, async () => {
  await withVerifier(async ({ chabi, v, seconds }) => {
    const claims = payloadOf(await chabi.signAccessToken());
    assert.ok(await v.verify(signPayload(chabi, claims)));

    const wrong = [];
    for (const name of ["roles", "permissions"]) {
      for (const value of ["all", 5, {}, true, ["a", 7], [["a"]]]) wrong.push({ [name]: value });
    }
    for (const value of [5, {}, true, ["x", 5, chabi.clientId], [chabi.clientId, {}]]) wrong.push({ aud: value });
    for (const name of ["exp", "nbf", "iat", "auth_time"]) {
      const whole = seconds() + (name === "exp" ? 60 : -60);
      for (const value of [String(whole), whole + 0.5, true, [whole]]) wrong.push({ [name]: value });
    }
    for (const name of ["iss", "sub", "jti", "sid", "tid", "client_id", "email", "token_use", "name", "nonce", "at_hash"]) {
      for (const value of [5, {}, ["x"], false]) wrong.push({ [name]: value });
    }
    wrong.push({ email_verified: "true" }, { email_verified: 1 });
    // Go reads the claims before it looks at the time: a wrong type wins over "expired".
    wrong.push({ exp: seconds() - 60, roles: "all" }, { aud: "app_other", sid: 5 });

    for (const change of wrong) {
      const error = await refused(v.verify(signPayload(chabi, { ...claims, ...change })), "invalid_token");
      assert.equal(error.reason, "claims", JSON.stringify(change));
    }
  });
});

test("null is an absent claim, as it is for Chabi's guard", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const claims = payloadOf(await chabi.signAccessToken());
    const nulls = Object.fromEntries(
      ["roles", "permissions", "jti", "sid", "tid", "client_id", "email", "name", "nonce", "at_hash", "email_verified", "auth_time"].map(
        (name) => [name, null],
      ),
    );
    const read = await v.verify(signPayload(chabi, { ...claims, ...nulls }));
    assert.deepEqual(read.roles, []);
    assert.deepEqual(read.permissions, []);
    for (const name of ["jti", "sid", "tid", "clientId", "email"]) assert.equal(read[name], undefined, name);

    // In a list, Go reads null as an empty string.
    const listed = await v.verify(signPayload(chabi, { ...claims, roles: ["a", null], aud: ["x", null, chabi.clientId] }));
    assert.deepEqual(listed.roles, ["a", ""]);
    assert.deepEqual(listed.aud, ["x", "", chabi.clientId]);
  });
});

test("a typ header that is not a string is refused, as Chabi's guard refuses it", LIMIT, async () => {
  await withVerifier(async ({ chabi, v }) => {
    const payload = b64url(payloadOf(await chabi.signAccessToken()));
    const withTyp = (typ) => signSegments(chabi, b64url({ ...RS256_HEADER, typ }), payload);
    for (const typ of [5, 0, true, false, {}, ["JWT"]]) {
      await refused(v.verify(withTyp(typ)), "invalid_token", "malformed");
    }
    assert.equal(chabi.jwks.fetches, 0, "refused before the key set is asked for");
    // The guard does not look at the value: any string, null and no member at all pass.
    for (const typ of ["JWT", "at+jwt", "", null, undefined]) assert.ok(await v.verify(withTyp(typ)), `typ ${typ}`);
  });
});

test("the list of audiences is copied when the verifier is made", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier }) => {
    const audience = ["a"];
    const v = verifier({ audience });
    audience.push(chabi.clientId);
    await refused(v.verify(await chabi.signAccessToken()), "invalid_token", "aud");
    audience.length = 0;
    assert.ok(await v.verify(await chabi.signAccessToken({ aud: "a" })));
  });
});

test("no more than 64 imported keys are kept", LIMIT, async () => {
  await withVerifier(async ({ chabi, verifier }) => {
    const claims = payloadOf(await chabi.signAccessToken());
    const keys = Array.from({ length: 65 }, (_, i) => ({ ...chabi.keys[0].publicJwk, kid: `k${i}`, alg: "RS256", use: "sig" }));
    const v = verifier({ fetch: async () => new Response(JSON.stringify({ keys }), { headers: { "content-type": "application/json" } }) });
    const token = (i) => signSegments(chabi, b64url({ ...RS256_HEADER, kid: `k${i}` }), b64url(claims));

    let imports = 0;
    const subtle = globalThis.crypto.subtle;
    const importKey = subtle.importKey;
    subtle.importKey = (...args) => {
      imports++;
      return importKey.apply(subtle, args);
    };
    try {
      for (let i = 0; i < 64; i++) await v.verify(token(i));
      assert.equal(imports, 64);
      await v.verify(token(0));
      assert.equal(imports, 64, "64 keys are kept");
      await v.verify(token(64));
      assert.equal(imports, 65);
      await v.verify(token(0));
      assert.equal(imports, 66, "the 65th key emptied the cache");
    } finally {
      delete subtle.importKey;
    }
  });
});

test("claims are looked at in the order of the Go SDK, so an ID token is named as one", LIMIT, async () => {
  await withVerifier(async ({ chabi, v, seconds }) => {
    const t = seconds();
    const exp = t - 1;
    const nbf = t + 600;
    await refused(v.verify(await chabi.signIdToken({ exp })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signIdToken({ nbf })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signIdToken({ exp, nbf })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signIdToken({ exp: undefined })), "invalid_token", "token_use");
    await refused(v.verify(await chabi.signAccessToken({ nbf, sub: "" })), "invalid_token", "sub");
    await refused(v.verify(await chabi.signAccessToken({ exp: undefined, iss: "https://other.example.com" })), "invalid_token", "iss");
    await refused(v.verify(await chabi.signAccessToken({ exp: undefined, aud: "app_other" })), "invalid_token", "aud");
    await refused(v.verify(await chabi.signAccessToken({ exp: undefined, nbf })), "invalid_token", "exp");
    await refused(v.verify(await chabi.signAccessToken({ exp, nbf })), "invalid_token", "nbf");
  });
});
