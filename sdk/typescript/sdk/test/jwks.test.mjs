import { test } from "node:test";
import assert from "node:assert/strict";
import { ALGORITHMS, usableKeys } from "../dist/jwks.js";
import { rsaKey } from "./keys.mjs";

const good = () => rsaKey().publicJwk;

/** A JWKS entry for the shared 2048-bit key, with `extra` laid over it. */
const entry = (kid, extra = {}) => ({ kty: "RSA", kid, use: "sig", n: good().n, e: good().e, ...extra });

const bytes = (b64url) => Buffer.from(b64url, "base64url");
const b64url = (buffer) => Buffer.from(buffer).toString("base64url");

/** Whether `kid` is found for any of the three algorithms. */
const found = (set, kid) => ALGORITHMS.some((alg) => set.find(kid, alg) !== undefined);

test("unusable keys are left out of the key set", () => {
  const small = rsaKey(1024).publicJwk;
  const ec = { kty: "EC", kid: "ec", crv: "P-256", x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" };
  const padded = Buffer.concat([Buffer.alloc(128), bytes(small.n)]); // 256 bytes, 1024 bits
  const oneBitShort = bytes(good().n);
  oneBitShort[0] &= 0x7f; // 2047 bits
  const { kid: _kid, ...withoutKid } = entry("x");

  const bad = [
    ec,
    { kty: "oct", kid: "oct", k: "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA" },
    entry("enc", { use: "enc" }),
    entry("ec-named", { kty: "EC" }), // RSA members under another key type
    entry("oct-named", { kty: "oct" }),
    entry("no-kty", { kty: undefined }),
    entry("lower-kty", { kty: "rsa" }),
    entry("small", { n: small.n, e: small.e }),
    withoutKid,
    entry("", {}),
    entry(7, {}),
    entry("ps", { alg: "PS256" }),
    entry("none", { alg: "none" }),
    entry("hs", { alg: "HS256" }),
    entry("bad-n", { n: good().n.slice(0, -4) + "+/==" }),
    entry("spaced-n", { n: " " + good().n }),
    entry("numeric-n", { n: 12345 }),
    entry("no-n", { n: undefined }),
    entry("padded-n", { n: b64url(padded) }),
    entry("short-by-a-bit", { n: b64url(oneBitShort) }),
    entry("bad-e", { e: "!!" }),
    entry("no-e", { e: undefined }),
    entry("even-e", { e: "BA" }), // 4
    entry("e-of-one", { e: "AQ" }), // 1
    entry("long-e", { e: "AQAAAAE" }), // five bytes
    entry("use-not-a-string", { use: 1 }),
    entry("alg-not-a-string", { alg: 256 }),
    null,
    "RSA",
    42,
    [entry("in-an-array")],
  ];

  const set = usableKeys({ keys: [...bad.slice(0, 13), entry("good"), ...bad.slice(13)] });
  assert.equal(set.size, 1);
  for (const alg of ALGORITHMS) {
    assert.deepEqual(set.find("good", alg), { kty: "RSA", n: good().n, e: good().e });
  }
  for (const kid of ["ec", "oct", "enc", "ec-named", "oct-named", "no-kty", "lower-kty", "small", "x", "", "7", "ps", "none", "hs", "bad-n", "spaced-n", "numeric-n", "no-n", "padded-n", "short-by-a-bit", "bad-e", "no-e", "even-e", "e-of-one", "long-e", "use-not-a-string", "alg-not-a-string", "in-an-array", "undefined"]) {
    assert.equal(found(set, kid), false, `${JSON.stringify(kid)} must not be usable`);
  }

  // Each bad entry alone gives an empty set, so no one of them rides on another's refusal.
  for (const key of bad) {
    assert.equal(usableKeys({ keys: [key] }).size, 0, JSON.stringify(key));
  }

  for (const notASet of [null, undefined, {}, { keys: "x" }, { keys: { 0: entry("a"), length: 1 } }, [entry("a")], "keys", 7]) {
    assert.equal(usableKeys(notASet).size, 0);
    assert.equal(usableKeys(notASet).find("a", "RS256"), undefined);
  }
});

test("a key verifies only the algorithm it is published for", () => {
  const set = usableKeys({
    keys: [entry("a", { alg: "RS256" }), entry("b", { alg: "RS512" }), entry("c", { use: undefined })],
  });
  assert.equal(set.size, 3);

  assert.deepEqual(set.find("a", "RS256"), { kty: "RSA", n: good().n, e: good().e, alg: "RS256" });
  assert.equal(set.find("a", "RS384"), undefined);
  assert.equal(set.find("a", "RS512"), undefined);
  assert.equal(set.find("b", "RS256"), undefined);
  assert.equal(set.find("b", "RS512")?.alg, "RS512");

  for (const alg of ALGORITHMS) {
    const key = set.find("c", alg);
    assert.ok(key, `c for ${alg}`);
    assert.equal(key.alg, undefined);
  }

  // An algorithm outside the three finds nothing, even a key published without one.
  for (const alg of ["none", "HS256", "PS256", "", undefined]) {
    assert.equal(set.find("c", alg), undefined);
    assert.equal(set.find("a", alg), undefined);
  }
  assert.equal(set.find("missing", "RS256"), undefined);
  assert.equal(set.find("__proto__", "RS256"), undefined);
});

test("one key ID can carry a key per algorithm, and the exact one wins", () => {
  const other = rsaKey(3072).publicJwk;
  const set = usableKeys({ keys: [entry("k"), entry("k", { alg: "RS384", n: other.n, e: other.e }), entry("k", { alg: "RS256" })] });
  assert.equal(set.size, 3);
  assert.equal(set.find("k", "RS384")?.n, other.n);
  assert.equal(set.find("k", "RS256")?.alg, "RS256");
  assert.equal(set.find("k", "RS512")?.alg, undefined);
  assert.equal(set.find("k", "RS512")?.n, good().n);
});

test("only the public RSA members of a key are kept", () => {
  const { privateKey } = rsaKey();
  const leaked = { ...privateKey.export({ format: "jwk" }), kid: "leaked", use: "sig", alg: "RS256", key_ops: ["sign"], x5c: ["x"] };
  assert.ok(leaked.d);
  const key = usableKeys({ keys: [leaked] }).find("leaked", "RS256");
  assert.deepEqual(key, { kty: "RSA", n: good().n, e: good().e, alg: "RS256" });
});
