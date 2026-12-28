import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { challengeOf, createPkce, randomToken, sameString } from "../dist/pkce.js";
import { memoryStore } from "../dist/store.js";

test("the verifier is 32 random bytes and the challenge is its SHA-256", async () => {
  const pkce = await createPkce();
  assert.match(pkce.verifier, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(pkce.challenge, createHash("sha256").update(pkce.verifier).digest("base64url"));
  assert.equal(pkce.method, "S256");

  const verifiers = new Set();
  for (let i = 0; i < 1000; i++) verifiers.add((await createPkce()).verifier);
  assert.equal(verifiers.size, 1000);

  // RFC 7636, appendix B.
  assert.equal(await challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("a random token is base64url of as many bytes as asked for", () => {
  assert.match(randomToken(), /^[A-Za-z0-9_-]{43}$/);
  for (const bytes of [1, 16, 32, 64]) assert.equal(Buffer.from(randomToken(bytes), "base64url").length, bytes);
  assert.notEqual(randomToken(), randomToken());
});

test("strings are the same only when every character is", () => {
  assert.equal(sameString("", ""), true);
  assert.equal(sameString("state-1", "state-1"), true);
  for (const [a, b] of [["a", "b"], ["state-1", "State-1"], ["state-1", "state-2"], ["abc", "ab"], ["ab", "abc"], ["", "a"], ["a", "a\0"]]) {
    assert.equal(sameString(a, b), false, `${JSON.stringify(a)} and ${JSON.stringify(b)}`);
  }
  // U+00E9 and U+01E9 have the same low byte: a comparison of bytes cut from the characters would call them equal.
  assert.equal(sameString("\u00e9", "\u01e9"), false);
  assert.equal(sameString("\u00e9", "\u00e9"), true);
  assert.equal(sameString("\u01e9", "\u01e9"), true);
});

test("the source uses no Math.random", () => {
  const src = new URL("../src/", import.meta.url);
  const files = readdirSync(src, { recursive: true }).filter((name) => name.endsWith(".ts"));
  assert.ok(files.includes("pkce.ts"), "the source was found");
  for (const name of files) assert.doesNotMatch(readFileSync(new URL(name, src), "utf8"), /Math\s*\.\s*random/, name);
});

test("the memory store keeps one refresh token", async () => {
  const store = memoryStore();
  const other = memoryStore();
  assert.equal(await store.load(), null);
  await store.save("a");
  assert.equal(await store.load(), "a");
  await store.save("b");
  assert.equal(await store.load(), "b");
  assert.equal(await other.load(), null, "two stores are independent");
  await other.save("c");
  await store.clear();
  assert.equal(await store.load(), null);
  assert.equal(await other.load(), "c");
});
