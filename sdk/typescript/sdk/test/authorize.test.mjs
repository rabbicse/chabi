import { test } from "node:test";
import assert from "node:assert/strict";
import { inspect } from "node:util";
import { ForbiddenError, TokenError } from "../dist/index.js";
import { Claims, bearerToken, createVerifier } from "../dist/verify.js";
import { startFakeChabi } from "./fake-chabi.mjs";

/** No test here waits longer than this: a rule that is broken fails its test by name instead of hanging the run. */
const LIMIT = { timeout: 20_000 };

/** The claims of a verified token with these roles and permissions; the helpers read nothing else. */
const claimsWith = (roles, permissions) =>
  new Claims({ iss: "https://id.example.com", sub: "user-1", aud: "app", exp: 2_000_000_000, roles, permissions });

/** Asserts that `run` throws a ForbiddenError that names none of `secrets`. */
function forbidden(run, ...secrets) {
  assert.throws(run, (error) => {
    assert.ok(error instanceof ForbiddenError, `expected a ForbiddenError, got ${error?.name}: ${error?.message}`);
    assert.equal(error.code, "forbidden");
    assert.equal(error.status, 403);
    const shown = `${error.message} ${String(error)} ${JSON.stringify(error)} ${inspect(error)}`;
    for (const secret of secrets) assert.ok(!shown.includes(secret), `the error names ${secret}`);
    return true;
  });
}

test("the bearer token is read from the header", LIMIT, () => {
  for (const header of ["Bearer abc", "bearer abc", "BEARER   abc"]) {
    assert.equal(bearerToken(header), "abc", JSON.stringify(header));
  }
  for (const header of [
    undefined,
    null,
    "",
    "Basic abc",
    "Bearer",
    "Bearer ",
    "Bearer a b",
    "Bearerabc",
    "Bearer\tabc",
    " Bearer abc",
    "Bearer abc ",
    "Bearer abc\n",
    "Token Bearer abc",
    ["Bearer abc"],
  ]) {
    assert.equal(bearerToken(header), undefined, JSON.stringify(header));
  }
});

test("authenticate reports a missing token and verifies a present one", LIMIT, async () => {
  const chabi = await startFakeChabi();
  try {
    const clock = Date.now() + 30_000;
    const { authenticate } = createVerifier({ issuer: chabi.issuer, audience: chabi.clientId, timeoutMs: 2000, now: () => clock });
    const refusal = (code, reason) => (error) => {
      assert.ok(error instanceof TokenError, `expected a TokenError, got ${error?.name}: ${error?.message}`);
      assert.equal(error.code, code);
      assert.equal(error.status, 401);
      assert.equal(error.reason, reason);
      assert.ok(!inspect(error).includes("s3cretvalue"), "the error holds the header");
      return true;
    };

    for (const header of [undefined, null, "", "Basic s3cretvalue", "Bearer s3cretvalue x"]) {
      await assert.rejects(authenticate(header), refusal("missing_token", "no bearer token"));
    }
    assert.equal(chabi.jwks.fetches, 0, "no token costs no request to Chabi");

    const claims = await authenticate(`Bearer ${await chabi.signAccessToken()}`);
    assert.ok(claims instanceof Claims);
    assert.equal(claims.sub, chabi.user.id);

    await assert.rejects(authenticate("Bearer s3cretvalue"), refusal("invalid_token", "malformed"));
  } finally {
    await chabi.close();
  }
});

test("every permission and any role", LIMIT, () => {
  const claims = claimsWith(["editor"], ["notes:read", "notes:write"]);

  assert.equal(claims.hasPermission("notes:read"), true);
  assert.equal(claims.hasPermission("notes:delete"), false);
  assert.equal(claims.hasPermission("notes"), false);
  assert.equal(claims.hasRole("editor"), true);
  assert.equal(claims.hasRole("admin"), false);
  assert.equal(claims.hasRole("edit"), false);
  // Names are compared as they are written: the case matters.
  assert.equal(claims.hasRole("Editor"), false);
  assert.equal(claims.hasPermission("Notes:Read"), false);
  forbidden(() => claims.requireAnyRole("Editor"), "editor");
  forbidden(() => claims.requirePermissions("Notes:Read"), "notes:read");

  assert.equal(claims.requirePermissions("notes:read", "notes:write"), claims);
  assert.equal(claims.requirePermissions(), claims);
  forbidden(() => claims.requirePermissions("notes:read", "secret:purge"), "secret:purge", "notes:read", "editor");

  assert.equal(claims.requireAnyRole("editor", "admin"), claims);
  assert.equal(claims.requireAnyRole("admin", "editor"), claims);
  forbidden(() => claims.requireAnyRole("admin", "owner"), "admin", "owner", "editor");
  forbidden(() => claims.requireAnyRole(), "editor");

  const none = claimsWith(undefined, undefined);
  forbidden(() => none.requirePermissions("notes:read"), "notes:read");
  forbidden(() => none.requireAnyRole("editor"), "editor");
});

test("the lists of the claims cannot be changed", LIMIT, () => {
  for (const aud of ["app", ["app"]]) {
    const claims = new Claims({ iss: "https://id.example.com", sub: "user-1", aud, exp: 2_000_000_000, roles: ["editor"], permissions: [] });
    for (const list of [claims.roles, claims.permissions, claims.aud]) {
      assert.throws(() => list.push("admin"), TypeError);
    }
    assert.throws(() => (claims.roles[0] = "admin"), TypeError);
    forbidden(() => claims.requireAnyRole("admin"), "admin");
    forbidden(() => claims.requirePermissions("admin"), "admin");
    assert.deepEqual(claims.aud, ["app"]);
  }
});
