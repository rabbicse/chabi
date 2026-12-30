// Accepting an invitation: what goes to the server, and that its token is in no error.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { acceptInvitation, signIn, fetchTransport, CHABI_PATHS, ChabiOpaqueError } from "../dist/index.js";
import { fakeChabi } from "./fake-chabi.mjs";

const PW = "correct-horse-1234";
const TOKEN = "chi_INVITE-TOKEN-MARKER-0123456789";
const given = (extra = {}) => ({ token: TOKEN, password: PW, ...extra });

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

function assertClean(error, ...markers) {
  for (const text of [String(error), JSON.stringify(error), JSON.stringify({ ...error }), inspect(error, { depth: Infinity }), String(error.stack)]) {
    for (const marker of markers) assert.equal(text.toLowerCase().includes(marker.toLowerCase()), false, `${marker} in ${text}`);
  }
}

test("accept an invitation, then sign in", async () => {
  const { transport, requests } = await fakeChabi();
  const user = await acceptInvitation(transport, given());
  assert.deepEqual(user, { email: "invitation@example.com" });
  assert.deepEqual(requests.map((r) => [r.op, Object.keys(r.body).sort()]), [
    ["invitation/start", ["registration_request", "token"]],
    ["invitation/finish", ["record", "registration_id", "token"]],
  ]);
  for (const { body, accessToken } of requests) {
    assert.equal(body.token, TOKEN);
    assert.equal(accessToken, undefined);
    assert.equal(JSON.stringify(body).includes(PW), false);
  }
  await signIn(transport, { email: "invitation@example.com", password: PW });
});

test("the name and the fields go with the start, and only when they are given", async () => {
  const { transport, requests } = await fakeChabi();
  await acceptInvitation(transport, given({ name: "", fields: { team: null, badge: 7, left_out: undefined } }));
  assert.equal(requests[0].body.name, "");
  assert.deepEqual({ ...requests[0].body.fields }, { team: null, badge: 7 });
  assert.deepEqual(Object.keys(requests[1].body).sort(), ["record", "registration_id", "token"]);
  requests.length = 0;
  await acceptInvitation(transport, given({ name: undefined, fields: {} }));
  assert.deepEqual(Object.keys(requests[0].body).sort(), ["registration_request", "token"]);

  requests.length = 0;
  for (const wrong of [{ fields: { badge: NaN } }, { password: "" }]) {
    const error = await rejection(acceptInvitation(transport, given(wrong)));
    assert.deepEqual([error.status, error.code], [400, "invalid_input"]);
    assertClean(error, TOKEN);
  }
  assert.equal(requests.length, 0);
});

test("the paths are those of the OpenAPI document", () => {
  const document = readFileSync(new URL("../../../../src/api/openapi.yaml", import.meta.url), "utf8").split(/\r?\n/);
  for (const op of ["invitation/start", "invitation/finish"]) {
    const at = document.indexOf(`  ${CHABI_PATHS[op]}:`);
    assert.ok(at > 0, op);
    assert.equal(document[at + 1], "    post:");
  }
});

/** A transport whose server answers the start as Chabi does, and `op` with this error. */
async function failing(op, error) {
  const { transport } = await fakeChabi();
  const urls = [];
  const fetch = async (url, init) => {
    urls.push(url);
    const at = Object.keys(CHABI_PATHS).find((one) => url.endsWith(CHABI_PATHS[one]));
    if (at === op) return new Response(JSON.stringify({ error }), { status: 400 });
    return new Response(JSON.stringify({ data: await transport(at, JSON.parse(init.body)) }));
  };
  return { t: fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch }), urls };
}

test("no error shows the token, also when the answer repeats the request", async () => {
  for (const op of ["invitation/start", "invitation/finish"]) {
    for (const said of [TOKEN, TOKEN.toLowerCase(), JSON.stringify({ token: TOKEN }), `/?token=${TOKEN.replace("-", "%2D")}`]) {
      for (const error of [{ code: "invalid_verification_token", message: `no: ${said}` }, { code: said, message: "m" }, { code: "x", message: "m", details: { token: said } }]) {
        const { t, urls } = await failing(op, error);
        const got = await rejection(acceptInvitation(t, given()));
        assert.ok(got instanceof ChabiOpaqueError);
        assert.equal(got.status, 400);
        assertClean(got, TOKEN, "MARKER");
        assert.equal(urls.at(-1), "https://chabi.test" + CHABI_PATHS[op]);
      }
    }
    const { t } = await failing(op, { code: "invalid_verification_token", message: "the token is invalid or expired" });
    const got = await rejection(acceptInvitation(t, given()));
    assert.deepEqual([got.code, got.message], ["invalid_verification_token", "the token is invalid or expired"]);
  }
  const down = fetchTransport({ baseUrl: "https://chabi.test", clientId: "c", fetch: async (_url, init) => { throw new TypeError(`cannot send ${init.body}`); } });
  assertClean(await rejection(acceptInvitation(down, given())), TOKEN);
  // A transport can be called with any body, and Chabi matches the names of members without regard to case.
  const { t } = await failing("invitation/start", { code: "x", message: `no: ${TOKEN}` });
  assertClean(await rejection(t("invitation/start", { Token: TOKEN })), TOKEN);
});
