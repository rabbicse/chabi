// Invitations: the administrator's calls, the two of the invited person, and the token, which no error shows.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";
import { ChabiApiError, ChabiError, ChabiUnavailableError, Codes } from "../dist/index.js";
import { ROUTES } from "../dist/api.js";
import { PublicClient } from "../dist/client.js";
import { ConfidentialClient } from "../dist/server.js";
import { ADMIN_TOKEN, INVITATION, INVITATION_TOKEN, startFakeChabi } from "./fake-chabi.mjs";

const SECRET = "SECRET-MARKER";
const ALL = "/api/v1/tenants/{}/invitations";
const ONE = `${ALL}/{}`;
const INSPECT = "/api/v1/auth/invitations/inspect";
const ACCEPT = "/api/v1/auth/invitations/accept";
const PASSWORD = "a long enough password";
const REFUSED = [...JSON.parse(readFileSync(new URL("../../../testdata/cases.json", import.meta.url), "utf8")).ids.refused, "\ud800"];
const MALFORMED = JSON.parse(readFileSync(new URL("../../../testdata/cases.json", import.meta.url), "utf8")).fields.malformed;

const bare = (members = {}) => Object.assign(Object.create(null), members);
const invitation = {
  id: "inv-1", tenantId: "tenant-1", email: "grace@example.com", name: "Grace", status: "pending", roleIds: ["role-1"], groupIds: ["group-1"],
  fields: bare({ team: "Research", badge: 7 }), invitedByType: "user", invitedBy: "user-1", mailed: true,
  expiresAt: "2027-01-06T10:00:00Z", createdAt: "2026-12-30T10:00:00.5Z", updatedAt: "2026-12-30T10:00:00.5Z", raw: INVITATION,
};
const FULL = { email: "grace@example.com", name: "Grace", roleIds: ["role-1"], groupIds: ["group-1"], fields: { team: "Research", badge: 7 }, expiresInSeconds: 3600, sendEmail: true };

/** Every method of an administrator: `ids` come right after the bearer, and `args` after them. */
const CALLS = [
  {
    name: "createInvitation", method: "POST", path: ALL, ids: ["tenant-1"], args: [FULL], want: { invitation },
    body: { email: "grace@example.com", name: "Grace", role_ids: ["role-1"], group_ids: ["group-1"], fields: { team: "Research", badge: 7 }, expires_in_seconds: 3600, send_email: true },
  },
  { name: "listInvitations", method: "GET", path: ALL, ids: ["tenant-1"], args: [{ limit: 50, offset: 100, status: "pending" }], query: "?limit=50&offset=100&status=pending", want: [invitation] },
  { name: "getInvitation", method: "GET", path: ONE, ids: ["tenant-1", "inv-1"], want: invitation },
  { name: "revokeInvitation", method: "DELETE", path: ONE, ids: ["tenant-1", "inv-1"] },
  { name: "resendInvitation", method: "POST", path: `${ONE}/resend`, ids: ["tenant-1", "inv-1"], args: [{ expiresInSeconds: 7200 }], body: { expires_in_seconds: 7200 }, want: { invitation } },
];

const pathOf = (call, ids = call.ids) => ids.reduce((path, id) => path.replace("{}", () => id), call.path);
const use = (client, call, { bearer = ADMIN_TOKEN, ids = call.ids, more = [] } = {}) => client[call.name](bearer, ...ids, ...(call.args ?? []), ...more);

async function withClient(run) {
  const chabi = await startFakeChabi({ clientSecret: SECRET });
  try {
    return await run(chabi, new ConfidentialClient({ baseUrl: chabi.url, clientId: chabi.clientId, clientSecret: SECRET }));
  } finally {
    await chabi.close();
  }
}

/** Runs `run` with each of the two clients, each on a fake of its own. */
async function withClients(run) {
  await withClient(run);
  const chabi = await startFakeChabi();
  try {
    await run(chabi, new PublicClient({ baseUrl: chabi.url, clientId: chabi.clientId }));
  } finally {
    await chabi.close();
  }
}

/** The confidential and the public client, with their answers from `fetch`. */
const over = (fetch) => {
  const options = { baseUrl: "https://id.example.com", clientId: "app_test", fetch };
  return [new ConfidentialClient({ ...options, clientSecret: SECRET }), new PublicClient(options)];
};
const answered = (status, text, headers = {}) => over(async () => new Response(text, { status, headers }));

async function rejection(promise) {
  try {
    await promise;
  } catch (e) {
    return e;
  }
  assert.fail("expected a rejection");
}

/** Every form that a logger could print. */
function assertClean(value, ...markers) {
  for (const text of [String(value), JSON.stringify(value), JSON.stringify({ ...value }), inspect(value, { depth: Infinity }), String(value.stack)]) {
    for (const marker of markers) assert.equal(text.toLowerCase().includes(marker.toLowerCase()), false, `${marker} in ${text}`);
  }
}

test("the calls for invitations are the administrator's", () =>
  withClient(async (chabi, client) => {
    const basic = Buffer.from(`${chabi.clientId}:${SECRET}`).toString("base64");
    for (const call of CALLS) {
      const result = await use(client, call, { more: [{ forwarded: { ip: "203.0.113.9" } }] });
      assert.deepEqual(result, call.want, call.name);
      const request = chabi.requests.at(-1);
      assert.equal(`${request.method} ${request.url}`, `${call.method} ${pathOf(call)}${call.query ?? ""}`);
      assert.deepEqual(request.body, call.body ?? {}, call.name);
      assert.equal(request.headers.authorization, `Bearer ${ADMIN_TOKEN}`, call.name);
      assert.equal(request.headers["x-forwarded-for"], "203.0.113.9", call.name);
      assert.equal("idempotency-key" in request.headers, false, call.name);
      for (const own of [SECRET, basic, chabi.clientId]) {
        assert.equal(JSON.stringify([request.url, request.headers, request.body]).includes(own), false, `${call.name} sends ${own}`);
      }
    }
    assert.equal(chabi.requests.length, CALLS.length);
    const routes = ROUTES.filter(([, path]) => /\/tenants\/.*\/invitations/.test(path)).map(([method, path]) => `${method} ${path.replace(/\{\w+\}/g, "{}")}`);
    assert.deepEqual(CALLS.map((call) => `${call.method} ${call.path}`), routes);
    for (const { name } of CALLS) assert.equal(name in PublicClient.prototype, false, `the public client has ${name}`);
  }));

test("an ID is one segment of the path", () =>
  withClient(async (chabi, client) => {
    for (const call of CALLS) {
      for (let i = 0; i < call.ids.length; i++) {
        for (const [id, escaped] of [["a/b", "a%2Fb"], ["a?b", "a%3Fb"], ["a#b", "a%23b"], ["a%2Fb", "a%252Fb"], ["$&", "%24%26"], ["\u00e9", "%C3%A9"]]) {
          await use(client, call, { ids: call.ids.with(i, id) });
          assert.equal(chabi.requests.at(-1).url, pathOf(call, call.ids.with(i, escaped)) + (call.query ?? ""), `${call.name}, ID ${i}`);
        }
        const before = chabi.requests.length;
        for (const id of [...REFUSED, undefined, null, 7]) {
          const error = await rejection(use(client, call, { ids: call.ids.with(i, id) }));
          assert.ok(error instanceof TypeError && !(error instanceof ChabiError), `${call.name} with ${String(id)}: ${error}`);
          assert.match(error.message, /^(tenant|invitation)Id /);
        }
        assert.equal(chabi.requests.length, before);
      }
    }
  }));

test("an invitation is sent with what is given, and nothing else", () =>
  withClient(async (chabi, client) => {
    const ids = [ADMIN_TOKEN, "tenant-1"];
    const email = "grace@example.com";
    for (const [given, body] of [
      [{ email }, { email }],
      [{ email, name: undefined, roleIds: undefined, groupIds: undefined, fields: undefined, expiresInSeconds: undefined, sendEmail: undefined, color: "red" }, { email }],
      [{ email, name: "", expiresInSeconds: 0, sendEmail: false, roleIds: [], groupIds: [] }, { email, name: "", expires_in_seconds: 0, send_email: false, role_ids: [], group_ids: [] }],
      [{ email, fields: {} }, { email }],
      [{ email, fields: { team: null, badge: undefined, remote: false } }, { email, fields: { team: null, remote: false } }],
    ]) {
      await client.createInvitation(...ids, given);
      assert.deepEqual(chabi.requests.at(-1).body, body);
    }
    for (const [given, body] of [[undefined, {}], [{}, {}], [{ expiresInSeconds: 0, sendEmail: false, email }, { expires_in_seconds: 0, send_email: false }]]) {
      await client.resendInvitation(...ids, "inv-1", given);
      assert.deepEqual(chabi.requests.at(-1).body, body);
    }

    const before = chabi.requests.length;
    const wrong = [{ expiresInSeconds: "3600" }, { expiresInSeconds: 1.5 }, { expiresInSeconds: Number.NaN }, { expiresInSeconds: null }, { sendEmail: "false" }, { sendEmail: null }];
    for (const given of [undefined, null, {}, { email: "" }, ...[{ name: null }, { roleIds: "role-1" }, { roleIds: [7] }, { roleIds: null }, { groupIds: [null] }, { groupIds: new Array(1) }, { fields: null }, { fields: { badge: Number.NaN } }, ...wrong].map((one) => ({ email, ...one }))]) {
      assert.ok((await rejection(client.createInvitation(...ids, given))) instanceof TypeError, inspect(given));
    }
    for (const given of [null, 7, ...wrong]) assert.ok((await rejection(client.resendInvitation(...ids, "inv-1", given))) instanceof TypeError, inspect(given));
    assert.equal(chabi.requests.length, before);
  }));

test("a list takes a limit, an offset and a status", () =>
  withClient(async (chabi, client) => {
    for (const [page, query] of [[undefined, ""], [{}, ""], [{ limit: 7 }, "?limit=7"], [{ status: "expired" }, "?status=expired"], [{ status: "" }, ""], [{ limit: 7, status: "" }, "?limit=7"], [{ offset: 0, status: "a&limit=1" }, "?offset=0&status=a%26limit%3D1"]]) {
      await client.listInvitations(ADMIN_TOKEN, "tenant-1", page);
      assert.equal(chabi.requests.at(-1).url, "/api/v1/tenants/tenant-1/invitations" + query);
    }
    const before = chabi.requests.length;
    for (const page of [null, 7, { limit: "1" }, { offset: null }, { status: null }, { status: 7 }]) {
      assert.ok((await rejection(client.listInvitations(ADMIN_TOKEN, "tenant-1", page))) instanceof TypeError);
    }
    assert.equal(chabi.requests.length, before);
  }));

test("the token comes back only when Chabi did not mail it, and is not printed", () =>
  withClient(async (chabi, client) => {
    for (const send of [(sendEmail) => client.createInvitation(ADMIN_TOKEN, "tenant-1", { ...FULL, sendEmail }), (sendEmail) => client.resendInvitation(ADMIN_TOKEN, "tenant-1", "inv-1", { sendEmail })]) {
      const mailed = await send(true);
      assert.deepEqual([mailed.token, mailed.invitation.mailed], [undefined, true]);
      const kept = await send(false);
      assert.deepEqual([kept.token, kept.invitation.mailed], [INVITATION_TOKEN, false]);
      assert.equal(kept.raw.token, INVITATION_TOKEN);
      assertClean(kept, INVITATION_TOKEN);
    }
    assertClean(client, INVITATION_TOKEN, ADMIN_TOKEN, SECRET);
  }));

test("a closed invitation has its user and its time", async () => {
  const raw = { ...INVITATION, status: "accepted", name: "", fields: {}, user_id: "user-9", closed_at: "2026-12-31T10:00:00Z", invited_by_type: "root", invited_by: "" };
  const got = await answered(200, JSON.stringify({ data: raw }))[0].getInvitation(ADMIN_TOKEN, "t", "i");
  assert.deepEqual(got, { ...invitation, status: "accepted", name: "", fields: bare(), userId: "user-9", closedAt: "2026-12-31T10:00:00Z", invitedByType: "root", invitedBy: "", raw });
  assert.equal(Object.getPrototypeOf(got.fields), null);
});

test("an answer about invitations has to be one", async () => {
  const wrap = { createInvitation: (one) => ({ invitation: one, token: INVITATION_TOKEN }), resendInvitation: (one) => ({ invitation: one, token: INVITATION_TOKEN }), listInvitations: (one) => [one], getInvitation: (one) => one };
  const refused = async (call, text) => {
    const error = await rejection(use(answered(200, text)[0], call));
    assert.ok(error instanceof ChabiUnavailableError, `${call.name}: ${text}: ${error}`);
    assert.equal(error.code, "invalid_response");
    assertClean(error, "MARKER");
    return error;
  };
  for (const call of CALLS.filter((one) => one.want !== undefined)) {
    for (const data of [null, "MARKER", 7, { id: "MARKER" }, [{ id: "MARKER" }], [null]]) await refused(call, JSON.stringify({ data }));
    for (const name of ["id", "tenant_id", "email", "status", "invited_by_type", "mailed", "expires_at", "created_at", "updated_at"]) {
      for (const value of [undefined, 7]) await refused(call, JSON.stringify({ data: wrap[call.name]({ ...INVITATION, [name]: value }) }));
    }
    for (const [name, value] of [["name", 7], ["role_ids", undefined], ["role_ids", null], ["role_ids", "MARKER"], ["group_ids", undefined], ["group_ids", null], ["group_ids", [7]], ["user_id", 7], ["closed_at", 7], ["invited_by", 7], ["mailed", "true"]]) {
      await refused(call, JSON.stringify({ data: wrap[call.name]({ ...INVITATION, [name]: value }) }));
    }
    for (const fields of MALFORMED) {
      const text = JSON.stringify({ data: wrap[call.name]({ ...INVITATION, fields: "HERE" }) }).replace('"HERE"', () => fields);
      assert.match((await refused(call, text)).message, /: fields is missing or of the wrong type$/);
    }
  }
  for (const call of CALLS.filter((one) => one.want?.invitation !== undefined)) await refused(call, JSON.stringify({ data: { invitation: INVITATION, token: ["MARKER"] } }));
});

test("inspect and accept identify the application as the other sign-up calls do", () =>
  withClients(async (chabi, client) => {
    const confidential = client instanceof ConfidentialClient;
    const identified = () => {
      const { method, url, headers, body } = chabi.requests.at(-1);
      const { client_id: clientId, ...rest } = body;
      assert.equal(clientId, confidential ? undefined : chabi.clientId);
      assert.equal(headers.authorization, confidential ? `Basic ${Buffer.from(`${chabi.clientId}:${SECRET}`).toString("base64")}` : undefined);
      assert.equal(JSON.stringify(body).includes(SECRET), false);
      assert.equal(url.includes("chi_"), false);
      return [`${method} ${url}`, rest];
    };
    const info = await client.inspectInvitation(INVITATION_TOKEN);
    const raw = { tenant_name: "Example", email: "grace@example.com", name: "Grace", expires_at: "2027-01-06T10:00:00Z" };
    assert.deepEqual(info, { tenantName: "Example", email: "grace@example.com", name: "Grace", expiresAt: "2027-01-06T10:00:00Z", raw });
    assert.deepEqual(identified(), [`POST ${INSPECT}`, { token: INVITATION_TOKEN }]);

    for (const [given, body] of [
      [{}, {}],
      [{ name: undefined, fields: undefined, email: "x@example.com" }, {}],
      [{ fields: {} }, {}],
      [{ name: "", fields: { team: null, badge: 8, left_out: undefined } }, { name: "", fields: { team: null, badge: 8 } }],
    ]) {
      const user = await client.acceptInvitation({ token: INVITATION_TOKEN, password: PASSWORD, ...given });
      assert.deepEqual(identified(), [`POST ${ACCEPT}`, { token: INVITATION_TOKEN, password: PASSWORD, ...body }]);
      assert.deepEqual([user.email, user.emailVerified, user.fields], ["grace@example.com", true, given.name === "" ? bare({ badge: 8 }) : bare({ team: "Research", badge: 7 })]);
    }

    const before = chabi.requests.length;
    for (const token of [undefined, null, "", 7, { token: "x" }]) {
      assert.match((await rejection(client.inspectInvitation(token))).message, /^token must be/);
      assert.match((await rejection(client.acceptInvitation({ token, password: PASSWORD }))).message, /^token must be/);
    }
    for (const given of [{ password: "" }, { password: undefined }, { name: null }, { fields: null }, { fields: { badge: Number.NaN } }]) {
      const error = await rejection(client.acceptInvitation({ token: INVITATION_TOKEN, password: PASSWORD, ...given }));
      assert.ok(error instanceof TypeError);
      assertClean(error, INVITATION_TOKEN, PASSWORD);
    }
    assert.ok((await rejection(client.acceptInvitation())) instanceof TypeError);
    assert.equal(chabi.requests.length, before);
  }));

test("ConfidentialClient passes on for whom it inspects and accepts", () =>
  withClient(async (chabi, client) => {
    for (const run of [(call) => client.inspectInvitation(INVITATION_TOKEN, call), (call) => client.acceptInvitation({ token: INVITATION_TOKEN, password: PASSWORD }, call)]) {
      await run({ forwarded: { ip: "203.0.113.9", userAgent: "Browser" } });
      const { headers } = chabi.requests.at(-1);
      assert.deepEqual([headers["x-forwarded-for"], headers["user-agent"]], ["203.0.113.9", "Browser"]);
    }
  }));

test("answers to inspect and accept have to be right", async () => {
  const info = { tenant_name: "T", email: "g@example.com", name: "", expires_at: "e" };
  for (const client of answered(200, JSON.stringify({ data: info }))) assert.equal((await client.inspectInvitation("t")).name, "");
  for (const data of [null, "MARKER", [info], ...["tenant_name", "email", "expires_at"].map((name) => ({ ...info, [name]: undefined })), { ...info, name: ["MARKER"] }]) {
    for (const client of answered(200, JSON.stringify({ data }))) {
      const error = await rejection(client.inspectInvitation("t"));
      assert.equal(error.code, "invalid_response");
      assertClean(error, "MARKER");
    }
  }
  for (const fields of MALFORMED) {
    for (const client of answered(201, `{"data":{"id":"u","email":"g@example.com","fields":${fields}}}`)) {
      const error = await rejection(client.acceptInvitation({ token: "t", password: PASSWORD }));
      assert.equal(error.code, "invalid_response");
      assertClean(error, "MARKER");
    }
  }
});

/** The two calls that carry the token of an invitation. */
const PERSON = [(client, token) => client.inspectInvitation(token), (client, token) => client.acceptInvitation({ token, password: PASSWORD })];

test("the token of an invitation is in no error, whoever answers", async () => {
  const token = INVITATION_TOKEN;
  for (const said of [token, token.toUpperCase(), `Bearer ${token}`, `/?token=${encodeURIComponent(token)}`, JSON.stringify({ token })]) {
    const answers = [
      { error: { code: "invalid_verification_token", message: `no: ${said}` } },
      { error: { code: "invalid_verification_token", message: "m" }, meta: { request_id: said } },
      { error: { code: "invalid_verification_token", message: "m" } },
      { error: { code: "invalid_verification_token", message: "m", details: { token: said } } },
      { error: { code: said, message: "m" } },
      { error: said },
      { error: "invalid_request", error_description: said },
      { data: said },
      said,
    ];
    for (const answer of answers) {
      for (const status of [200, 400]) {
        for (const client of answered(status, JSON.stringify(answer), { "X-Request-ID": said })) {
          for (const run of PERSON) {
            const error = await rejection(run(client, token));
            assert.ok(error instanceof ChabiError, String(error));
            assertClean(error, token);
            assert.equal(error.requestId, undefined);
          }
        }
      }
    }
  }
  for (const client of over(async (_url, init) => { throw new TypeError(`cannot send ${init.body}`); })) {
    for (const run of PERSON) assertClean(await rejection(run(client, token)), token, PASSWORD);
  }
  // Under 16 bytes a value hides a request ID only when it is all of it, as a password does.
  for (const [id, shown] of [["chi_short", false], ["req-chi_short", true]]) {
    for (const client of answered(400, '{"error":{"code":"invalid_verification_token","message":"m"}}', { "X-Request-ID": id })) {
      for (const run of PERSON) assert.equal((await rejection(run(client, "chi_short"))).requestId, shown ? id : undefined);
    }
  }
});

test("the administrator's token is in no error, and without one nothing is sent", () =>
  withClient(async (chabi, client) => {
    for (const call of CALLS) {
      const said = `Bearer ${ADMIN_TOKEN}`;
      const broken = [
        over(async (_url, init) => { throw new TypeError(`cannot send ${init.headers.Authorization}`); }),
        answered(200, `"${ADMIN_TOKEN}"`),
        answered(403, JSON.stringify({ error: { code: "forbidden", message: `not with ${said}` }, meta: { request_id: said } })),
        answered(403, JSON.stringify({ error: { code: ADMIN_TOKEN, message: "m" } }), { "X-Request-ID": said }),
      ];
      for (const [one] of broken) {
        const error = await rejection(use(one, call));
        assert.ok(error instanceof ChabiError, call.name);
        assertClean(error, ADMIN_TOKEN);
      }
      // Least of all the application's own secret.
      for (const bearer of ["", null, `${ADMIN_TOKEN}\n`]) {
        const error = await rejection(use(client, call, { bearer }));
        assert.ok(error instanceof TypeError, call.name);
        assertClean(error, ADMIN_TOKEN);
      }
      assert.match((await rejection(client[call.name](undefined, ...call.ids, ...(call.args ?? [])))).message, /^bearer must be/, call.name);
    }
    assert.equal(chabi.requests.length, 0);
  }));

test("the codes of invitations arrive as they are", () =>
  withClient(async (chabi, client) => {
    assert.deepEqual(
      [Codes.signUpClosed, Codes.invitationClosed, Codes.invitationInProgress, Codes.invalidVerificationToken, Codes.conflict],
      ["sign_up_closed", "invitation_closed", "invitation_in_progress", "invalid_verification_token", "conflict"],
    );
    for (const [name, code] of [["createInvitation", "email_taken"], ["createInvitation", "invitation_in_progress"], ["resendInvitation", "conflict"], ["resendInvitation", "invitation_closed"], ["revokeInvitation", "invitation_closed"]]) {
      const call = CALLS.find((one) => one.name === name);
      chabi.failNext(pathOf(call), 409, { code });
      const error = await rejection(use(client, call));
      assert.ok(error instanceof ChabiApiError);
      assert.deepEqual([error.code, error.status], [code, 409]);
    }
    for (const run of PERSON) {
      const error = await rejection(run(client, "chi_another"));
      assert.deepEqual([error.code, error.status], ["invalid_verification_token", 400]);
    }
  }));

test("a lifetime and the status of a list hide nothing", async () => {
  const said = "from 3600 to 2592000, or pending";
  const [client] = answered(400, JSON.stringify({ error: { code: "validation_failed", message: said }, meta: { request_id: "req-3600-pending" } }));
  const sendings = [0, 3600].map((expiresInSeconds) => ({ expiresInSeconds }));
  for (const call of [
    ...sendings.map((one) => () => client.createInvitation(ADMIN_TOKEN, "t", { email: "g@example.com", ...one })),
    ...sendings.map((one) => () => client.resendInvitation(ADMIN_TOKEN, "t", "i", one)),
    () => client.listInvitations(ADMIN_TOKEN, "t", { status: "pending" }),
  ]) {
    const error = await rejection(call());
    assert.deepEqual([error.message, error.requestId], [said, "req-3600-pending"]);
  }
  // As the whole of a request ID too.
  for (const id of ["3600", "pending"]) {
    const [one] = answered(400, '{"error":{"code":"validation_failed","message":"m"}}', { "X-Request-ID": id });
    assert.equal((await rejection(one.resendInvitation(ADMIN_TOKEN, "t", "i", { expiresInSeconds: 3600 }))).requestId, id);
    assert.equal((await rejection(one.listInvitations(ADMIN_TOKEN, "t", { status: "pending" }))).requestId, id);
  }
  // A user field with such a name is still a value of a user.
  const [other] = answered(400, '{"error":{"code":"validation_failed","message":"no MARKER"}}');
  assertClean(await rejection(other.createInvitation(ADMIN_TOKEN, "t", { email: "g@example.com", fields: { status: "MARKER" } })), "MARKER");
});
