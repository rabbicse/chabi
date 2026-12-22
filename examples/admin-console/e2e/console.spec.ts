import { createHmac, randomBytes } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

// These tests run against the admin console example started by run.sh: the
// console backend (serving the built page) and a real Chabi. They run in
// order and share one administrator session, because the first
// administrator signs in with a TOTP code and Chabi accepts each 30-second
// step once only.
//
// The administrator's email, password and TOTP secret are read from what
// configure.sh printed, saved by the caller in the file named by
// E2E_SETUP_FILE. That file must be mode 600; nothing in it is hard-coded here.
//
// A failure must never print or save a password, a TOTP secret, a cookie or a
// token. The same three protections as examples/fullstack/e2e:
//  1. Steps that can fail while a password or code is still in a form turn any
//     error into fixed text naming the step (whileFilled, fill).
//  2. playwright.config.ts: preserveOutput "never" and PLAYWRIGHT_NO_COPY_PROMPT.
//  3. Checks on cookies, storage, page HTML and /bff answers are computed
//     first, and only their true or false results reach expect.

const notAdmin = "This account is not a tenant administrator";
const sessionCookie = "chabi_admin_console";
const usersPath = /\/users$/;
const signInPath = /\/signin$/;
const secondStepPath = /\/signin\/mfa$/;

type Admin = { email: string; password: string; totpSecret: string };

// Reads configure.sh's output. Refuses a file that others can read.
function setup(): Admin {
  const file = process.env.E2E_SETUP_FILE;
  if (!file) throw new Error("E2E_SETUP_FILE must name the file holding configure.sh's output");
  if ((statSync(file).mode & 0o077) !== 0) throw new Error("E2E_SETUP_FILE must be mode 600");
  const text = readFileSync(file, "utf8");
  const line = (re: RegExp) => text.match(re)?.[1]?.trim() ?? "";
  const email = line(/^ {2}email: +(\S+)$/m);
  const printed = line(/^ {2}password: +(\S+) +\(shown only now\)$/m);
  const password = printed || process.env.ADMIN_PASSWORD || "";
  const totpSecret = line(/^ {2}TOTP secret: +([A-Z2-7=]+)$/m);
  if (!email || !password || !totpSecret) throw new Error("E2E_SETUP_FILE does not hold configure.sh's sign-in details");
  return { email, password, totpSecret };
}

// RFC 6238 with the defaults an authenticator app uses: HMAC-SHA1, 30-second
// steps, six digits.
function totpCode(secret: string, at: number): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const key: number[] = [];
  let bits = 0;
  let acc = 0;
  for (const ch of secret.replace(/[=\s]/g, "").toUpperCase()) {
    acc = (acc << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      key.push((acc >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", Buffer.from(key)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

function newUser() {
  return {
    email: `e2e-${randomBytes(6).toString("hex")}@example.test`,
    password: randomBytes(16).toString("hex"),
  };
}

async function whileFilled(step: string, run: () => Promise<unknown>) {
  try {
    await run();
  } catch {
    throw new Error(`${step} failed`);
  }
}

// Playwright puts the text given to fill() in its error: replace it.
// A RegExp label is for fields whose label also holds help text.
async function fill(page: Page, label: string | RegExp, value: string) {
  try {
    await (typeof label === "string" ? page.getByLabel(label, { exact: true }) : page.getByLabel(label)).fill(value);
  } catch {
    throw new Error(`could not fill ${String(label)}`);
  }
}

// The password step; the caller checks where it ends (the second step, the
// users page or the alert).
async function passwordStep(page: Page, user: { email: string; password: string }) {
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fill(page, "Password", user.password);
  await whileFilled("sign in: submitting the password", () =>
    page.getByRole("button", { name: "Sign in", exact: true }).click());
}

async function signInWithPassword(page: Page, user: { email: string; password: string }) {
  await passwordStep(page, user);
  await whileFilled("sign in: reaching the users page", () => expect(page).toHaveURL(usersPath));
  await whileFilled("sign in: the page showing the signed-in email", () =>
    expect(page.locator(".account-email")).toHaveText(user.email));
}

// Every /bff answer the page receives is checked for a token or a secret.
// Only the path and the name of the rule broken are kept, never the content.
const jwt = /eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*/;
const secretNames = /"(access_token|refresh_token|id_token|mfa_token|client_secret|secret|password)"\s*:/i;
const leaks: string[] = [];
function watch(page: Page) {
  page.on("response", async (response) => {
    const url = new URL(response.url());
    if (!url.pathname.startsWith("/bff/")) return;
    let body = "";
    try {
      body = await response.text();
    } catch {
      return; // no body (a redirect or a 204)
    }
    if (jwt.test(body)) leaks.push(`${url.pathname}: a JWT in the body`);
    if (secretNames.test(body)) leaks.push(`${url.pathname}: a token or secret member`);
    for (const h of ["authorization", "x-access-token"]) {
      if (response.headers()[h]) leaks.push(`${url.pathname}: a ${h} header`);
    }
  });
}

async function freshPage(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  const page = await context.newPage();
  watch(page);
  return { context, page };
}

// Calls the backend the way the page does: same origin, JSON, with the
// context's session cookie.
async function bff(page: Page, method: string, path: string) {
  const origin = new URL(page.url()).origin;
  return page.context().request.fetch(path, {
    method,
    headers: { Origin: origin, "Content-Type": "application/json" },
  });
}

async function roleId(page: Page, name: string): Promise<string> {
  const r = await bff(page, "GET", "/bff/roles?limit=100");
  expect(r.status()).toBe(200);
  const body = (await r.json()) as { data: { id: string; name: string }[] };
  const role = body.data.find((x) => x.name === name);
  if (!role) throw new Error(`no role ${name}`);
  return role.id;
}

// A link in the top navigation (detail pages also have a link back).
function nav(page: Page, name: string) {
  return page.getByRole("navigation", { name: "Main" }).getByRole("link", { name, exact: true }).click();
}

// Creates a user on the Users page and returns its ID from the detail page's address.
async function createUser(page: Page, user: { email: string; password: string }): Promise<string> {
  await nav(page, "Users");
  await expect(page).toHaveURL(usersPath);
  const form = page.locator("form").filter({ has: page.getByRole("button", { name: "Create user" }) });
  await form.getByLabel("Email", { exact: true }).fill(user.email);
  await fill(page, /^Initial password/, user.password);
  await whileFilled("creating the user", async () => {
    await form.getByRole("button", { name: "Create user" }).click();
    await expect(page.getByRole("heading", { name: user.email })).toBeVisible();
  });
  const id = new URL(page.url()).pathname.split("/").pop() ?? "";
  expect(id).not.toBe("");
  return id;
}

async function assignRole(page: Page, name: string) {
  await page.getByLabel("Assign a role").selectOption({ label: name });
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  await expect(page.getByRole("list", { name: "Assigned roles" }).getByRole("link", { name, exact: true })).toBeVisible();
}

test.describe.configure({ mode: "serial" });

let admin: Admin;
let adminContext: BrowserContext;
let page: Page;

test.beforeAll(() => {
  admin = setup();
});

test.afterAll(async () => {
  await adminContext?.close();
});

test("the first administrator signs in with a password and a TOTP code", async ({ browser }) => {
  ({ context: adminContext, page } = await freshPage(browser));
  await passwordStep(page, admin);
  await whileFilled("sign in: reaching the second step", () => expect(page).toHaveURL(secondStepPath));
  // configure.sh used the code of the step it ran in; Chabi takes each step
  // once, so use the next step's code (Chabi accepts one step either side).
  await fill(page, "Code", totpCode(admin.totpSecret, Date.now() + 30_000));
  await whileFilled("sign in: submitting the code", () =>
    page.getByRole("button", { name: "Continue", exact: true }).click());
  await whileFilled("sign in: reaching the users page", () => expect(page).toHaveURL(usersPath));
  await expect(page.locator(".account-email")).toHaveText(admin.email);
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
});

test("a user without chabi-admin is refused with the message", async ({ browser }) => {
  const plain = newUser();
  await createUser(page, plain);

  const other = await freshPage(browser);
  try {
    await passwordStep(other.page, plain);
    await expect(other.page.getByRole("alert")).toHaveText(notAdmin);
    await expect(other.page).toHaveURL(signInPath);
    const names = (await other.context.cookies()).map((c) => c.name);
    expect(names.includes(sessionCookie), "no session cookie was set").toBe(false);
    // The page still offers nothing but sign-in.
    await other.page.goto("/users");
    await expect(other.page).toHaveURL(signInPath);
  } finally {
    await other.context.close();
  }
});

test("create a user, assign editor and see notes:write granted by editor", async () => {
  const user = newUser();
  await createUser(page, user);
  await expect(page.getByRole("status")).toHaveText("User created.");
  await assignRole(page, "editor");

  const row = page.getByRole("row").filter({ has: page.getByText("notes:write", { exact: true }) });
  await expect(row).toHaveCount(1);
  await expect(row.getByRole("link", { name: "editor", exact: true })).toBeVisible();
  const read = page.getByRole("row").filter({ has: page.getByText("notes:read", { exact: true }) });
  await expect(read.getByRole("link", { name: "editor", exact: true })).toBeVisible();
});

test("a role description holding HTML is shown as text", async () => {
  const payload = "<img src=x onerror=alert(1)>";
  let dialogs = 0;
  page.on("dialog", (d) => {
    dialogs++;
    void d.dismiss();
  });
  const name = `xss-${randomBytes(4).toString("hex")}`;

  await nav(page, "Roles");
  await page.getByLabel(/^Name/).fill(name);
  await page.getByLabel("Description (optional)").fill(payload);
  await page.getByRole("button", { name: "Create role" }).click();
  await expect(page.getByRole("heading", { name })).toBeVisible();
  await expect(page.locator(".page-head p")).toBeVisible();
  await expect(page.locator(".page-head p")).toHaveText(payload);
  expect(await page.locator('img[src="x"]').count(), "no img element on the role page").toBe(0);

  await nav(page, "Roles");
  const row = page.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  await expect(row.getByRole("cell").nth(1)).toBeVisible();
  await expect(row.getByRole("cell").nth(1)).toHaveText(payload);
  expect(await page.locator('img[src="x"]').count(), "no img element on the roles list").toBe(0);
  expect(dialogs, "no dialog opened").toBe(0);
});

test("removing your own chabi-admin asks first, and Cancel keeps it", async () => {
  const me = await bff(page, "GET", "/bff/me");
  expect(me.status()).toBe(200);
  const { user_id: self } = (await me.json()) as { user_id: string };
  await page.goto(`/users/${self}`);
  await expect(page.getByRole("heading", { name: admin.email })).toBeVisible();

  const assigned = page.getByRole("list", { name: "Assigned roles" });
  const item = assigned.getByRole("listitem").filter({ has: page.getByRole("link", { name: "chabi-admin", exact: true }) });
  await item.getByRole("button", { name: "Remove" }).click();
  const dialog = page.getByRole("dialog", { name: "Remove chabi-admin from your own account?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();

  await page.reload();
  await expect(assigned.getByRole("link", { name: "chabi-admin", exact: true })).toBeVisible();
  expect((await bff(page, "GET", "/bff/me")).status(), "still an administrator").toBe(200);
});

test("an administrator whose role is removed is signed out on the next load", async ({ browser }) => {
  const second = newUser();
  const secondId = await createUser(page, second);
  await assignRole(page, "chabi-admin");

  const other = await freshPage(browser);
  try {
    await signInWithPassword(other.page, second);

    // The first administrator removes the role through the backend's API.
    const removed = await bff(page, "DELETE", `/bff/users/${secondId}/roles/${await roleId(page, "chabi-admin")}`);
    expect(removed.status()).toBeLessThan(300);

    await other.page.reload();
    await expect(other.page).toHaveURL(signInPath);
    await expect(other.page.getByRole("alert")).toHaveText(notAdmin);
    const names = (await other.context.cookies()).map((c) => c.name);
    expect(names.includes(sessionCookie), "the session cookie was cleared").toBe(false);
  } finally {
    await other.context.close();
  }
});

test("the console's own application is marked and cannot be edited", async () => {
  await nav(page, "Applications");
  const row = page.getByRole("row").filter({ hasText: "used by this console" });
  await expect(row).toHaveCount(1);
  await row.getByRole("link").first().click();
  await expect(page.getByRole("heading").filter({ hasText: "used by this console" })).toBeVisible();
  await expect(page.getByText("so it is read-only here")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Settings" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0);
  await expect(page.locator("form")).toHaveCount(0);
});

test("the audit log lists the role assignment", async () => {
  await nav(page, "Audit");
  await page.getByLabel("Event type").fill("user.role.assigned");
  await page.getByRole("button", { name: "Filter" }).click();
  await expect(page.getByRole("cell").getByText("user.role.assigned", { exact: true }).first()).toBeVisible();
});

test("no token or secret reaches the page", async () => {
  // Load a few pages again so their /bff answers are watched too.
  for (const to of ["/users", "/roles", "/permissions", "/applications", "/audit"]) {
    await page.goto(to);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  }
  const cookie = (await adminContext.cookies()).find((c) => c.name === sessionCookie);
  const seen = await page.evaluate(() => ({
    cookie: document.cookie,
    local: Object.keys(window.localStorage).map((k) => k + "=" + window.localStorage.getItem(k)).join("\n"),
    session: Object.keys(window.sessionStorage).map((k) => k + "=" + window.sessionStorage.getItem(k)).join("\n"),
    html: document.documentElement.outerHTML,
  }));
  const all = [seen.cookie, seen.local, seen.session, seen.html];
  const checks = {
    "the session cookie exists": cookie !== undefined,
    "the session cookie is httpOnly": cookie?.httpOnly === true,
    "the session cookie is SameSite Lax or Strict": cookie?.sameSite === "Lax" || cookie?.sameSite === "Strict",
    "document.cookie does not hold the session cookie": !seen.cookie.includes(sessionCookie),
    "localStorage is empty": seen.local === "",
    "sessionStorage is empty": seen.session === "",
    "no JWT in cookies, storage or HTML": !all.some((s) => jwt.test(s)),
    "no token or secret member in cookies, storage or HTML": !all.some((s) => secretNames.test(s)),
    "the TOTP secret is nowhere on the page": !all.some((s) => s.includes(admin.totpSecret)),
    "the password is nowhere on the page": !all.some((s) => s.includes(admin.password)),
  };
  for (const [what, ok] of Object.entries(checks)) expect(ok, what).toBe(true);
  expect(leaks, "no /bff answer held a token or a secret").toEqual([]);
});
