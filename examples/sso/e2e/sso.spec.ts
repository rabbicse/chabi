import { createHmac, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "@playwright/test";

// These tests run against the single sign-on example: the sign-in app on
// https://localhost:4000, App A on :4001 and App B on :4002, and a real Chabi.
// They read examples/sso/.env (written by configure.sh) for Chabi's address
// and App A's client, through which the test users are registered.
//
// Each test gets a fresh browser context from Playwright, so the sign-in
// app's cookie is shared by both apps within a test and by nothing else. Each
// test registers its own users with random passwords, and does its own
// sign-ins.
//
// Not ready: single sign-on is still being built and has not been
// independently reviewed.

const SIGNIN = "https://localhost:4000";
const APP_A = "https://localhost:4001";
const APP_B = "https://localhost:4002";

function readEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  const text = readFileSync(resolve(__dirname, "..", ".env"), "utf8");
  for (const line of text.split("\n")) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line.trim());
    if (m) env[m[1]] = m[2];
  }
  for (const k of ["CHABI_URL", "APP_A_CLIENT_ID", "APP_A_CLIENT_SECRET"]) {
    if (!env[k]) throw new Error(`examples/sso/.env has no ${k}; run examples/sso/configure.sh`);
  }
  return env;
}

const env = readEnv();

type User = { email: string; password: string };

// Calls Chabi's REST API. Errors name the call and the status, never a body
// that could hold a token.
async function chabi(path: string, body: unknown, auth: string): Promise<any> {
  const res = await fetch(env.CHABI_URL + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: auth },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let code = "";
    try {
      code = (await res.json())?.error?.code ?? "";
    } catch {}
    throw new Error(`POST ${path} returned ${res.status} ${code}`);
  }
  return res.json();
}

const appA = () => "Basic " + Buffer.from(`${env.APP_A_CLIENT_ID}:${env.APP_A_CLIENT_SECRET}`).toString("base64");

// A new user in the example's tenant, registered the way examples/verify.py
// does it: POST /api/v1/auth/register with an application's client ID.
async function newUser(): Promise<User> {
  const user = {
    email: `sso-${randomBytes(6).toString("hex")}@example.test`,
    password: randomBytes(16).toString("hex"),
  };
  await chabi("/api/v1/auth/register", user, appA());
  return user;
}

// RFC 6238 with the defaults an authenticator app uses: HMAC-SHA1, 30-second
// steps, six digits. Copied from examples/fullstack/e2e/fullstack.spec.ts.
function totpCode(secret: string, at = Date.now()): string {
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

// Turns on two-step sign-in for user over REST and returns the TOTP secret.
async function turnOnTotp(user: User): Promise<string> {
  const login = await chabi("/api/v1/auth/login", user, appA());
  const bearer = "Bearer " + login.data.access_token;
  const setup = await chabi("/api/v1/users/me/mfa/totp", { password: user.password }, bearer);
  const secret: string = setup.data.secret;
  await chabi("/api/v1/users/me/mfa/totp/confirm", { mfa_code: totpCode(secret) }, bearer);
  return secret;
}

// Fills in and submits the sign-in app's form, which must be showing.
async function submitForm(page: Page, user: User) {
  await expect(page).toHaveURL(new RegExp("^" + SIGNIN + "/authorize\\?"));
  await page.getByLabel("Email").fill(user.email);
  await page.getByLabel("Password").fill(user.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

// Signs in on an app through the sign-in app's form.
async function signInWithForm(page: Page, app: string, user: User) {
  await page.goto(app + "/");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await submitForm(page, user);
  await expect(page).toHaveURL(app + "/");
  await expect(page.getByText(`Signed in as ${user.email}`)).toBeVisible();
}

// Runs steps, and checks that they led somewhere without a page of the
// sign-in app being shown on the way: only redirects passed through it.
async function withoutSignInPage(page: Page, steps: () => Promise<void>) {
  const visited: string[] = [];
  const record = (frame: { url(): string; parentFrame(): unknown }) => {
    if (!frame.parentFrame()) visited.push(frame.url());
  };
  page.on("framenavigated", record);
  try {
    await steps();
  } finally {
    page.off("framenavigated", record);
  }
  expect(visited.length, "the sign-in led somewhere").toBeGreaterThan(0);
  const shown = visited.filter((u) => u.startsWith(SIGNIN));
  expect(shown, "no page of the sign-in app was shown").toEqual([]);
  await expect(page.getByLabel("Password")).toHaveCount(0);
}

// Signs in on an app through the shared sign-in, with no page of the sign-in
// app on the way.
async function signInShared(page: Page, app: string, user: User) {
  await page.goto(app + "/");
  await withoutSignInPage(page, async () => {
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(app + "/");
    await expect(page.getByText(`Signed in as ${user.email}`)).toBeVisible();
  });
}

async function checkWithChabi(page: Page, app: string, message: string) {
  await page.goto(app + "/");
  await page.getByRole("button", { name: "Check with Chabi" }).click();
  await expect(page.getByRole("status")).toHaveText(message);
}

test("one sign-in opens both apps", async ({ page }) => {
  const u1 = await newUser();
  await signInWithForm(page, APP_A, u1);
  await signInShared(page, APP_B, u1);
});

test("sign in again asks for the password", async ({ page }) => {
  const u1 = await newUser();
  await signInWithForm(page, APP_A, u1);
  await signInShared(page, APP_B, u1);

  await page.getByRole("button", { name: "Sign in again" }).click();
  await expect(page.getByLabel("Password")).toBeVisible();
  await submitForm(page, u1);
  await expect(page).toHaveURL(APP_B + "/");
  await expect(page.getByText(`Signed in as ${u1.email}`)).toBeVisible();
});

test("another account ends the old shared sign-in", async ({ page }) => {
  const u1 = await newUser();
  const u2 = await newUser();
  await signInWithForm(page, APP_A, u1);
  await signInShared(page, APP_B, u1);
  await checkWithChabi(page, APP_A, "Chabi accepted the session");

  await page.goto(APP_B + "/");
  await page.getByRole("button", { name: "Sign in again" }).click();
  await submitForm(page, u2);
  await expect(page).toHaveURL(APP_B + "/");
  await expect(page.getByText(`Signed in as ${u2.email}`)).toBeVisible();

  await checkWithChabi(page, APP_A, "Chabi refused the session");
});

test("two-step sign-in through the sign-in app", async ({ page }) => {
  const user = await newUser();
  const secret = await turnOnTotp(user);

  await page.goto(APP_A + "/");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await submitForm(page, user);
  await expect(page.getByRole("heading", { name: "Two-step sign-in" })).toBeVisible();
  // Chabi takes each step's code once, and the setup used the current one, so
  // this is the next step's code (accepted either side of the current step).
  await page.getByLabel("Code").fill(totpCode(secret, Date.now() + 30_000));
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page).toHaveURL(APP_A + "/");
  await expect(page.getByText(`Signed in as ${user.email}`)).toBeVisible();
});

test("sign out everywhere ends both apps", async ({ page }) => {
  const u1 = await newUser();
  await signInWithForm(page, APP_A, u1);
  await signInShared(page, APP_B, u1);

  await page.goto(SIGNIN + "/");
  await expect(page.getByText(`Signed in as ${u1.email}`)).toBeVisible();
  await page.getByRole("button", { name: "Sign out everywhere" }).click();
  await expect(page.getByRole("heading", { name: "Signed out everywhere" })).toBeVisible();

  for (const app of [APP_A, APP_B]) {
    await checkWithChabi(page, app, "Chabi refused the session");
    await page.getByRole("button", { name: "Refresh tokens" }).click();
    await expect(page.getByRole("status")).toHaveText("Refresh failed: signed out");
    await expect(page.getByText("Signed out", { exact: true })).toBeVisible();
  }
});

test("prompt=none without a shared sign-in returns login_required to the app", async ({ page }) => {
  await withoutSignInPage(page, async () => {
    await page.goto(APP_B + "/login?prompt=none");
    // App B shows the code only after it has checked the answer's state and iss.
    await expect(page.getByRole("heading", { name: "Sign-in did not finish" })).toBeVisible();
    await expect(page.locator("code")).toHaveText("login_required");
    const at = new URL(page.url());
    expect(at.origin + at.pathname).toBe(APP_B + "/callback");
  });

  await page.goto(APP_B + "/");
  await expect(page.getByText("Signed out", { exact: true })).toBeVisible();
});

test("prompt=none with a shared sign-in opens the app silently", async ({ page }) => {
  const u1 = await newUser();
  await signInWithForm(page, APP_A, u1);

  await withoutSignInPage(page, async () => {
    await page.goto(APP_B + "/login?prompt=none");
    await expect(page).toHaveURL(APP_B + "/");
    await expect(page.getByText(`Signed in as ${u1.email}`)).toBeVisible();
  });
});
