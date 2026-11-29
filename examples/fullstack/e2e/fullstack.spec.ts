import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

// These tests run against the full-stack example: the Next.js web app on
// :3000, the Go notes API and a real Chabi. Each test has its own browser
// context, its own email address and a random password.
//
// A failure must never print a password, a cookie or a token. So passwords go
// through fillPassword, and a check on one of those values is computed first
// and only its true or false result reaches expect.

const signedInPath = /\/dashboard$/;
const signInPath = /\/signin(\?.*)?$/;

function newUser() {
  return {
    email: `e2e-${randomBytes(6).toString("hex")}@example.test`,
    password: randomBytes(16).toString("hex"),
  };
}

async function freshPage(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  return { context, page: await context.newPage() };
}

// Playwright puts the text given to fill() in its error. Replace any error
// with fixed text that has no cause.
async function fillPassword(page: Page, password: string) {
  try {
    await page.getByLabel("Password", { exact: true }).fill(password);
  } catch {
    throw new Error("could not fill the password field");
  }
}

async function signUp(page: Page, user: { email: string; password: string }) {
  await page.goto("/signup");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await page.getByRole("button", { name: "Create account" }).click();
  await expectSignedInAs(page, user.email);
}

async function signIn(page: Page, user: { email: string; password: string }) {
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expectSignedInAs(page, user.email);
}

// The dashboard lists the signed-in user's email address. Waiting for it
// proves who is signed in before any check that something is absent.
async function expectSignedInAs(page: Page, email: string) {
  await expect(page).toHaveURL(signedInPath);
  await expect(page.getByRole("definition").filter({ hasText: email })).toBeVisible();
}

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(signInPath);
}

// grant-role.sh needs the administrator's key, which it reads itself. This
// test never reads it, and shows nothing of the script's output or environment.
function grantRole(email: string, role: string): Promise<void> {
  const script = resolve(__dirname, "..", "grant-role.sh");
  return new Promise((done, fail) => {
    execFile("bash", [script, email, role], { timeout: 30_000, maxBuffer: 1 << 20 }, (error) => {
      if (!error) return done();
      const code = typeof error.code === "number" ? ` (exit code ${error.code})` : "";
      fail(new Error(`grant-role.sh failed${code}`));
    });
  });
}

test("signed-out visitors cannot open notes", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  } finally {
    await context.close();
  }
});

test("sign up, sign in, add a note and sign out", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    await signOut(page);

    // A new account has no roles, so it cannot see notes until it is given one.
    await grantRole(user.email, "writer");
    await signIn(page, user);

    const note = `note-${randomBytes(6).toString("hex")}`;
    await page.getByLabel("New note").fill(note);
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await expect(page.getByText(note, { exact: true })).toBeVisible();

    await signOut(page);
    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);
  } finally {
    await context.close();
  }
});

test("page JavaScript cannot read the session", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user); // waits until the dashboard shows this user: signed in

    const cookie = (await context.cookies()).find((c) => c.name === "chabi-session");
    const value = cookie?.value ?? "";
    const exposed = await page.evaluate(() => ({
      cookie: document.cookie,
      local: window.localStorage.length,
      session: window.sessionStorage.length,
    }));
    const html = await page.content();

    // Each value below is a boolean: a failure shows which check, never a secret.
    const checks: Record<string, boolean> = {
      "the chabi-session cookie exists": cookie !== undefined,
      "the chabi-session cookie is not empty": value.length > 0,
      "the chabi-session cookie is httpOnly": cookie?.httpOnly === true,
      "document.cookie does not contain chabi-session": !exposed.cookie.includes("chabi-session"),
      "localStorage is empty": exposed.local === 0,
      "sessionStorage is empty": exposed.session === 0,
      "the page HTML does not contain the cookie value": value.length > 0 && !html.includes(value),
      "the page HTML does not contain the URL-encoded cookie value": value.length > 0 && !html.includes(encodeURIComponent(value)),
      "the page HTML contains no JWT": !/eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(html),
      "the page HTML contains no refresh token": !/chr_[\w-]+/.test(html),
    };
    for (const [name, ok] of Object.entries(checks)) {
      expect(ok, name).toBe(true);
    }
  } finally {
    await context.close();
  }
});
