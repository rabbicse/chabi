import { execFile } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";

// Shared by contract.spec.ts. The same rule as fullstack.spec.ts applies: a
// failure must never print a password, a cookie or a token. Steps that run
// while a password is typed into a form turn any error into fixed text, and
// checks on secrets are computed first so only a boolean reaches expect.

export type User = { email: string; password: string };

export const signedInPath = /\/dashboard$/;
export const signInPath = /\/signin(\?.*)?$/;
export const secondStepPath = /\/signin\/mfa(\?.*)?$/;

export const stack = process.env.E2E_STACK || "";
export const transport = process.env.E2E_TRANSPORT || "rest";
export const badgeText = ({ rest: "REST", graphql: "GraphQL", grpc: "gRPC" } as Record<string, string>)[transport];

export function newUser(): User {
  return {
    email: `e2e-${randomBytes(6).toString("hex")}@example.test`,
    password: randomBytes(16).toString("hex"),
  };
}

// The status of the last /bff request that is not a GET, per page: part of the
// error text of a failed step. Only a number is kept, never a body or a header.
const lastBff = new WeakMap<Page, number>();

export async function freshPage(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext();
  const page = await context.newPage();
  page.on("response", (res) => {
    const url = new URL(res.url());
    if (url.pathname.startsWith("/bff/") && res.request().method() !== "GET") lastBff.set(page, res.status());
  });
  return { context, page };
}

// What failed, without anything a form held: the kind of error, the page's
// path (no query, no fragment) and the last /bff write's status. Playwright's
// own message is dropped because it can hold what was typed.
function describe(error: unknown, page?: Page): string {
  const name = error instanceof Error ? error.name : "unknown";
  const message = error instanceof Error ? error.message : "";
  const kind = name === "TimeoutError" ? "timeout"
    : /toHaveURL/.test(message) ? "wrong URL"
    : /toBeVisible|toHaveText|toHaveCount|toBeHidden/.test(message) ? "check failed"
    : name;
  if (!page) return kind;
  let path = "?";
  try {
    path = new URL(page.url()).pathname;
  } catch {
    // keep "?"
  }
  const status = lastBff.get(page);
  return `${kind}, at ${path}${status === undefined ? "" : `, last /bff write answered ${status}`}`;
}

export async function whileFilled(step: string, run: () => Promise<unknown>, page?: Page) {
  try {
    await run();
  } catch (error) {
    throw new Error(`${step} failed (${describe(error, page)})`);
  }
}

// CONTRACT.md section 9 has no marker for "the app has hydrated", so this waits
// for the page's network to go quiet after load: scripts of a server-rendered
// page have run by then and cannot reset a field that is filled in next.
export async function open(page: Page, path: string) {
  await page.goto(path);
  await page.waitForLoadState("networkidle");
}

export async function fillPassword(page: Page, password: string) {
  try {
    await page.getByLabel("Password", { exact: true }).fill(password);
  } catch (error) {
    throw new Error(`could not fill the password field (${describe(error, page)})`);
  }
}

async function submitAndExpectSignedIn(page: Page, what: string, button: string, email: string) {
  await whileFilled(`${what}: submitting the form`, () =>
    page.getByRole("button", { name: button, exact: true }).click(), page);
  await whileFilled(`${what}: reaching the dashboard`, () => expect(page).toHaveURL(signedInPath), page);
  // The navigation shows the signed-in user's email on every stack, so this proves who is signed in.
  await whileFilled(`${what}: the page showing the user's email address`, () =>
    expect(page.getByText(email, { exact: true }).first()).toBeVisible(), page);
}

export async function signUp(page: Page, user: User) {
  await open(page, "/signup");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await submitAndExpectSignedIn(page, "sign up", "Create account", user.email);
}

export async function signIn(page: Page, user: User) {
  await open(page, "/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await submitAndExpectSignedIn(page, "sign in", "Sign in", user.email);
}

// The password step of a user who has two-step sign-in: it ends on the second step.
export async function passwordStep(page: Page, user: User) {
  await open(page, "/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await whileFilled("sign in: submitting the password", () =>
    page.getByRole("button", { name: "Sign in", exact: true }).click(), page);
  await whileFilled("sign in: reaching the second step", () => expect(page).toHaveURL(secondStepPath), page);
}

export async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page).toHaveURL(signInPath);
}

// grant-role.sh needs the administrator's key, which it reads itself. The
// suite never reads it and shows nothing of the script's output.
export function grantRole(email: string, role: string): Promise<void> {
  const script = resolve(__dirname, "..", "grant-role.sh");
  return new Promise((done, fail) => {
    execFile("bash", [script, email, role], { timeout: 30_000, maxBuffer: 1 << 20 }, (error) => {
      if (!error) return done();
      const code = typeof error.code === "number" ? ` (exit code ${error.code})` : "";
      fail(new Error(`grant-role.sh failed${code}`));
    });
  });
}

// Signs up, gets a role and signs in again, because a role appears in the next access token.
export async function userWithRole(page: Page, role: string): Promise<User> {
  const user = newUser();
  await signUp(page, user);
  await grantRole(user.email, role);
  await signOut(page);
  await signIn(page, user);
  return user;
}

// RFC 6238 with the defaults an authenticator app uses: HMAC-SHA1, 30-second steps, six digits.
export function totpCode(secret: string, at = Date.now()): string {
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

// Turns on two-step sign-in on /security (CONTRACT.md §9.1) and returns the secret and the recovery codes.
export async function turnOnTotp(page: Page, user: User): Promise<{ secret: string; codes: string[] }> {
  await open(page, "/security");
  await fillPassword(page, user.password);
  await whileFilled("starting the authenticator setup", async () => {
    await page.getByRole("button", { name: "Turn on", exact: true }).click();
    await expect(page.getByLabel("Authenticator secret")).toBeVisible();
  }, page);
  const secret = ((await page.getByLabel("Authenticator secret").textContent()) ?? "").trim();
  await page.getByLabel("Code", { exact: true }).fill(totpCode(secret));
  await page.getByRole("button", { name: "Confirm", exact: true }).click();
  const items = page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem");
  await expect(items, "ten recovery codes are shown").toHaveCount(10);
  const codes = (await items.allTextContents()).map((c) => c.trim());
  return { secret, codes };
}
