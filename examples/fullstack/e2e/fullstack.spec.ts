import { execFile } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { resolve } from "node:path";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { messages } from "../web/lib/messages";

// These tests run against the full-stack example: the Next.js web app on
// :3000, the Go notes API and a real Chabi. Each test has its own browser
// context, its own email address and a random password.
//
// A failure must never print or save a password, a cookie or a token. Three
// protections work together; each covers only what is written here.
//
//  1. fillPassword and whileFilled turn any error into fixed text that names
//     the step. They cover every step that can fail while a password is still
//     typed into a form: filling it in, submitting, and waiting to leave the
//     page. Playwright's own errors are not used there because a failed
//     toHaveURL or toBeVisible attaches a snapshot of the page, form values
//     included, to the error, and that snapshot ends up in error-context.md.
//  2. playwright.config.ts sets preserveOutput to "never", so the files of a
//     test are removed, and PLAYWRIGHT_NO_COPY_PROMPT stops the snapshot that
//     Playwright takes of a page still open when a test fails or times out.
//     They cover what protection 1 cannot: a test timeout, and anything that
//     is saved and then deleted. Files are still written briefly before the
//     removal, which is why protection 1 exists too.
//  3. A check on a cookie or a token is computed first, and only its true or
//     false result reaches expect.
//
// After the dashboard has loaded no form holds a password, so the later steps
// use Playwright's own checks.

const signedInPath = /\/dashboard$/;
const signInPath = /\/signin(\?.*)?$/;
const secondStepPath = /\/signin\/mfa(\?.*)?$/;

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

// Runs one step that can fail while a password is still in a form. Any error
// becomes fixed text naming the step: no cause and no Playwright details are
// kept, because they can hold the password.
async function whileFilled(step: string, run: () => Promise<unknown>) {
  try {
    await run();
  } catch {
    throw new Error(`${step} failed`);
  }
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
  await submitAndExpectSignedIn(page, "sign up", "Create account", user.email);
}

async function signIn(page: Page, user: { email: string; password: string }) {
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await submitAndExpectSignedIn(page, "sign in", "Sign in", user.email);
}

// Submits the filled-in form, then waits for the dashboard, which lists the
// signed-in user's email address. Waiting for it proves who is signed in
// before any check that something is absent. The form still holds the
// password until the page changes, so every step is in whileFilled.
async function submitAndExpectSignedIn(page: Page, what: string, button: string, email: string) {
  await whileFilled(`${what}: submitting the form`, () =>
    page.getByRole("button", { name: button, exact: true }).click());
  await whileFilled(`${what}: reaching the dashboard`, () => expect(page).toHaveURL(signedInPath));
  await whileFilled(`${what}: the dashboard showing the user's email address`, () =>
    expect(page.getByRole("definition").filter({ hasText: email })).toBeVisible());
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

// RFC 6238 with the defaults an authenticator app uses: HMAC-SHA1, 30-second
// steps, six digits. The secret is the base32 text the Security page shows.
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

// Turns on two-step sign-in on the Security page and returns the recovery
// codes. The password stays in a form until the secret appears.
async function turnOnTotp(page: Page, user: { password: string }): Promise<string[]> {
  await page.goto("/security");
  await fillPassword(page, user.password);
  await whileFilled("starting the authenticator setup", async () => {
    await page.getByRole("button", { name: "Set up an authenticator app" }).click();
    await expect(page.getByLabel("Authenticator secret")).toBeVisible();
  });
  const secret = (await page.getByLabel("Authenticator secret").textContent()) ?? "";
  await page.getByLabel("Code from the app").fill(totpCode(secret));
  await page.getByRole("button", { name: "Turn on two-step sign-in" }).click();
  // allTextContents does not wait, so wait for the list to be complete first.
  const items = page.getByRole("list", { name: "Recovery codes" }).getByRole("listitem");
  await expect(items, "ten recovery codes are shown").toHaveCount(10);
  const codes = (await items.allTextContents()).map((c) => c.trim());
  await page.getByRole("button", { name: "I have saved them" }).click();
  await expect(page.getByRole("heading", { name: "Security keys" })).toBeVisible();
  return codes;
}

// The password step of a user who has two-step sign-in: it ends on the second step, not the dashboard.
async function passwordStep(page: Page, user: { email: string; password: string }) {
  await page.goto("/signin");
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await whileFilled("sign in: submitting the password", () => page.getByRole("button", { name: "Sign in", exact: true }).click());
  await whileFilled("sign in: reaching the second step", () => expect(page).toHaveURL(secondStepPath));
}

test("two-step sign-in with a security key", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    const recoveryCodes = await turnOnTotp(page, user);

    // A virtual authenticator stands in for a hardware key: it answers the
    // browser's WebAuthn calls and counts its signatures.
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "usb",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });

    // Adding a key needs the password and one code, which is used up.
    await page.getByLabel("Name for the key").fill("Test key");
    await fillPassword(page, user.password);
    await page.getByLabel("Code", { exact: true }).fill(recoveryCodes[0]);
    await whileFilled("adding the security key", async () => {
      await page.getByRole("button", { name: "Add a security key" }).click();
      await expect(page.getByText("Test key", { exact: true })).toBeVisible();
    });
    expect((await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials.length).toBe(1);

    await signOut(page);
    await passwordStep(page, user);
    await page.getByRole("button", { name: "Use a security key" }).click();
    await expect(page).toHaveURL(signedInPath);
    await expect(page.getByRole("definition").filter({ hasText: user.email })).toBeVisible();

    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials[0].signCount, "the key signed the sign-in").toBeGreaterThanOrEqual(1);
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-mfa"), "the second-step cookie is gone").toBe(false);
    expect(names.includes("chabi-session"), "the session cookie is set").toBe(true);
  } finally {
    await context.close();
  }
});

test("the second step refuses a wrong code", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    await turnOnTotp(page, user);
    await signOut(page);
    await passwordStep(page, user);

    // No key was added, so only codes are offered.
    await expect(page.getByRole("button", { name: "Use a security key" })).toHaveCount(0);
    await page.getByLabel("Code", { exact: true }).fill("000000");
    await page.getByRole("button", { name: "Continue" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "That code is not right" })).toBeVisible();
    await expect(page).toHaveURL(secondStepPath);

    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  } finally {
    await context.close();
  }
});

// Social sign-in needs CHABI_SOCIAL_KEY on Chabi when configure.sh runs, which
// then lists the providers in SOCIAL_PROVIDERS. Without it the buttons are
// absent and these tests are skipped, except in CI, where they must run.
async function googleButtonOrSkip(page: Page) {
  await page.goto("/signin");
  const button = page.getByRole("link", { name: "Continue with Google" });
  const present = (await button.count()) > 0;
  test.skip(!present && !process.env.CI, "social sign-in is not configured (set CHABI_SOCIAL_KEY, then run configure.sh)");
  await expect(button).toBeVisible();
  return button;
}

test("sign in with Google goes to Google with PKCE", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    // Nothing may reach Google or GitHub. Playwright cannot see the hops of a
    // server redirect, so the app's own start route is fetched without following
    // its redirect: the Location header (the authorization request) is kept, and
    // the browser is sent back to the sign-in page instead. Any request that
    // still goes to a Google or GitHub host is aborted and counted.
    const providerHosts = /^https:\/\/([^/]*\.)?(google\.com|googleapis\.com|gstatic\.com|github\.com)\//;
    const leaked: string[] = [];
    await page.route(providerHosts, (route) => {
      leaked.push(new URL(route.request().url()).host);
      return route.abort();
    });
    let authorization = "";
    await page.route("**/auth/external/google", async (route) => {
      const res = await route.fetch({ maxRedirects: 0 });
      authorization = res.headers()["location"] ?? "";
      return route.fulfill({ response: res, headers: { ...res.headers(), location: "http://localhost:3000/signin" } });
    });
    const button = await googleButtonOrSkip(page);
    await button.click();
    await expect(page).toHaveURL(signInPath);
    expect(authorization, "the start route redirects").not.toBe("");
    expect(leaked, "no request reaches a provider").toEqual([]);

    const url = new URL(authorization);
    expect(url.origin + url.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(url.searchParams.get("client_id")).toBeTruthy();
    expect(url.searchParams.get("redirect_uri")).toBe("http://localhost:3000/auth/callback");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toBeTruthy();
    expect(url.searchParams.get("nonce")).toBeTruthy();
    expect(url.searchParams.get("state")).toBeTruthy();
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_secret")).toBeNull();

    // The state is also held in a sealed httpOnly cookie, for the callback to compare.
    const cookie = (await context.cookies()).find((c) => c.name === "chabi-social");
    expect(cookie?.httpOnly).toBe(true);
    expect(cookie?.value.includes(url.searchParams.get("state") ?? "-")).toBe(false);
  } finally {
    await context.close();
  }
});

test("a forged callback is refused", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await googleButtonOrSkip(page);
    await page.goto("/auth/callback?code=x&state=y"); // no state cookie: this browser never started a sign-in
    await expect(page).toHaveURL(signInPath);
    await expect(page.getByRole("alert").filter({ hasText: "this app refused it" })).toBeVisible();
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-session")).toBe(false);
    expect(names.includes("chabi-mfa")).toBe(false);
  } finally {
    await context.close();
  }
});

// Starts a real flow at Chabi through the app and returns its state and the
// state cookie's header, without following the redirect to Google.
async function startFlow(context: BrowserContext): Promise<{ state: string }> {
  const res = await context.request.get("/auth/external/google", { maxRedirects: 0 });
  const state = new URL(res.headers()["location"] ?? "http://invalid/").searchParams.get("state") ?? "";
  expect(state, "the start route returns a state").not.toBe("");
  return { state };
}

test("a callback with a real state but no matching cookie is refused", async ({ browser }) => {
  const other = await freshPage(browser);
  const noCookie = await freshPage(browser);
  const wrongCookie = await freshPage(browser);
  try {
    await googleButtonOrSkip(other.page);
    // A real, unused state from a flow that another browser started.
    const real = await startFlow(other.context);

    const leaked: string[] = [];
    for (const { context } of [noCookie, wrongCookie]) {
      await context.route(/^https:\/\/([^/]*\.)?(google\.com|googleapis\.com|gstatic\.com|github\.com)\//, (route) => {
        leaked.push(new URL(route.request().url()).host);
        return route.abort();
      });
    }
    // This browser holds the cookie of a different flow.
    await startFlow(wrongCookie.context);

    for (const { context, page } of [noCookie, wrongCookie]) {
      await page.goto(`/auth/callback?code=x&state=${encodeURIComponent(real.state)}`);
      await expect(page).toHaveURL(signInPath);
      // The app's own message, not the one for an error that Chabi answered.
      await expect(page.getByRole("alert").filter({ hasText: "this app refused it" })).toBeVisible();
      const names = (await context.cookies()).map((c) => c.name);
      expect(names.includes("chabi-session")).toBe(false);
      expect(names.includes("chabi-mfa")).toBe(false);
    }
    expect(leaked, "no request reaches a provider").toEqual([]);
  } finally {
    await other.context.close();
    await noCookie.context.close();
    await wrongCookie.context.close();
  }
});

// OPAQUE sign-up and sign-in (experimental, off by default, not independently
// reviewed). E2E_OPAQUE says how the web app was started: "on" (Chabi had
// CHABI_OPAQUE_KEY when configure.sh ran, so OPAQUE_SIGN_IN=true) or "off"
// (OPAQUE_SIGN_IN=false). When it is set, a page that disagrees FAILS the test.
// CI always sets it. Unset (a local run), the tests for the other state skip.
const opaqueMode = process.env.E2E_OPAQUE;
if (opaqueMode !== undefined && opaqueMode !== "on" && opaqueMode !== "off") {
  throw new Error(`E2E_OPAQUE must be "on" or "off", not "${opaqueMode}"`);
}
const opaqueSignInLink = (page: Page) => page.getByRole("link", { name: /Sign in without sending your password/ });

async function opaqueOrSkip(page: Page) {
  await page.goto("/signin");
  const present = (await opaqueSignInLink(page).count()) > 0;
  test.skip(opaqueMode === "off", "E2E_OPAQUE=off: the app runs with OPAQUE switched off");
  test.skip(!present && opaqueMode === undefined, "OPAQUE sign-in is not configured (set CHABI_OPAQUE_KEY, then run configure.sh)");
  await expect(opaqueSignInLink(page), "E2E_OPAQUE=on needs the OPAQUE link on /signin").toBeVisible();
}

async function opaqueSignUp(page: Page, user: { email: string; password: string }) {
  await page.goto("/signup");
  await page.getByRole("link", { name: /Create an account without sending your password/ }).click();
  await expect(page).toHaveURL(/\/signup\/opaque$/);
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await submitAndExpectSignedIn(page, "OPAQUE sign up", "Create account", user.email);
}

async function opaqueSignIn(page: Page, user: { email: string; password: string }, options: { viaLink?: boolean; next?: string } = {}) {
  if (options.viaLink) {
    await page.goto("/signin");
    await opaqueSignInLink(page).click();
    await expect(page).toHaveURL(/\/signin\/opaque$/);
  } else {
    await page.goto(`/signin/opaque${options.next ? `?next=${encodeURIComponent(options.next)}` : ""}`);
  }
  await page.getByLabel("Email", { exact: true }).fill(user.email);
  await fillPassword(page, user.password);
  await submitAndExpectSignedIn(page, "OPAQUE sign in", "Sign in", user.email);
}

// Fills the OPAQUE sign-in form and submits it; the caller checks the outcome.
async function opaqueAttempt(page: Page, email: string, password: string) {
  await page.goto("/signin/opaque");
  await page.getByLabel("Email", { exact: true }).fill(email);
  await fillPassword(page, password);
  await whileFilled("OPAQUE attempt: submitting the form", () => page.getByRole("button", { name: "Sign in", exact: true }).click());
}

test("OPAQUE: sign up and sign in without sending the password", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const user = newUser();
    const requests: { url: string; data: string }[] = [];
    const answers: string[] = [];
    page.on("request", (r) => requests.push({ url: r.url(), data: r.postData() ?? "" }));
    // The last answer is followed at once by a navigation, which can discard a
    // body read from a "response" event. Fetching it in a route handler is reliable.
    await page.route("**/auth/opaque/**", async (route) => {
      const res = await route.fetch();
      answers.push(await res.text());
      await route.fulfill({ response: res });
    });

    await opaqueSignUp(page, user);
    await signOut(page);
    await opaqueSignIn(page, user, { viaLink: true });

    const checks = {
      "no request URL or body contains the password": !requests.some((r) => r.url.includes(user.password) || r.data.includes(user.password)),
      "every request goes to this site": requests.every((r) => r.url.startsWith("http://localhost:3000")),
      "no request body contains client_secret": !requests.some((r) => r.data.includes("client_secret")),
      "the OPAQUE routes were called": answers.length >= 4,
      "no OPAQUE answer contains a JWT": !answers.some((b) => /eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(b)),
      "no OPAQUE answer contains a refresh token": !answers.some((b) => /chr_[\w-]+/.test(b)),
    };
    for (const [name, ok] of Object.entries(checks)) expect(ok, name).toBe(true);
  } finally {
    await context.close();
  }
});

test("OPAQUE: a wrong password and an unknown email get the same answer", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const user = newUser();
    await opaqueSignUp(page, user);
    await signOut(page);

    const wrong = newUser().password;
    const unknown = newUser().email;
    for (const [email, password] of [[user.email, wrong], [unknown, wrong]]) {
      await opaqueAttempt(page, email, password);
      await expect(page.getByRole("alert").filter({ hasText: messages.invalid_credentials })).toBeVisible();
      await expect(page).toHaveURL(/\/signin\/opaque$/);
    }
  } finally {
    await context.close();
  }
});

test("OPAQUE: the password form refuses an OPAQUE account", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const user = newUser();
    await opaqueSignUp(page, user);
    await signOut(page);

    await page.goto("/signin");
    await page.getByLabel("Email", { exact: true }).fill(user.email);
    await fillPassword(page, user.password);
    await whileFilled("password form: submitting", () => page.getByRole("button", { name: "Sign in", exact: true }).click());
    await expect(page.getByRole("alert").filter({ hasText: messages.invalid_credentials })).toBeVisible();
    await expect(page).toHaveURL(signInPath);

    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  } finally {
    await context.close();
  }
});

test("OPAQUE: the return path stays on this site", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const user = newUser();
    await opaqueSignUp(page, user);
    await signOut(page);
    await opaqueSignIn(page, user, { next: "//evil.example" });
    await expect(page).toHaveURL(signedInPath);
  } finally {
    await context.close();
  }
});

test("OPAQUE: the policy allows WebAssembly and no eval", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const res = await page.goto("/signin/opaque");
    const policy = res?.headers()["content-security-policy"] ?? "";
    expect(policy.includes("'wasm-unsafe-eval'"), "allows WebAssembly").toBe(true);
    expect(policy.includes("'unsafe-eval'"), "no eval").toBe(false);
  } finally {
    await context.close();
  }
});

// The routes answer protocol messages only, and refuse anything else before
// Chabi is called: a body that is not a JSON object, a key that is not listed,
// a value that is not a string, or a value over its length.
test("OPAQUE: the routes refuse unexpected bodies", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    // A real first message, so that Chabi would accept the request if the
    // route passed it on. Only the SDK's first step runs; its transport stops it.
    const { signIn } = await import("../../../sdk/typescript/opaque/dist/index.js");
    let ke1 = "";
    await signIn(async (_op, body) => {
      ke1 = body.ke1;
      throw new Error("stop");
    }, { email: "a@example.test", password: randomBytes(12).toString("hex") }).catch(() => undefined);
    expect(ke1.length > 0, "got a first message").toBe(true);

    const post = async (data: string) => {
      const res = await context.request.post("/auth/opaque/login/start", {
        headers: { "content-type": "application/json", origin: "http://localhost:3000" },
        data,
      });
      return { status: res.status(), body: await res.json().catch(() => null) };
    };
    const good = { email: "a@example.test", ke1 };
    const cases: Record<string, string> = {
      "a body that is null": "null",
      "a body that is a string": JSON.stringify("text"),
      "an array": JSON.stringify([good]),
      "an extra key": JSON.stringify({ ...good, extra: "x" }),
      "a field that is not a string": JSON.stringify({ ...good, email: 7 }),
      "an email over its length": JSON.stringify({ ...good, email: "a".repeat(250) + "@example.test" }),
      "a ke1 over its length": JSON.stringify({ ...good, ke1: ke1 + "A".repeat(4096) }),
    };
    // The same message without the defect is accepted: a bad answer above is
    // the route's, not Chabi's.
    const ok = await post(JSON.stringify(good));
    expect(ok.status, "a valid first message: status").toBe(200);
    for (const [name, data] of Object.entries(cases)) {
      const got = await post(data);
      expect(got.status, `${name}: status`).toBe(400);
      expect(got.body, `${name}: body`).toEqual({ error: "unexpected" });
    }
  } finally {
    await context.close();
  }
});

// The sign-up form is the only password policy on this path. A refused
// password sends no request. The browser's own minLength check is switched off
// so that the form's script is what decides.
test("OPAQUE: sign-up refuses a weak password without any request", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOrSkip(page);
    const sent: string[] = [];
    page.on("request", (r) => {
      if (new URL(r.url()).pathname.startsWith("/auth/opaque/")) sent.push(r.url());
    });
    await page.goto("/signup/opaque");
    await page.locator("form").evaluate((f) => ((f as HTMLFormElement).noValidate = true));
    const email = newUser().email;
    for (const [label, password] of [["under 8 characters", "abc1234"], ["the email address", email.toUpperCase()]]) {
      await page.getByLabel("Email", { exact: true }).fill(email);
      await fillPassword(page, password);
      await whileFilled(`weak password (${label}): submitting`, () =>
        page.getByRole("button", { name: "Create account", exact: true }).click());
      await whileFilled(`weak password (${label}): the refusal`, () =>
        expect(page.getByRole("alert").filter({ hasText: messages.opaque_weak_password })).toBeVisible());
    }
    expect(sent.length, "requests to /auth/opaque/").toBe(0);
  } finally {
    await context.close();
  }
});

// With OPAQUE_SIGN_IN off, the routes answer 404, no page links to OPAQUE and
// the policy has no WebAssembly source. With E2E_OPAQUE=off, a visible link
// fails the test; with E2E_OPAQUE=on it skips; unset, the link decides.
async function opaqueOffOrSkip(page: Page) {
  await page.goto("/signin");
  const present = (await opaqueSignInLink(page).count()) > 0;
  test.skip(opaqueMode === "on", "E2E_OPAQUE=on: the app runs with OPAQUE switched on");
  test.skip(present && opaqueMode === undefined, "OPAQUE sign-in is switched on");
  expect(present, "E2E_OPAQUE=off but /signin links to OPAQUE sign-in").toBe(false);
}

test("OPAQUE switched off: the route answers 404, no link and no WebAssembly source", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await opaqueOffOrSkip(page);
    const res = await context.request.post("/auth/opaque/login/start", {
      headers: { "content-type": "application/json", origin: "http://localhost:3000" },
      data: JSON.stringify({ email: "a@example.test", ke1: "AAAA" }),
    });
    expect(res.status(), "login/start status").toBe(404);
    expect(await res.json(), "login/start body").toEqual({ error: "opaque_unavailable" });

    for (const path of ["/signin", "/signup"]) {
      const page_ = await page.goto(path);
      const policy = page_?.headers()["content-security-policy"] ?? "";
      expect(policy.includes("'wasm-unsafe-eval'"), `${path}: policy has no WebAssembly source`).toBe(false);
      expect(await page.getByRole("link", { name: /without sending your password/ }).count(), `${path}: OPAQUE link`).toBe(0);
    }
  } finally {
    await context.close();
  }
});

// Passkeys (new, not independently reviewed): sign in with a passkey alone.
// E2E_PASSKEYS says how the web app was started: "on" (Chabi had CHABI_PASSKEYS
// when configure.sh ran, so PASSKEY_SIGN_IN=true) or "off" (PASSKEY_SIGN_IN=false).
// When it is set, a page that disagrees FAILS the test; unset, the button decides.
const passkeyMode = process.env.E2E_PASSKEYS;
if (passkeyMode !== undefined && passkeyMode !== "on" && passkeyMode !== "off") {
  throw new Error(`E2E_PASSKEYS must be "on" or "off", not "${passkeyMode}"`);
}
const passkeyButton = (page: Page) => page.getByRole("button", { name: "Sign in with a passkey" });

async function passkeysOrSkip(page: Page) {
  await page.goto("/signin");
  const present = (await passkeyButton(page).count()) > 0;
  test.skip(passkeyMode === "off", "E2E_PASSKEYS=off: the app runs with passkeys switched off");
  test.skip(!present && passkeyMode === undefined, "passkeys are not configured (start Chabi with CHABI_PASSKEYS=true, then run configure.sh)");
  await expect(passkeyButton(page), "E2E_PASSKEYS=on needs the passkey button on /signin").toBeVisible();
}

// A virtual authenticator that stores passkeys (resident keys). With
// verified=false it cannot verify the user, as a key without a PIN.
//
// The sign-in page also starts a conditional request on load (the passkeys
// offered in the email field's autofill list). Chromium's virtual authenticator
// answers that request by itself, which would sign the test in before it
// clicks the button. Unless a test is about that request (conditional=true),
// the browser is made to say it is not available, so the button is what is tested.
async function passkeyAuthenticator(context: BrowserContext, page: Page, verified = true, conditional = false) {
  if (!conditional) {
    await context.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    });
  }
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: verified,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

// Adds a passkey on the Security page. A user with two-step sign-in also
// gives a code, which is used up.
async function addPasskey(page: Page, user: { password: string }, name: string, code?: string) {
  await page.goto("/security");
  const panel = page.getByRole("region", { name: "Passkeys" });
  await panel.getByLabel("Name for the passkey").fill(name);
  await whileFilled("adding a passkey: the password", () => panel.getByLabel("Password for adding a passkey").fill(user.password));
  if (code) await panel.getByLabel("Code for adding a passkey").fill(code);
  await whileFilled("adding the passkey", async () => {
    await panel.getByRole("button", { name: "Add a passkey" }).click();
    await expect(panel.getByText(name, { exact: true })).toBeVisible();
  });
}

test("Passkeys: add a passkey, sign out, sign in with it alone", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    const user = newUser();
    await signUp(page, user);
    const { cdp, authenticatorId } = await passkeyAuthenticator(context, page);
    await addPasskey(page, user, "Laptop passkey");
    expect((await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials.length).toBe(1);
    // It is listed under Passkeys, and a user without two-step sign-in has no Security keys list.
    await expect(page.getByRole("region", { name: "Security keys" }).getByText("Laptop passkey")).toHaveCount(0);

    await signOut(page);
    // No email and no password are typed.
    await page.goto("/signin");
    await passkeyButton(page).click();
    await expect(page).toHaveURL(signedInPath);
    await expect(page.getByRole("definition").filter({ hasText: user.email })).toBeVisible();
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials[0].signCount, "the passkey signed the sign-in").toBeGreaterThanOrEqual(1);
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-session"), "the session cookie is set").toBe(true);
  } finally {
    await context.close();
  }
});

test("Passkeys: the email field offers passkeys and the page signs in with one on load", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    expect(
      await page.getByLabel("Email", { exact: true }).getAttribute("autocomplete"),
      "the email field's autocomplete",
    ).toBe("username webauthn");
    const user = newUser();
    await signUp(page, user);
    await passkeyAuthenticator(context, page, true, true);
    await addPasskey(page, user, "Autofill passkey");
    expect(await page.evaluate(() => PublicKeyCredential.isConditionalMediationAvailable()), "conditional mediation is available").toBe(true);
    // Signed out without visiting /signin, which would sign straight back in.
    // Nothing is clicked or typed: the conditional request the page starts on
    // load is answered by the (virtual) authenticator.
    await context.clearCookies();
    await page.goto("/signin");
    await expect(page).toHaveURL(signedInPath);
    await expect(page.getByRole("definition").filter({ hasText: user.email })).toBeVisible();
  } finally {
    await context.close();
  }
});

test("Passkeys: a user with TOTP signs in without the code step", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    const user = newUser();
    await signUp(page, user);
    const recoveryCodes = await turnOnTotp(page, user);
    await passkeyAuthenticator(context, page);
    await addPasskey(page, user, "Phone passkey", recoveryCodes[0]);
    // Two lists, each with its own heading: the passkey is not a security key.
    await expect(page.getByRole("region", { name: "Security keys" })).toBeVisible();
    await expect(page.getByRole("region", { name: "Security keys" }).getByText("Phone passkey")).toHaveCount(0);

    await signOut(page);
    await page.goto("/signin");
    await passkeyButton(page).click();
    await expect(page).toHaveURL(signedInPath);
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-mfa"), "no second-step cookie").toBe(false);
    expect(names.includes("chabi-session"), "the session cookie is set").toBe(true);
  } finally {
    await context.close();
  }
});

test("Passkeys: an authenticator without user verification is refused", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    const user = newUser();
    await signUp(page, user);
    const { cdp, authenticatorId } = await passkeyAuthenticator(context, page);
    await addPasskey(page, user, "Unverified passkey");
    await signOut(page);

    // The same authenticator now cannot verify the user. Chabi asks for user
    // verification, so a browser would stop at the authenticator; the page's
    // request is changed to "discouraged" so that the authenticator answers
    // without it, and it is Chabi that must refuse the answer.
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await context.addInitScript(() => {
      const get = navigator.credentials.get.bind(navigator.credentials);
      navigator.credentials.get = (options) => {
        if (options?.publicKey) options.publicKey.userVerification = "discouraged";
        return get(options);
      };
    });
    await page.goto("/signin");
    await passkeyButton(page).click();
    await expect(page.getByRole("alert").filter({ hasText: messages.invalid_passkey })).toBeVisible();
    await expect(page).toHaveURL(signInPath);
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-session"), "no session cookie").toBe(false);
  } finally {
    await context.close();
  }
});

test("Passkeys: remove a passkey", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    const user = newUser();
    await signUp(page, user);
    await passkeyAuthenticator(context, page);
    await addPasskey(page, user, "Short-lived passkey");

    const panel = page.getByRole("region", { name: "Passkeys" });
    await whileFilled("removing the passkey: the password", () =>
      panel.getByLabel("Password to remove Short-lived passkey").fill(user.password));
    await whileFilled("removing the passkey", async () => {
      await panel.getByRole("button", { name: "Remove" }).click();
      await expect(page.getByText(messages.passkey_removed)).toBeVisible();
    });
    await expect(panel.getByText("Short-lived passkey", { exact: true })).toHaveCount(0);

    // The authenticator still holds its copy, but Chabi no longer knows the passkey.
    await signOut(page);
    await page.goto("/signin");
    await passkeyButton(page).click();
    await expect(page.getByRole("alert").filter({ hasText: messages.invalid_passkey })).toBeVisible();
    const names = (await context.cookies()).map((c) => c.name);
    expect(names.includes("chabi-session"), "no session cookie").toBe(false);
  } finally {
    await context.close();
  }
});

test("Passkeys: no route answers a token", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await passkeysOrSkip(page);
    const user = newUser();
    await signUp(page, user);
    await passkeyAuthenticator(context, page);
    const answers: string[] = [];
    // The page navigates as soon as the sign-in answer arrives, which can make
    // its body unreadable afterwards, so each answer is read before it is passed on.
    await page.route(/\/(auth\/passkey|security\/passkeys)\//, async (route) => {
      const res = await route.fetch();
      answers.push(await res.text());
      await route.fulfill({ response: res });
    });
    await addPasskey(page, user, "Quiet passkey");
    await signOut(page);
    await page.goto("/signin");
    await passkeyButton(page).click();
    await expect(page).toHaveURL(signedInPath);
    const checks: Record<string, boolean> = {
      "the passkey routes were called": answers.length >= 4,
      "no passkey answer contains a JWT": !answers.some((b) => /eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(b)),
      "no passkey answer contains a refresh token": !answers.some((b) => /chr_[\w-]+/.test(b)),
      "no passkey answer contains an access_token field": !answers.some((b) => /access_token|refresh_token/.test(b)),
    };
    for (const [name, ok] of Object.entries(checks)) expect(ok, name).toBe(true);
  } finally {
    await context.close();
  }
});

// With PASSKEY_SIGN_IN off, every passkey route answers 404 and no page offers a passkey.
test("Passkeys switched off: the routes answer 404 and no page offers a passkey", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await page.goto("/signin");
    const present = (await passkeyButton(page).count()) > 0;
    test.skip(passkeyMode === "on", "E2E_PASSKEYS=on: the app runs with passkeys switched on");
    test.skip(present && passkeyMode === undefined, "passkeys are switched on");
    expect(present, "E2E_PASSKEYS=off but /signin offers a passkey").toBe(false);

    for (const path of ["/auth/passkey/start", "/auth/passkey/finish", "/security/passkeys/begin", "/security/passkeys/finish", "/security/passkeys/remove"]) {
      const res = await context.request.post(path, {
        headers: { "content-type": "application/json", origin: "http://localhost:3000" },
        data: JSON.stringify({}),
      });
      expect(res.status(), `${path} status`).toBe(404);
    }

    const user = newUser();
    await signUp(page, user);
    await page.goto("/security");
    await expect(page.getByRole("heading", { name: "Two-step sign-in" })).toBeVisible();
    expect(await page.getByRole("region", { name: "Passkeys" }).count(), "the Security page lists passkeys").toBe(0);
  } finally {
    await context.close();
  }
});
