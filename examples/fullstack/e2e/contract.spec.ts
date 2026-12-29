import { randomBytes } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import {
  badgeText, freshPage, grantRole, newUser, passwordStep, secondStepPath, signIn,
  signInPath, signOut, signUp, signedInPath, stack, totpCode, turnOnTotp, userWithRole,
} from "./helpers";

// The shared browser suite of the full-stack matrix. It uses only the landmarks
// of examples/fullstack/CONTRACT.md section 9 and runs against any stack:
//   E2E_SPEC=contract.spec.ts E2E_STACK=vite-go E2E_BASE_URL=http://localhost:3004 \
//   E2E_TRANSPORT=rest npx playwright test
// The stack's Chabi must have been set up by contract/run-stack.sh, which
// writes the administrator's key that grant-role.sh reads.

const status = (page: Page) => page.getByRole("status");
// Next.js adds its own empty role="alert" route announcer to every page; it is not an app message.
const alert = (page: Page) => page.locator('[role="alert"]:not(#__next-route-announcer__)');
const note = () => `note-${randomBytes(6).toString("hex")}`;

async function addNote(page: Page, text: string) {
  await page.getByLabel("New note").fill(text);
  await page.getByRole("button", { name: "Add note", exact: true }).click();
  await expect(page.getByRole("list", { name: "Notes" }).getByText(text, { exact: true })).toBeVisible();
}

// Neither the authenticator secret nor a recovery code may be kept in browser storage
// (CONTRACT.md 4.5): checked right after they are shown and after a navigation away.
async function expectNoSecretStored(page: Page, secret: string, codes: string[]) {
  const stored = await page.evaluate(() =>
    JSON.stringify([Object.entries(window.localStorage), Object.entries(window.sessionStorage)]));
  const kept = [secret, ...codes].some((v) => v.length > 0 && stored.includes(v));
  expect(kept, "no authenticator secret or recovery code in localStorage or sessionStorage").toBe(false);
}

// Script and stylesheet requests of a page that failed: a page whose assets do not load is blank.
function failedAssets(page: Page): string[] {
  const failed: string[] = [];
  const asset = (type: string) => type === "script" || type === "stylesheet";
  page.on("response", (r) => {
    if (asset(r.request().resourceType()) && r.status() >= 400) failed.push(`${r.status()} ${new URL(r.url()).pathname}`);
  });
  page.on("requestfailed", (r) => {
    if (asset(r.resourceType())) failed.push(`failed ${new URL(r.url()).pathname}`);
  });
  return failed;
}

test("the transport badge shows the transport the stack was started with", async ({ browser }) => {
  expect(badgeText, "E2E_TRANSPORT is rest, graphql or grpc").toBeTruthy();
  const { context, page } = await freshPage(browser);
  try {
    await page.goto("/");
    await expect(page.getByTestId("transport")).toHaveText(badgeText);
  } finally {
    await context.close();
  }
});

test("signed-out visitors cannot open signed-in pages", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    for (const path of ["/dashboard", "/sessions", "/security", "/reports"]) {
      await page.goto(path);
      await expect(page).toHaveURL(signInPath);
      await expect(page.getByRole("heading", { level: 1, name: "Sign in" })).toBeVisible();
    }
  } finally {
    await context.close();
  }
});

test("a new account has no role, then a role opens the notes", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    await expect(alert(page)).toHaveText("No role yet: you cannot read notes.");
    await expect(page.getByLabel("New note")).toHaveCount(0);

    await grantRole(user.email, "writer");
    await signOut(page);
    await expect(status(page)).toHaveText("You are signed out.");
    await signIn(page, user);
    await expect(page.getByRole("list", { name: "Roles" }).getByText("writer", { exact: true })).toBeVisible();
    const text = note();
    await addNote(page, text);
    await expect(alert(page), "no error is shown").toBeHidden();
  } finally {
    await context.close();
  }
});

test("note text is shown as text, never as markup", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await userWithRole(page, "writer");
    let dialogs = 0;
    page.on("dialog", (d) => { dialogs++; void d.dismiss(); });
    const text = `<img src=x onerror="alert(1)"><b>bold</b> ${randomBytes(3).toString("hex")}`;
    await addNote(page, text);
    const list = page.getByRole("list", { name: "Notes" });
    expect(await list.locator("img, b").count(), "no element came out of the note").toBe(0);
    await page.reload();
    await expect(list.getByText(text, { exact: true })).toBeVisible();
    expect(await list.locator("img, b").count(), "no element after a reload").toBe(0);
    expect(dialogs, "no script ran").toBe(0);
  } finally {
    await context.close();
  }
});

test("a reader reads notes but cannot write; only an editor sees reports and deletes any note", async ({ browser }) => {
  const writer = await freshPage(browser);
  const reader = await freshPage(browser);
  const editor = await freshPage(browser);
  try {
    await userWithRole(writer.page, "writer");
    const text = note();
    await addNote(writer.page, text);

    // Reader: sees the note, has no way to add or delete, and no reports.
    await userWithRole(reader.page, "reader");
    const readerList = reader.page.getByRole("list", { name: "Notes" });
    await expect(readerList.getByText(text, { exact: true })).toBeVisible();
    await expect(reader.page.getByLabel("New note")).toHaveCount(0);
    await expect(readerList.getByRole("button", { name: "Delete" })).toHaveCount(0);
    await reader.page.goto("/reports");
    await expect(alert(reader.page)).toHaveText("Only editors can see reports.");
    await expect(reader.page.getByRole("list", { name: "Authors" })).toHaveCount(0);

    // Editor: reports, and may delete a note somebody else wrote.
    await userWithRole(editor.page, "editor");
    await editor.page.goto("/reports");
    await expect(editor.page.getByText(/^Notes: \d+$/)).toBeVisible();
    await expect(editor.page.getByRole("list", { name: "Authors" }).getByRole("listitem").first()).toBeVisible();
    await editor.page.getByRole("link", { name: "Dashboard", exact: true }).click();
    await expect(editor.page).toHaveURL(signedInPath);
    const item = editor.page.getByRole("list", { name: "Notes" }).getByRole("listitem").filter({ hasText: text });
    await item.getByRole("button", { name: "Delete" }).click();
    await expect(editor.page.getByText(text, { exact: true })).toHaveCount(0);

    // A writer who is not the author gets no Delete button on someone else's note.
    const other = await freshPage(browser);
    try {
      await userWithRole(other.page, "writer");
      const text2 = note();
      await addNote(writer.page, text2);
      await other.page.reload();
      const row = other.page.getByRole("list", { name: "Notes" }).getByRole("listitem").filter({ hasText: text2 });
      await expect(row).toBeVisible();
      await expect(row.getByRole("button", { name: "Delete" })).toHaveCount(0);
    } finally {
      await other.context.close();
    }
  } finally {
    await writer.context.close();
    await reader.context.close();
    await editor.context.close();
  }
});

test("two-step sign-in: turn it on, then sign in with a code", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    await page.goto("/security");
    await expect(page.getByText("Two-step sign-in is off", { exact: true })).toBeVisible();
    const { secret, codes } = await turnOnTotp(page, user);
    expect(codes.every((c) => c.length > 0), "recovery codes are not empty").toBe(true);
    await expectNoSecretStored(page, secret, codes);
    await expect(status(page)).toContainText("Two-step sign-in is on. Save these recovery codes now");
    await expect(page.getByText("Two-step sign-in is on", { exact: true })).toBeVisible();
    await expect(page.getByText("Recovery codes left: 10")).toBeVisible();
    await page.getByRole("link", { name: "Dashboard", exact: true }).click();
    await expect(page).toHaveURL(signedInPath);
    await expectNoSecretStored(page, secret, codes);

    await signOut(page);
    await passwordStep(page, user);
    await expect(page.getByRole("heading", { level: 1, name: "Two-step sign-in" })).toBeVisible();
    // A wrong code is refused and keeps the user on the second step.
    await page.getByLabel("Code", { exact: true }).fill("000000");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(alert(page)).toHaveText("That code did not work. Try another one.");
    await expect(page).toHaveURL(secondStepPath);
    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);

    // The code of the next 30-second step is not the one used to confirm.
    await passwordStep(page, user);
    await page.getByLabel("Code", { exact: true }).fill(totpCode(secret, Date.now() + 30_000));
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(signedInPath);
    await signOut(page);

    // A recovery code works once.
    await passwordStep(page, user);
    await page.getByLabel("Code", { exact: true }).fill(codes[0]);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(signedInPath);
    await page.goto("/security");
    await expect(page.getByText("Recovery codes left: 9")).toBeVisible();
  } finally {
    await context.close();
  }
});

test("a reload two levels deep (the second sign-in step) keeps the page working", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(page, user);
    const { secret } = await turnOnTotp(page, user);
    await signOut(page);
    await passwordStep(page, user);
    const failed = failedAssets(page);
    await page.reload();
    await expect(page.getByRole("heading", { level: 1, name: "Two-step sign-in" })).toBeVisible();
    await page.getByLabel("Code", { exact: true }).fill(totpCode(secret, Date.now() + 30_000));
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page).toHaveURL(signedInPath);
    await page.goto("/no/such-page");
    await page.waitForLoadState("networkidle");
    expect(failed, "every script and stylesheet loaded").toEqual([]);
  } finally {
    await context.close();
  }
});

// go-htmx promises that every page works with JavaScript off (CONTRACT.md 9.5). A plain form post
// must carry the page's Origin, so no step may be refused with 403.
if (stack === "go-htmx") {
  test("go-htmx with JavaScript off: notes, two-step sign-in and sign-out", async ({ browser }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    const page = await context.newPage();
    const refused: string[] = [];
    page.on("response", (r) => { if (r.status() === 403) refused.push(new URL(r.url()).pathname); });
    try {
      const user = await userWithRole(page, "writer");
      const text = note();
      await addNote(page, text);
      const item = page.getByRole("list", { name: "Notes" }).getByRole("listitem").filter({ hasText: text });
      await item.getByRole("button", { name: "Delete" }).click();
      await expect(page.getByText(text, { exact: true })).toHaveCount(0);

      const { secret, codes } = await turnOnTotp(page, user);
      expect(codes.length).toBe(10);
      await page.goto("/security");
      await expect(page.getByText("Two-step sign-in is on", { exact: true })).toBeVisible();

      await signOut(page);
      await expect(status(page)).toHaveText("You are signed out.");
      await passwordStep(page, user);
      await expect(page.getByRole("heading", { level: 1, name: "Two-step sign-in" })).toBeVisible();
      await page.getByLabel("Code", { exact: true }).fill(totpCode(secret, Date.now() + 30_000));
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page).toHaveURL(signedInPath);
      await expect(page.getByText(user.email, { exact: true }).first()).toBeVisible();
      expect(refused, "no request was refused with 403").toEqual([]);
    } finally {
      await context.close();
    }
  });
}

test("the sessions page marks this browser and can end another", async ({ browser }) => {
  const first = await freshPage(browser);
  const second = await freshPage(browser);
  try {
    const user = newUser();
    await signUp(first.page, user);
    await signIn(second.page, user);

    await first.page.goto("/sessions");
    const items = first.page.getByRole("list", { name: "Sessions" }).getByRole("listitem");
    await expect(items).toHaveCount(2);
    const current = items.filter({ hasText: "This browser" });
    await expect(current).toHaveCount(1);
    await expect(current.getByRole("button")).toHaveCount(0);
    const others = items.filter({ hasNotText: "This browser" });
    await others.getByRole("button", { name: "End session", exact: true }).click();
    await expect(status(first.page)).toHaveText("Session ended.");
    await expect(items).toHaveCount(1);
    await expect(items.first()).toContainText("This browser");
  } finally {
    await first.context.close();
    await second.context.close();
  }
});

test("sign out ends the session", async ({ browser }) => {
  const { context, page } = await freshPage(browser);
  try {
    await signUp(page, newUser());
    await signOut(page);
    await expect(status(page)).toHaveText("You are signed out.");
    await page.goto("/dashboard");
    await expect(page).toHaveURL(signInPath);
    await page.goBack();
    await page.reload();
    await expect(page).toHaveURL(signInPath);
  } finally {
    await context.close();
  }
});

test("page JavaScript and HTML hold no token, secret or session", async ({ browser }) => {
  expect(stack, "E2E_STACK names the stack (the session cookie is chabi-<stack>)").not.toBe("");
  const { context, page } = await freshPage(browser);
  try {
    await userWithRole(page, "writer"); // a page with notes is the fullest one
    await addNote(page, note());

    const cookies = await context.cookies();
    const session = cookies.find((c) => c.name === `chabi-${stack}`);
    const value = session?.value ?? "";
    const exposed = await page.evaluate(() => ({
      cookie: document.cookie,
      local: JSON.stringify(Object.entries(window.localStorage)),
      localCount: window.localStorage.length,
      sessionCount: window.sessionStorage.length,
      session: JSON.stringify(Object.entries(window.sessionStorage)),
    }));
    // htmx 2.0.11 keeps the current path in sessionStorage (no user data); go-htmx may hold exactly
    // that one key, and only with a plain path (CONTRACT.md 4.5). Nothing else, on any stack.
    const sessionEntries = JSON.parse(exposed.session) as [string, string][];
    const htmxPathOnly =
      stack === "go-htmx" &&
      sessionEntries.length === 1 &&
      sessionEntries[0][0] === "htmx-current-path-for-history" &&
      /^\/[A-Za-z0-9/_-]*$/.test(sessionEntries[0][1]);
    const html = await page.content();
    const leaks = (text: string) =>
      value.length > 0 && (text.includes(value) || text.includes(encodeURIComponent(value)));
    const token = (text: string) => /eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(text) || /chr_[\w-]+/.test(text);

    const checks: Record<string, boolean> = {
      "the session cookie exists": session !== undefined,
      "the session cookie is not empty": value.length > 0,
      "the session cookie is httpOnly": session?.httpOnly === true,
      "the session cookie is SameSite=Lax": session?.sameSite === "Lax",
      "document.cookie has no session cookie": !exposed.cookie.includes(`chabi-${stack}`),
      "document.cookie has no token": !token(exposed.cookie),
      "localStorage is empty": exposed.localCount === 0,
      "sessionStorage is empty (go-htmx: only the htmx current path)": exposed.sessionCount === 0 || htmxPathOnly,
      "localStorage has no token or cookie value": !token(exposed.local) && !leaks(exposed.local),
      "sessionStorage has no token or cookie value": !token(exposed.session) && !leaks(exposed.session),
      "the page HTML has no cookie value": !leaks(html),
      "the page HTML has no token": !token(html),
    };
    for (const [name, ok] of Object.entries(checks)) {
      expect(ok, name).toBe(true);
    }
  } finally {
    await context.close();
  }
});
