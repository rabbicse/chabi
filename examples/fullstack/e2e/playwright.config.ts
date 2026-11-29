import { defineConfig, devices } from "@playwright/test";

// Playwright can save a snapshot of the page, with the values of its form
// fields, next to a failed test (error-context.md). The tests type passwords,
// so that snapshot is switched off. Workers load this file too, so they see it.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = "1";

// The app under test is started by the caller (see the README and CI), not here.
export default defineConfig({
  testDir: ".",
  testMatch: "*.spec.ts",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: true,
  timeout: 90_000,
  expect: { timeout: 15_000 },
  globalTimeout: 300_000,
  reporter: "line",
  use: {
    baseURL: "http://localhost:3000",
    actionTimeout: 15_000,
    navigationTimeout: 30_000,
    trace: "off",
    video: "off",
    screenshot: "off",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
