import { defineConfig } from "@playwright/test";

const baseURL = process.env.NEMESIS_E2E_BASE_URL ?? "http://127.0.0.1:8787";

// The smoke suite drives a real backend (embedded static frontend + PostgreSQL).
// It is deliberately serial: the auth setup runs once and later tests reuse the
// token, so parallel workers would race on the first-run password initialization.
export default defineConfig({
  testDir: "./e2e",
  timeout: 30_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
