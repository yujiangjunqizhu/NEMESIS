import { expect, test } from "@playwright/test";

// End-to-end smoke against a real backend. Run with:
//   NEMESIS_E2E_BASE_URL=http://127.0.0.1:8787 npm run e2e
// The backend must already be running; scripts/e2e.sh and the CI e2e job do that.
const BASE = process.env.NEMESIS_E2E_BASE_URL ?? "http://127.0.0.1:8787";
const PASSWORD = process.env.NEMESIS_E2E_PASSWORD ?? "e2e-password-123";

test.describe.serial("nemesis smoke", () => {
  let token = "";

  test("health is public", async ({ request }) => {
    const res = await request.get(`${BASE}/api/health`);
    expect(res.ok()).toBeTruthy();
    expect(await res.json()).toMatchObject({ ok: true, service: "nemesis" });
  });

  test("setup/login and authenticated API", async ({ request }) => {
    // A fresh database has no admin password. If this instance was already
    // initialized, log in instead — the suite stays idempotent across reruns.
    let res = await request.post(`${BASE}/api/auth/init`, { data: { password: PASSWORD } });
    if (res.status() === 403) {
      res = await request.post(`${BASE}/api/auth/login`, {
        data: { username: "NEMESIS", password: PASSWORD },
      });
    }
    expect(res.ok()).toBeTruthy();
    token = (await res.json()).token as string;
    expect(token).toBeTruthy();

    const authed = await request.get(`${BASE}/api/tasks`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(authed.status()).toBe(200);

    const anonymous = await request.get(`${BASE}/api/tasks`);
    expect(anonymous.status()).toBe(401);
  });

  test("dashboard renders for a logged-in user", async ({ page, context }) => {
    expect(token, "auth test must run first").toBeTruthy();
    // The page reads the token from localStorage; the Next middleware reads the
    // cookie. Both are set, as the login page does.
    await context.addCookies([{ name: "nemesis_token", value: token, url: BASE }]);
    await page.addInitScript((t) => window.localStorage.setItem("nemesis_token", t), token);
    await page.goto("/dashboard/");
    await expect(page.getByRole("heading", { name: "总览" })).toBeVisible();
  });

  test("english UI renders when the stored language is en", async ({ page, context }) => {
    expect(token, "auth test must run first").toBeTruthy();
    await context.addCookies([{ name: "nemesis_token", value: token, url: BASE }]);
    await page.addInitScript((t) => {
      window.localStorage.setItem("nemesis_token", t);
      window.localStorage.setItem("nemesis_lang", "en");
    }, token);
    await page.goto("/dashboard/");
    await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  });

  test("openapi document covers the route table", async ({ request }) => {
    const res = await request.get(`${BASE}/api/openapi.json`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(res.ok()).toBeTruthy();
    const spec = await res.json();
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.paths["/api/tasks"]).toBeTruthy();
    expect(spec.paths["/api/openapi.json"]).toBeTruthy();
  });

  test("security headers are present", async ({ request }) => {
    const res = await request.get(`${BASE}/api/health`);
    expect(res.headers()["x-content-type-options"]).toBe("nosniff");
    expect(res.headers()["x-frame-options"]).toBe("DENY");
  });
});
