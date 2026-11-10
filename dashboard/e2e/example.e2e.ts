import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

import { stateFile } from "./global-setup";

// PRD Phase 1 exit criterion: an example Go + React app integrates end to
// end, and revocation propagates to the Go API in under 5 s in strict mode.
const state = JSON.parse(readFileSync(stateFile, "utf8")) as { base: string; web: string; exampleApi: string; apiKey: string };

test("a user signs in to the React app, the Go API serves them, and revocation reaches the API within 5 s", async ({ page, request }) => {
  // A verified customer account, created the way a backend would.
  const email = `customer-${Date.now()}@example.com`;
  const created = await request.post(`${state.base}/v1/admin/users`, {
    headers: { Authorization: `Bearer ${state.apiKey}` },
    data: { email, password: "customer-passphrase-1", email_verified: true, display_name: "Esi" },
  });
  expect(created.status()).toBe(201);
  const userId = ((await created.json()) as { id: string }).id;

  // Capture the access token the React app sends to the Go API.
  let token = "";
  page.on("request", (req) => {
    if (req.url().startsWith(state.exampleApi + "/api/")) token = (req.headers()["authorization"] ?? "").replace("Bearer ", "");
  });

  await page.goto(state.web);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("customer-passphrase-1");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();

  // The Go API verified the token locally and answered with this user's data.
  await expect(page.getByRole("heading", { name: "Your orders" })).toBeVisible();
  await expect(page.getByText("Kente notebook — GH₵ 85.00")).toBeVisible();
  await expect(page.getByRole("button", { name: "Account menu for Esi" })).toBeVisible();
  expect(token).toMatch(/^ey/);

  const callApi = () => request.get(`${state.exampleApi}/api/orders`, { headers: { Authorization: `Bearer ${token}` } });
  expect((await callApi()).status()).toBe(200);
  // MFA-only routes refuse a password-only session.
  expect((await request.post(`${state.exampleApi}/api/payouts`, { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(403);

  // A security engineer revokes every session of the account.
  const started = Date.now();
  const revoked = await request.delete(`${state.base}/v1/admin/users/${userId}/sessions`, { headers: { Authorization: `Bearer ${state.apiKey}` } });
  expect(revoked.status()).toBe(204);
  await expect.poll(async () => (await callApi()).status(), { timeout: 5_000, intervals: [50] }).toBe(401);
  const elapsed = Date.now() - started;
  test.info().annotations.push({ type: "revocation propagation", description: `${elapsed} ms` });
  expect(elapsed).toBeLessThan(5_000);

  // The browser session is over too: a reload lands on the sign-in form.
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});
