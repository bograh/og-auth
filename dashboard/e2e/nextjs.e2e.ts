import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

import { stateFile } from "./global-setup";

// GAP-019: @og-auth/nextjs in a real Next.js app (examples/nextjs), built
// and served by `next start`, not mocks of next/headers.
const state = JSON.parse(readFileSync(stateFile, "utf8")) as { base: string; apiKey: string; nextWeb: string };

test("Next.js: the proxy redirects, a server component reads the session, and withAuth refuses cross-site posts", async ({ page, request }) => {
  const email = `next-${Date.now()}@example.com`;
  const created = await request.post(`${state.base}/v1/admin/users`, {
    headers: { Authorization: `Bearer ${state.apiKey}` },
    data: { email, password: "customer-passphrase-1", email_verified: true },
  });
  expect(created.status()).toBe(201);
  const userId = ((await created.json()) as { id: string }).id;

  // Public page, then a protected one: the proxy sends us to sign in.
  await page.goto(state.nextWeb);
  await expect(page.getByRole("heading", { name: "Acme Notes" })).toBeVisible();
  await page.getByRole("link", { name: "account" }).click();
  await expect(page).toHaveURL(`${state.nextWeb}/sign-in?redirect_url=%2Faccount`);
  // Signed out, the route handler answers 401 rather than redirecting.
  expect((await page.request.post(`${state.nextWeb}/api/notes`, { data: { text: "x" } })).status()).toBe(401);

  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("customer-passphrase-1");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();

  // Back where we were going; the server component rendered our identity
  // from the session cookie.
  await expect(page).toHaveURL(`${state.nextWeb}/account`);
  await expect(page.getByTestId("user-id")).toHaveText(userId);
  await page.reload(); // a fresh server render, nothing from the client
  await expect(page.getByTestId("user-id")).toHaveText(userId);

  // A same-origin post through withAuth works…
  await page.getByLabel("Note").fill("Buy kente");
  await page.getByRole("button", { name: "Save note" }).click();
  await expect(page.getByRole("status")).toHaveText(`Saved for ${userId}`);

  // …and the same cookie-authenticated post from another site is refused.
  const forged = await page.request.post(`${state.nextWeb}/api/notes`, { data: { text: "x" }, headers: { Origin: "https://evil.example" } });
  expect(forged.status()).toBe(403);
  expect(((await forged.json()) as { code: string }).code).toBe("csrf_failed");
});
