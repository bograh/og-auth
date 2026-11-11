import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";

import { stateFile } from "./global-setup";

// GAP-005: passkeys in a real browser. Chromium's virtual authenticator
// (CDP WebAuthn domain) plays a platform authenticator with user
// verification, so navigator.credentials runs for real against the
// example app and the Og-Auth server.
const state = JSON.parse(readFileSync(stateFile, "utf8")) as { base: string; web: string; exampleApi: string; apiKey: string };

test("register a passkey in the account page, sign out, and sign back in with it", async ({ page, request }) => {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  const email = `passkey-${Date.now()}@example.com`;
  const created = await request.post(`${state.base}/v1/admin/users`, {
    headers: { Authorization: `Bearer ${state.apiKey}` },
    data: { email, password: "customer-passphrase-1", email_verified: true, display_name: "Abena" },
  });
  expect(created.status()).toBe(201);

  // Sign in with the password, then add a passkey from the account page.
  await page.goto(state.web);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("customer-passphrase-1");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Your orders" })).toBeVisible();

  await page.getByRole("button", { name: "Account menu for Abena" }).click();
  await page.getByRole("menuitem", { name: "Manage account" }).click();
  await page.getByRole("tab", { name: "Security" }).click();
  await page.getByRole("button", { name: "Add a passkey" }).click();
  // The first second factor comes with recovery codes.
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  await page.getByRole("button", { name: "Done" }).click();

  const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(credentials).toHaveLength(1);
  expect(credentials[0]?.isResidentCredential).toBe(true);
  expect(credentials[0]?.rpId).toBe("localhost");

  // Sign out, and back in with the passkey alone: no email, no password.
  await page.getByRole("button", { name: "Account menu for Abena" }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  let token = "";
  page.on("request", (req) => {
    if (req.url().startsWith(state.exampleApi + "/api/")) token = (req.headers()["authorization"] ?? "").replace("Bearer ", "");
  });
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await expect(page.getByRole("heading", { name: "Your orders" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Account menu for Abena" })).toBeVisible();

  // A user-verified passkey is two factors in one: the MFA-only route works.
  expect(token).toMatch(/^ey/);
  expect((await request.post(`${state.exampleApi}/api/payouts`, { headers: { Authorization: `Bearer ${token}` } })).status()).toBe(200);

  // The authenticator counted the assertion (clone detection relies on it).
  const after = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
  expect(after.credentials[0]?.signCount ?? 0).toBeGreaterThan(0);
});
