import { expect, test, type Page } from "@playwright/test";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";

import { operator, stateFile } from "./global-setup";

const { base } = JSON.parse(readFileSync(stateFile, "utf8")) as { base: string };

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s), as an authenticator app computes it. */
function totp(secretBase32: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secretBase32.replace(/=+$/, "")) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1]! & 0xf;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, "0");
}

/** Collects console errors and Content-Security-Policy violations. */
function watchForProblems(page: Page): string[] {
  const problems: string[] = [];
  page.on("console", (msg) => {
    if (msg.type() === "error") problems.push(msg.text());
  });
  page.on("pageerror", (err) => problems.push(String(err)));
  return problems;
}

test("an operator signs in, sets up two-step verification and manages users", async ({ page, context }) => {
  const problems = watchForProblems(page);
  await page.goto(`${base}/dashboard/`);

  // --- sign in ---
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Email").fill(operator.email);
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("Email or password is incorrect.");
  await page.getByLabel("Password").fill(operator.password);
  await page.getByRole("button", { name: "Sign in" }).click();

  // --- forced MFA setup (SEC-15) ---
  await expect(page.getByRole("heading", { name: "Set up two-step verification" })).toBeVisible();
  await page.getByRole("button", { name: "Set up authenticator" }).click();
  await expect(page.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible();
  const secret = (await page.locator("code").first().textContent())!.trim();
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await page.getByLabel("6-digit code from the app").fill(totp(secret));
  await page.getByRole("button", { name: "Turn on two-step verification" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  await expect(page.getByRole("listitem")).toHaveCount(10);
  await page.getByRole("button", { name: "I’ve saved them" }).click();

  // --- the dashboard proper ---
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: operator.email })).toBeVisible();

  // The refresh token is in an HttpOnly cookie the page's scripts cannot read.
  const cookies = await context.cookies(base);
  const refresh = cookies.find((c) => c.name === "og_rt");
  expect(refresh).toMatchObject({ httpOnly: true, sameSite: "Lax", path: "/" });
  expect(await page.evaluate(() => document.cookie)).not.toContain("og_rt");
  expect(await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }))).toBe("{}");

  // --- create a user ---
  await page.getByRole("button", { name: "New user" }).click();
  const dialog = page.getByRole("dialog", { name: "New user" });
  await dialog.getByLabel("Email", { exact: true }).fill("ama@example.com");
  await dialog.getByLabel("Name (optional)").fill("Ama Mensah");
  await dialog.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("heading", { name: "ama@example.com" })).toBeVisible();
  await expect(page.getByText("Not signed in on any device.")).toBeVisible();

  // Disable, with a confirmation that names the consequence.
  await page.getByRole("button", { name: "Disable account" }).click();
  const confirm = page.getByRole("dialog", { name: "Disable ama@example.com?" });
  await expect(confirm).toContainText("signed out everywhere");
  await confirm.getByRole("button", { name: "Disable account" }).click();
  await expect(page.getByText("Disabled", { exact: true })).toBeVisible();

  // --- API keys: the secret is shown exactly once ---
  await page.getByRole("link", { name: "API keys" }).click();
  await page.getByRole("button", { name: "New API key" }).click();
  const keyDialog = page.getByRole("dialog", { name: "New API key" });
  await keyDialog.getByLabel("Name").fill("orders-api");
  await keyDialog.getByRole("button", { name: "Create key" }).click();
  const shown = page.getByRole("dialog", { name: "Copy your API key" });
  const key = (await shown.locator("code").textContent())!.trim();
  expect(key).toMatch(/^ogk_[0-9a-f]{12}_/);
  await shown.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("cell", { name: "orders-api" })).toBeVisible();
  await expect(page.getByText(key)).toHaveCount(0);

  // The key works against the Admin API.
  const res = await page.request.get(`${base}/v1/revocations`, { headers: { Authorization: `Bearer ${key}` } });
  expect(res.status()).toBe(200);

  // --- other pages render ---
  await page.getByRole("link", { name: "Apps" }).click();
  await expect(page.getByRole("heading", { name: "Og-Auth Dashboard" })).toBeVisible();
  await page.getByRole("link", { name: "Social sign-in" }).click();
  await expect(page.getByText(`${base}/v1/oauth/google/callback`)).toBeVisible();
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("cell", { name: "api_key.created" })).toBeVisible();

  // --- a reload restores the session from the cookie (CSRF-protected refresh) ---
  await page.reload();
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Sign in" })).toHaveCount(0);

  // --- sign out ---
  await page.getByRole("button", { name: /Account menu/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  // Two failed requests are part of the story: the 401 for the wrong
  // password and the 403 "set up two-step verification first" probe.
  // Anything else, a CSP violation or a script error, fails the test.
  const unexpected = problems.filter((p) => !/Failed to load resource: .*status of (401|403)/.test(p));
  expect(unexpected, "console errors or CSP violations").toEqual([]);
});

test("the dashboard is served with a strict content security policy", async ({ request }) => {
  const res = await request.get(`${base}/dashboard/`);
  const csp = res.headers()["content-security-policy"] ?? "";
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(res.headers()["x-content-type-options"]).toBe("nosniff");
  expect(res.headers()["x-frame-options"]).toBe("DENY");
});
