import { expect, test } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

import { stateFile } from "./global-setup";

// GAP-007: a non-React app signs people in with Og-Auth's hosted pages,
// using nothing but standard OpenID Connect (code flow with PKCE).
const state = JSON.parse(readFileSync(stateFile, "utf8")) as { base: string; apiKey: string };
const admin = { Authorization: `Bearer ${state.apiKey}` };
const callback = "http://localhost:1/callback"; // never reached: the test intercepts it

test("a relying party signs a user in through the hosted pages", async ({ page, request }) => {
  const settings = await request.put(`${state.base}/v1/admin/oidc`, { headers: admin, data: { hosted: true } });
  expect(settings.status()).toBe(200);
  expect(((await settings.json()) as { hosted: boolean }).hosted).toBe(true);
  const rp = await request.post(`${state.base}/v1/admin/apps`, {
    headers: admin,
    data: { name: "Acme Forum", type: "oidc", redirect_uris: [callback] },
  });
  expect(rp.status()).toBe(201);
  const clientId = ((await rp.json()) as { id: string }).id;

  const email = `hosted-${Date.now()}@example.com`;
  expect(
    (await request.post(`${state.base}/v1/admin/users`, { headers: admin, data: { email, password: "customer-passphrase-1", email_verified: true } })).status(),
  ).toBe(201);

  // The relying party's side of the flow, as any OIDC library would do it.
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const q = new URLSearchParams({
    client_id: clientId, redirect_uri: callback, response_type: "code", scope: "openid email profile",
    state: "st-1", nonce: "n-1", code_challenge: challenge, code_challenge_method: "S256",
  });
  let returned: URL | null = null;
  await page.route(`${callback}**`, async (route) => {
    returned = new URL(route.request().url());
    await route.fulfill({ status: 200, contentType: "text/plain", body: "back at the app" });
  });

  await page.goto(`${state.base}/oauth2/authorize?${q.toString()}`);
  await expect(page).toHaveURL(/\/hosted\/\?app=/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("customer-passphrase-1");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Acme Forum wants to sign you in" })).toBeVisible();
  await page.getByRole("button", { name: "Allow" }).click();
  await expect(page.getByText("back at the app")).toBeVisible();

  const back = returned as URL | null;
  expect(back?.searchParams.get("state")).toBe("st-1");
  expect(back?.searchParams.get("iss")).toBe(state.base);
  const code = back?.searchParams.get("code") ?? "";
  expect(code).not.toBe("");

  const token = await request.post(`${state.base}/oauth2/token`, {
    form: { grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: verifier, client_id: clientId },
  });
  expect(token.status()).toBe(200);
  const body = (await token.json()) as { id_token: string; access_token: string };
  const claims = JSON.parse(Buffer.from(body.id_token.split(".")[1] ?? "", "base64url").toString()) as Record<string, unknown>;
  expect(claims["email"]).toBe(email);
  expect(claims["aud"]).toBe(clientId);
  expect(claims["nonce"]).toBe("n-1");
});
