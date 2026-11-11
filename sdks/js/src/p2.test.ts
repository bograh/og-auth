// @vitest-environment jsdom
import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { createOgAuth, type OgAuthClient } from "./index";
import { FakeOgAuth } from "./testing";
import { creationOptions, credentialJSON, requestOptions } from "./webauthn";

let server: FakeOgAuth;
const clients: OgAuthClient[] = [];
const make = (extra: Record<string, unknown> = {}) => {
  const c = createOgAuth({ issuer: server.issuer, appId: server.appId, fetch: server.fetch, ...extra });
  clients.push(c);
  return c;
};

beforeEach(() => {
  server = new FakeOgAuth();
  window.history.replaceState(null, "", "/");
  document.cookie = "og_session=; Max-Age=0; Path=/";
});
afterEach(() => {
  for (const c of clients.splice(0)) c.stop();
  vi.unstubAllGlobals();
});

test("a magic link in the URL signs the user in and is removed from the address bar", async () => {
  window.history.replaceState(null, "", "/welcome?og_action=magic_link&og_token=magic-token");
  const c = make();
  expect(await c.start()).toEqual({ type: "signed_in" });
  expect(c.getState().status).toBe("signedIn");
  expect(window.location.search).toBe("");
  expect(server.last("/v1/signin/magic-link/verify").body).toEqual({ app_id: server.appId, token: "magic-token" });
});

test("a magic link for an MFA account hands over the challenge", async () => {
  server.mfaCode = "123456";
  window.history.replaceState(null, "", "/?og_action=magic_link&og_token=magic-token");
  expect(await make().start()).toEqual({ type: "mfa", mfaToken: "mfa-token-1" });
});

test("invitation and linking links become pending actions", async () => {
  window.history.replaceState(null, "", "/?og_action=accept_invitation&og_token=inv-1");
  expect(await make().start()).toEqual({ type: "accept_invitation", token: "inv-1" });
  window.history.replaceState(null, "", "/?og_action=identity_linked");
  expect(await make().start()).toEqual({ type: "identity_linked" });
  window.history.replaceState(null, "", "/?og_action=authorize&og_token=req-1");
  expect(await make().start()).toEqual({ type: "authorize", requestId: "req-1" });
  expect(window.location.search).toBe(""); // the request ID does not linger in the address bar
});

test("sessionCookie mirrors only the access token, and clears on sign-out", async () => {
  const c = make({ sessionCookie: "og_session" });
  await c.start();
  await c.signIn({ email: server.user.email, password: server.password });
  const token = await c.getToken();
  expect(document.cookie).toContain(`og_session=${token}`);
  expect(document.cookie).not.toContain("rt_");
  await c.signOut();
  expect(document.cookie).not.toContain("og_session=ey");
  // Off by default.
  const plain = make();
  await plain.start();
  await plain.signIn({ email: server.user.email, password: server.password });
  expect(document.cookie).not.toContain("og_session=ey");
});

test("switching organizations swaps in a token for that organization", async () => {
  const c = make();
  await c.start();
  await c.signIn({ email: server.user.email, password: server.password });
  await c.switchOrganization("org-1");
  expect(c.getState().claims?.org_id).toBe("org-1");
  await c.switchOrganization(null);
  expect(c.getState().claims?.org_id).toBeUndefined();
});

test("WebAuthn options are decoded for the browser and the result re-encoded", () => {
  const create = creationOptions({ challenge: "AAEC", user: { id: "AQID", name: "dana" }, rp: { id: "auth.test" }, excludeCredentials: [{ id: "BAUG", type: "public-key" }] });
  expect(new Uint8Array(create.challenge as ArrayBuffer)).toEqual(new Uint8Array([0, 1, 2]));
  expect(new Uint8Array(create.user.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
  expect(new Uint8Array(create.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]));
  const get = requestOptions({ challenge: "AAEC", allowCredentials: [{ id: "AQID", type: "public-key" }] });
  expect(new Uint8Array(get.allowCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
});

test("signInWithPasskey runs the browser ceremony and signs in", async () => {
  const bytes = (...b: number[]) => new Uint8Array(b).buffer;
  const fakeCredential = {
    id: "AQID",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    authenticatorAttachment: "platform",
    response: { clientDataJSON: bytes(9), authenticatorData: bytes(7), signature: bytes(4, 5, 6), userHandle: bytes(8) },
    getClientExtensionResults: () => ({}),
  };
  const get = vi.fn().mockResolvedValue(fakeCredential);
  vi.stubGlobal("navigator", { ...navigator, credentials: { get } });
  const c = make();
  await c.start();
  const res = await c.signInWithPasskey();
  expect(res.status).toBe("signedIn");
  expect(new Uint8Array(get.mock.calls[0]?.[0].publicKey.challenge)).toEqual(new Uint8Array([0, 1, 2]));
  expect(credentialJSON(fakeCredential as unknown as PublicKeyCredential)).toMatchObject({ rawId: "AQID", response: { signature: "BAUG" } });

  get.mockResolvedValueOnce(null);
  await expect(c.signInWithPasskey()).rejects.toMatchObject({ code: "passkey_cancelled" });
});

test("sign-in codes: request, then verify", async () => {
  const c = make();
  await c.start();
  expect(await c.requestSignInCode({ email: "dana@example.com" })).toBe("code-token-1");
  expect(server.codeSentTo).toBe("dana@example.com");
  await expect(c.verifySignInCode("code-token-1", "000000")).rejects.toMatchObject({ code: "invalid_code" });
  const res = await c.verifySignInCode("code-token-1", "246810");
  expect(res.status).toBe("signedIn");
  expect(c.getState().status).toBe("signedIn");
});

test("an MFA policy makes the user enroll before signing in", async () => {
  server.mfaPolicy = true;
  const c = make();
  await c.start();
  const res = await c.signIn({ email: server.user.email, password: server.password });
  expect(res).toEqual({ status: "mfaEnrollmentRequired", mfaToken: "enroll-token-1" });
  expect(c.getState().status).toBe("signedOut");

  const enrollment = await c.beginMfaEnrollment("enroll-token-1", "Phone");
  expect(server.last("/v1/mfa/enrollment/totp").body).toEqual({ mfa_token: "enroll-token-1", name: "Phone" });
  await expect(c.completeMfaEnrollment("enroll-token-1", enrollment.factor_id, "000000")).rejects.toMatchObject({ code: "invalid_mfa_code" });
  const done = await c.completeMfaEnrollment("enroll-token-1", enrollment.factor_id, "135790");
  expect(done.recoveryCodes).toHaveLength(2);
  // Not signed in until the codes have been shown.
  expect(c.getState().status).toBe("signedOut");
  expect((await done.finish()).mfa_enabled).toBe(true);
  expect(c.getState().status).toBe("signedIn");
});

test("a social sign-in that needs enrollment hands over the token", async () => {
  window.history.replaceState(null, "", "/?og_action=mfa_enroll&og_token=enroll-token-1");
  expect(await make().start()).toEqual({ type: "mfa_enroll", mfaToken: "enroll-token-1" });
});
