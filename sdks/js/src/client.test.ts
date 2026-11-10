// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { createOgAuth, decodeClaims, OgAuthError, type AuthState, type OgAuthClient } from "./index";
import { FakeOgAuth } from "./testing";

let server: FakeOgAuth;
const clients: OgAuthClient[] = [];

function newClient(): OgAuthClient {
  const c = createOgAuth({ issuer: server.issuer + "/", appId: server.appId, fetch: server.fetch });
  clients.push(c);
  return c;
}

async function signedIn(): Promise<OgAuthClient> {
  const c = newClient();
  await c.start();
  await c.signIn({ email: server.user.email, password: server.password });
  return c;
}

beforeEach(() => {
  server = new FakeOgAuth();
  window.history.replaceState(null, "", "/app");
});

afterEach(() => {
  for (const c of clients.splice(0)) c.stop();
  vi.useRealTimers();
});

describe("session lifecycle", () => {
  test("starts signed out when there is no session", async () => {
    const c = newClient();
    expect(c.getState().status).toBe("loading");
    expect(await c.start()).toBeNull();
    expect(c.getState()).toEqual({ status: "signedOut", user: null, claims: null });
    expect(await c.getToken()).toBeNull();
  });

  test("restores an existing session from the refresh cookie on load", async () => {
    server.cookie = true;
    const c = newClient();
    await c.start();
    expect(c.getState().status).toBe("signedIn");
    expect(c.getState().user?.email).toBe("dana@example.com");
    // The cookie-authenticated refresh carries the CSRF token and cookies.
    const refresh = server.last("/v1/token/refresh");
    expect(refresh.headers.get("X-CSRF-Token")).toBe("csrf-token-1");
    expect(refresh.credentials).toBe("include");
  });

  test("sign-in loads the user and notifies subscribers", async () => {
    const c = newClient();
    await c.start();
    const seen: AuthState["status"][] = [];
    const unsubscribe = c.subscribe((s) => seen.push(s.status));

    const result = await c.signIn({ email: server.user.email, password: server.password });
    expect(result).toMatchObject({ status: "signedIn", user: { id: "user-1" } });
    expect(seen).toEqual(["signedIn"]);
    expect(c.getState().claims?.sid).toBe("sess-1");
    expect(server.last("/v1/signin/password").body).toEqual({ app_id: server.appId, email: server.user.email, password: server.password });

    unsubscribe();
    await c.signOut();
    expect(seen).toEqual(["signedIn"]); // no notifications after unsubscribe
  });

  test("tokens are never written to storage the page's scripts can read later", async () => {
    const c = await signedIn();
    const token = await c.getToken();
    expect(token).toBeTruthy();
    const stores = JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }) + document.cookie;
    expect(stores).not.toContain(token as string);
    expect(stores).not.toContain("sig");
  });

  test("wrong credentials surface the server's message and leave the user signed out", async () => {
    const c = newClient();
    await c.start();
    const err = await c.signIn({ email: server.user.email, password: "nope" }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OgAuthError);
    expect(err).toMatchObject({ status: 401, code: "invalid_credentials", message: "Email or password is incorrect." });
    expect(c.getState().status).toBe("signedOut");
  });

  test("MFA: sign-in pauses for a code, then completes", async () => {
    server.mfaCode = "123456";
    const c = newClient();
    await c.start();
    const result = await c.signIn({ email: server.user.email, password: server.password });
    expect(result).toEqual({ status: "mfaRequired", mfaToken: "mfa-token-1", factors: ["totp", "recovery_codes"] });
    expect(c.getState().status).toBe("signedOut");

    await expect(c.verifyMfa({ mfaToken: "mfa-token-1", code: "000000" })).rejects.toMatchObject({ code: "invalid_mfa_code" });
    const user = await c.verifyMfa({ mfaToken: "mfa-token-1", code: "123456" });
    expect(user.id).toBe("user-1");
    expect(c.getState().claims?.amr).toContain("mfa");
    expect(server.last("/v1/mfa/challenge/verify").body).toMatchObject({ method: "totp" });
  });

  test("sign-out clears local state at once and tells the server", async () => {
    const c = await signedIn();
    const token = await c.getToken();
    await c.signOut();
    expect(c.getState()).toEqual({ status: "signedOut", user: null, claims: null });
    expect(await c.getToken()).toBeNull();
    const call = server.last("/v1/signout");
    expect(call.headers.get("Authorization")).toBe(`Bearer ${token}`);
    expect(call.headers.get("X-CSRF-Token")).toBe("csrf-token-1");
    // Signing out still works locally when the network is down.
    const d = await signedIn();
    server.offline = true;
    await d.signOut();
    expect(d.getState().status).toBe("signedOut");
  });
});

describe("token refresh", () => {
  test("getToken reuses a fresh token and refreshes an expiring one", async () => {
    server.accessTtl = 3; // expires almost immediately
    const c = await signedIn();
    const before = server.count("/v1/token/refresh");
    const first = decodeClaims((await c.getToken()) as string);
    server.accessTtl = 600;
    const second = decodeClaims((await c.getToken()) as string);
    // The short-lived token was inside the 5 s safety margin, so each call refreshed.
    expect(server.count("/v1/token/refresh")).toBeGreaterThan(before);
    expect(second?.exp).toBeGreaterThan(first?.exp ?? 0);

    const settled = server.count("/v1/token/refresh");
    await c.getToken();
    await c.getToken();
    expect(server.count("/v1/token/refresh")).toBe(settled); // fresh: no network
  });

  test("concurrent callers share a single refresh request", async () => {
    server.accessTtl = 2;
    const c = await signedIn();
    server.accessTtl = 600;
    const before = server.count("/v1/token/refresh");
    const tokens = await Promise.all(Array.from({ length: 8 }, () => c.getToken()));
    expect(new Set(tokens).size).toBe(1);
    expect(server.count("/v1/token/refresh") - before).toBe(1);
  });

  test("refreshes silently before the token expires", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    const c = await signedIn(); // 600 s token: refresh is due at 540 s
    const before = server.count("/v1/token/refresh");
    await vi.advanceTimersByTimeAsync(530_000);
    expect(server.count("/v1/token/refresh")).toBe(before);
    await vi.advanceTimersByTimeAsync(15_000);
    expect(server.count("/v1/token/refresh")).toBe(before + 1);
    expect(c.getState().status).toBe("signedIn");
  });

  test("a revoked session signs the user out on the next refresh", async () => {
    server.accessTtl = 2;
    const c = await signedIn();
    server.revoke();
    expect(await c.getToken()).toBeNull();
    expect(c.getState().status).toBe("signedOut");
  });

  test("a server hiccup does not sign the user out", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    const c = await signedIn();
    const token = await c.getToken();
    server.failNext.set("/v1/token/refresh", 503);
    expect(await c.refresh()).toBe(token); // keeps the current token
    expect(c.getState().status).toBe("signedIn");
    // ...and tries again shortly.
    const before = server.count("/v1/token/refresh");
    await vi.advanceTimersByTimeAsync(16_000);
    expect(server.count("/v1/token/refresh")).toBe(before + 1);
  });
});

describe("fetch wrapper", () => {
  test("attaches the access token", async () => {
    const c = await signedIn();
    const res = await c.fetch("https://api.test/api/orders", { headers: { "X-Trace": "1" } });
    expect(res.status).toBe(200);
    const call = server.last("/api/orders");
    expect(call.headers.get("Authorization")).toBe(`Bearer ${await c.getToken()}`);
    expect(call.headers.get("X-Trace")).toBe("1");
  });

  test("on 401 it refreshes once and retries", async () => {
    const c = await signedIn();
    // The API no longer accepts the token (say, revoked elsewhere), but the session is still good.
    const stale = await c.getToken();
    server.revoke();
    server.cookie = true;
    const res = await c.fetch("https://api.test/api/orders");
    expect(res.status).toBe(200);
    const attempts = server.calls.filter((x) => x.path === "/api/orders");
    expect(attempts).toHaveLength(2);
    expect(attempts[0]?.headers.get("Authorization")).toBe(`Bearer ${stale}`);
    expect(attempts[1]?.headers.get("Authorization")).not.toBe(`Bearer ${stale}`);
  });

  test("does not loop when the session really is over", async () => {
    const c = await signedIn();
    server.revoke();
    const res = await c.fetch("https://api.test/api/orders");
    expect(res.status).toBe(401);
    expect(server.calls.filter((x) => x.path === "/api/orders")).toHaveLength(1);
    expect(c.getState().status).toBe("signedOut");
  });

  test("signed out: the request goes out without a token", async () => {
    const c = newClient();
    await c.start();
    const res = await c.fetch("https://api.test/api/orders");
    expect(res.status).toBe(401);
    expect(server.last("/api/orders").headers.has("Authorization")).toBe(false);
  });
});

describe("links from email and social sign-in", () => {
  test("a verification link is consumed and removed from the address bar", async () => {
    window.history.replaceState(null, "", "/welcome?og_action=verify_email&og_token=good-token&keep=1#section");
    const c = newClient();
    expect(await c.start()).toEqual({ type: "email_verified" });
    expect(server.last("/v1/email/verify").body).toEqual({ token: "good-token" });
    expect(window.location.search).toBe("?keep=1");
    expect(window.location.hash).toBe("#section");
  });

  test("an expired verification link is reported, not thrown", async () => {
    window.history.replaceState(null, "", "/welcome?og_action=verify_email&og_token=stale");
    const action = await newClient().start();
    expect(action).toMatchObject({ type: "error", code: "invalid_token" });
    expect(window.location.search).toBe("");
  });

  test("a reset link is handed to the app without restoring a session first", async () => {
    server.cookie = true;
    window.history.replaceState(null, "", "/?og_action=reset_password&og_token=reset-123");
    const c = newClient();
    expect(await c.start()).toEqual({ type: "reset_password", token: "reset-123" });
    expect(window.location.href).not.toContain("reset-123");
    expect(server.count("/v1/token/refresh")).toBe(0);
    await c.resetPassword("good-token", "a-new-long-passphrase");
    expect(server.last("/v1/password/reset").body).toEqual({ token: "good-token", new_password: "a-new-long-passphrase" });
  });

  test("a social sign-in that needs MFA yields the challenge", async () => {
    window.history.replaceState(null, "", "/?og_action=mfa&og_token=mfa-token-1&state=xyz");
    expect(await newClient().start()).toEqual({ type: "mfa", mfaToken: "mfa-token-1" });
  });

  test("a completed social sign-in restores the session from the cookie", async () => {
    server.cookie = true;
    window.history.replaceState(null, "", "/?og_action=signed_in");
    const c = newClient();
    expect(await c.start()).toBeNull();
    expect(c.getState().status).toBe("signedIn");
  });

  test("social sign-in errors get a readable message", async () => {
    window.history.replaceState(null, "", "/?og_error=account_exists");
    const action = await newClient().start();
    expect(action).toMatchObject({ type: "error", code: "account_exists" });
    expect((action as { message: string }).message).toMatch(/already exists/);
  });

  test("builds the provider URL for a registered redirect URI", () => {
    const url = new URL(newClient().socialSignInUrl("google", "https://app.example.com/callback"));
    expect(url.origin + url.pathname).toBe("https://auth.test/v1/oauth/google/authorize");
    expect(url.searchParams.get("app_id")).toBe(server.appId);
    expect(url.searchParams.get("redirect_uri")).toBe("https://app.example.com/callback");
  });
});

describe("errors", () => {
  test("validation errors are keyed by field", async () => {
    const c = newClient();
    const err = (await c.signUp({ email: "new@example.com", password: "short" }).catch((e: unknown) => e)) as OgAuthError;
    expect(err.status).toBe(422);
    expect(err.fields).toEqual({ password: "Password must be at least 10 characters." });
  });

  test("rate limits carry Retry-After", async () => {
    server.failNext.set("/v1/signin/password", 429);
    const err = (await newClient().signIn({ email: "a@b.co", password: "x" }).catch((e: unknown) => e)) as OgAuthError;
    expect(err).toMatchObject({ status: 429, code: "rate_limited", retryAfter: 7 });
    expect(err.message).toMatch(/Too many attempts/);
  });

  test("network failures become a clear, typed error", async () => {
    server.offline = true;
    const err = (await newClient().forgotPassword("a@b.co").catch((e: unknown) => e)) as OgAuthError;
    expect(err).toBeInstanceOf(OgAuthError);
    expect(err).toMatchObject({ status: 0, code: "network_error" });
  });

  test("calls that need a session fail fast when signed out", async () => {
    const c = newClient();
    await c.start();
    await expect(c.listSessions()).rejects.toMatchObject({ status: 401, code: "unauthenticated" });
    expect(server.count("/v1/me/sessions")).toBe(0);
  });

  test("requires issuer and appId", () => {
    expect(() => createOgAuth({ issuer: "", appId: "x" })).toThrow(/required/);
  });
});

describe("across tabs", () => {
  test("a second tab adopts the first tab's newer token instead of refreshing again", async () => {
    const a = await signedIn();
    const b = newClient();
    server.cookie = true;
    await b.start();
    const refreshes = server.count("/v1/token/refresh");

    // Tab A refreshes and gets a token that outlives tab B's.
    server.accessTtl = 900;
    await a.refresh();
    const newest = await a.getToken();
    await vi.waitFor(async () => expect(await b.getToken()).toBe(newest));
    expect(server.count("/v1/token/refresh")).toBe(refreshes + 1); // B did not rotate
  });

  test("a late message with an older token does not replace a newer one", async () => {
    const a = await signedIn();
    const older = await a.getToken();
    server.accessTtl = 900;
    await a.refresh();
    const newer = await a.getToken();

    const channel = new BroadcastChannel(`og-auth:${server.appId}`);
    channel.postMessage({ type: "token", token: older });
    await new Promise((resolve) => setTimeout(resolve, 50));
    channel.close();
    expect(await a.getToken()).toBe(newer);
  });

  test("signing out in one tab signs out the others", async () => {
    const a = await signedIn();
    const b = newClient();
    server.cookie = true;
    await b.start();
    expect(b.getState().status).toBe("signedIn");
    await a.signOut();
    await vi.waitFor(() => expect(b.getState().status).toBe("signedOut"));
  });
});

test("profile updates are reflected in state", async () => {
  const c = await signedIn();
  const seen: (string | null | undefined)[] = [];
  c.subscribe((s) => seen.push(s.user?.display_name));
  await c.updateProfile({ display_name: "Dana K." });
  expect(c.getState().user?.display_name).toBe("Dana K.");
  expect(seen).toEqual(["Dana K."]);
});

test("decodeClaims tolerates garbage", () => {
  expect(decodeClaims("")).toBeNull();
  expect(decodeClaims("a.b.c")).toBeNull();
  expect(decodeClaims("only-one-part")).toBeNull();
});
