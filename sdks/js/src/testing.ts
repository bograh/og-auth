/**
 * An in-memory stand-in for the Og-Auth HTTP API, for tests of the SDK and
 * of apps built on it. Not exported from the package entry point.
 */

export interface FakeCall {
  method: string;
  path: string;
  headers: Headers;
  body: Record<string, unknown> | undefined;
  credentials: RequestCredentials | undefined;
}

function b64url(value: unknown): string {
  return btoa(JSON.stringify(value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export class FakeOgAuth {
  readonly issuer = "https://auth.test";
  readonly appId = "0192f0c4-0000-7000-8000-00000000a001";
  calls: FakeCall[] = [];

  /** The account that exists on this server. */
  user = {
    id: "user-1",
    email: "dana@example.com",
    email_verified: true,
    status: "active",
    mfa_enabled: false,
    public_metadata: {},
    created_at: "2026-11-10T12:00:00Z",
    display_name: "Dana",
  };
  password = "correct-horse-battery-staple";
  mfaCode: string | null = null;
  /** An MFA policy applies and the user has no factor: sign-in asks to enroll (code 135790). */
  mfaPolicy = false;
  roles: string[] = [];
  orgId: string | undefined;
  factors: Record<string, unknown>[] = [];
  orgs: { organization: { id: string; name: string; slug: string }; role: string }[] = [];
  requireReauth = false;
  /** The pending third-party sign-in request "req-1" (OIDC portal). */
  authorization = {
    client_id: "rp-1", client_name: "Acme Forum", scopes: ["openid", "email"], new_scopes: ["openid", "email"],
    consent_required: true, reauthentication_required: false, mfa_required: false,
  };
  /** Where the last sign-in code was sent; the code is always 246810. */
  codeSentTo = "";
  /** Decisions made on req-1, in order. */
  decisions: boolean[] = [];
  silentFailures = 0;
  connectedApps: { app_id: string; name: string; scopes: string[]; granted_at: string }[] = [];
  otherSessions: Record<string, unknown>[] = [
    { id: "sess-2", current: false, device_label: "Safari on iOS", ip: "203.0.113.9", location: "Accra, GH", last_active_at: new Date(Date.now() - 3 * 3600_000).toISOString() },
  ];
  /** Whether the browser holds a valid refresh cookie. */
  cookie = false;
  accessTtl = 600;
  /** Next response override: `{ path: status }`, consumed once. */
  failNext = new Map<string, number>();
  offline = false;
  private tokenSeq = 0;
  private validTokens = new Set<string>();

  count(path: string): number {
    return this.calls.filter((c) => c.path === path).length;
  }

  last(path: string): FakeCall {
    const call = this.calls.filter((c) => c.path === path).at(-1);
    if (!call) throw new Error(`no call to ${path}`);
    return call;
  }

  mint(): string {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      sub: this.user.id, sid: "sess-1", aud: [this.appId], iat: now, exp: now + this.accessTtl, auth_time: now,
      amr: this.user.mfa_enabled ? ["pwd", "otp", "mfa"] : ["pwd"], roles: this.roles, seq: ++this.tokenSeq,
      ...(this.orgId ? { org_id: this.orgId } : {}),
    };
    const token = `${b64url({ alg: "EdDSA", typ: "at+jwt" })}.${b64url(claims)}.sig`;
    this.validTokens.add(token);
    return token;
  }

  /** Ends the session server-side: cookie and every access token. */
  revoke(): void {
    this.cookie = false;
    this.validTokens.clear();
  }

  private tokens(): Response {
    this.cookie = true;
    return json(200, { status: "authenticated", access_token: this.mint(), token_type: "Bearer", expires_in: this.accessTtl, session_id: "sess-1" });
  }

  fetch: typeof fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const method = init.method ?? "GET";
    const headers = new Headers(init.headers);
    const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;
    const path = url.pathname + url.search;
    this.calls.push({ method, path, headers, body, credentials: init.credentials });

    if (this.offline) throw new TypeError("Failed to fetch");
    const forced = this.failNext.get(url.pathname);
    if (forced) {
      this.failNext.delete(url.pathname);
      return problem(forced, forced === 429 ? "rate_limited" : "internal_error", "", forced === 429 ? { "Retry-After": "7" } : {});
    }
    const authed = this.validTokens.has((headers.get("Authorization") ?? "").replace("Bearer ", ""));

    switch (`${method} ${url.pathname}`) {
      case "GET /v1/csrf":
        return json(200, { csrf_token: "csrf-token-1" });
      case `GET /v1/apps/${this.appId}`:
        return json(200, { id: this.appId, name: "Acme", providers: ["google", "microsoft"], oidc_providers: [{ slug: "acme-id", name: "Acme ID" }] });
      case "POST /v1/signup":
        if (String(body?.["password"]).length < 10) {
          return problem(422, "validation_failed", "Some fields are invalid.", {}, [{ field: "password", message: "Password must be at least 10 characters." }]);
        }
        return json(202, { status: "accepted" });
      case "POST /v1/signin/password":
        if (body?.["email"] !== this.user.email || body["password"] !== this.password) {
          return problem(401, "invalid_credentials", "Email or password is incorrect.");
        }
        if (this.mfaCode) return json(200, { status: "mfa_required", mfa_token: "mfa-token-1", factors: ["totp", "recovery_codes"] });
        if (this.mfaPolicy) return json(200, { status: "mfa_enrollment_required", mfa_token: "enroll-token-1" });
        return this.tokens();
      case "POST /v1/mfa/enrollment/totp":
        if (body?.["mfa_token"] !== "enroll-token-1") return problem(401, "invalid_mfa_token", "This sign-in has expired. Start again.");
        return json(201, { factor_id: "factor-1", secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/auth.test:dana@example.com?secret=JBSWY3DPEHPK3PXP" });
      case "POST /v1/mfa/enrollment/totp/confirm": {
        if (body?.["mfa_token"] !== "enroll-token-1" || body["factor_id"] !== "factor-1") return problem(401, "invalid_mfa_token", "This sign-in has expired. Start again.");
        if (body["code"] !== "135790") return problem(400, "invalid_mfa_code", "That code is incorrect. Check your authenticator app and try again.");
        this.mfaPolicy = false;
        this.mfaCode = "135790";
        this.user.mfa_enabled = true;
        const res = this.tokens();
        const tokens = (await res.json()) as Record<string, unknown>;
        return json(200, { ...tokens, recovery_codes: ["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"] });
      }
      case "POST /v1/mfa/challenge/verify":
        if (body?.["mfa_token"] !== "mfa-token-1" || body["code"] !== this.mfaCode) {
          return problem(401, "invalid_mfa_code", "That code is incorrect or has expired.");
        }
        this.user.mfa_enabled = true;
        return this.tokens();
      case "POST /v1/token/refresh":
        if (!this.cookie) return problem(401, "invalid_refresh_token", "The session has ended. Sign in again.");
        if (headers.get("X-CSRF-Token") !== "csrf-token-1") return problem(403, "csrf_failed", "The request could not be verified.");
        return this.tokens();
      case "POST /v1/signout":
        this.revoke();
        return new Response(null, { status: 204 });
      case "POST /v1/signin/magic-link":
        return json(202, { status: "accepted" });
      case "POST /v1/signin/magic-link/verify":
        if (body?.["token"] !== "magic-token") return problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
        return this.mfaCode ? json(200, { status: "mfa_required", mfa_token: "mfa-token-1", factors: ["totp"] }) : this.tokens();
      case "PUT /v1/me/organization":
        if (!authed) return problem(401, "unauthenticated", "");
        this.orgId = (body?.["org_id"] as string | null) ?? undefined;
        return json(200, { status: "authenticated", access_token: this.mint(), token_type: "Bearer", expires_in: this.accessTtl, session_id: "sess-1" });
      case "POST /v1/webauthn/login/begin":
        return json(200, { challenge_id: "ch-1", options: { challenge: "AAEC", rpId: "auth.test", allowCredentials: [] } });
      case "POST /v1/webauthn/login/finish": {
        const cred = body?.["credential"] as { rawId?: string; response?: { signature?: string } } | undefined;
        if (body?.["challenge_id"] !== "ch-1" || cred?.rawId !== "AQID" || cred.response?.signature !== "BAUG") return problem(401, "passkey_failed", "");
        return this.tokens();
      }
      case "POST /v1/email/verify":
        return body?.["token"] === "good-token" ? new Response(null, { status: 204 }) : problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
      case "POST /v1/password/forgot":
      case "POST /v1/email/verify/resend":
        return json(202, { status: "accepted" });
      case "POST /v1/password/reset":
        return body?.["token"] === "good-token" ? new Response(null, { status: 204 }) : problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
      case "GET /v1/me":
        return authed ? json(200, this.user) : problem(401, "unauthenticated", "Sign in to continue.");
      case "PATCH /v1/me":
        if (!authed) return problem(401, "unauthenticated", "Sign in to continue.");
        Object.assign(this.user, body);
        return json(200, this.user);
      case "GET /v1/me/sessions":
        return authed
          ? json(200, { data: [{ id: "sess-1", current: true, device_label: "Chrome on macOS", last_active_at: new Date().toISOString() }, ...this.otherSessions] })
          : problem(401, "unauthenticated", "");
      case "GET /v1/me/mfa":
        return authed ? json(200, { data: this.factors }) : problem(401, "unauthenticated", "");
      case "POST /v1/me/mfa/totp":
        return authed ? json(201, { factor_id: "f-totp", secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" }) : problem(401, "unauthenticated", "");
      case "POST /v1/me/mfa/totp/f-totp/confirm":
        if (body?.["code"] !== "123456") return problem(400, "invalid_mfa_code", "That code is incorrect. Check your authenticator app and try again.");
        this.user.mfa_enabled = true;
        // As on the server: the session is now two-step verified.
        if (this.authorization) this.authorization = { ...this.authorization, mfa_required: false };
        this.factors.push({ id: "f-totp", type: "totp", name: "Phone", verified: true, created_at: "2026-11-10T12:00:00Z" });
        return json(200, { factor: this.factors.at(-1), recovery_codes: ["aaaa-bbbb-cccc-dddd", "eeee-ffff-gggg-hhhh"] });
      case "GET /v1/me/identities":
        return authed ? json(200, { data: [{ id: "i-1", provider: "password", created_at: "2026-11-10T12:00:00Z" }] }) : problem(401, "unauthenticated", "");
      case "GET /v1/me/organizations":
        return authed ? json(200, { data: this.orgs }) : problem(401, "unauthenticated", "");
      case "DELETE /v1/me":
        if (!authed) return problem(401, "unauthenticated", "");
        if (this.requireReauth) return problem(403, "reauthentication_required", "Sign in again to confirm this action.");
        this.revoke();
        return new Response(null, { status: 204 });
      case "POST /v1/me/reauthenticate":
        if (body?.["password"] !== this.password) return problem(401, "reauthentication_failed", "That didn't match. Try again.");
        this.requireReauth = false;
        return this.tokens();
      case "DELETE /v1/me/sessions/sess-2":
        this.otherSessions = [];
        return new Response(null, { status: 204 });
      case "POST /v1/signin/code":
        this.codeSentTo = String(body?.["email"] ?? body?.["phone"] ?? "");
        return json(202, { code_token: "code-token-1" });
      case "POST /v1/signin/code/verify":
        if (body?.["code_token"] !== "code-token-1" || body["code"] !== "246810") return problem(401, "invalid_code", "That code is incorrect or has expired.");
        return this.tokens();
      case "POST /v1/sso/start":
        if (!String(body?.["email"] ?? "").endsWith("@acme.example")) return problem(404, "sso_not_configured", "Single sign-on isn’t set up for this email domain.");
        return json(200, { authorization_url: "https://idp.acme.example/sso?SAMLRequest=x&RelayState=y" });
      case "POST /v1/oauth2/requests/req-1/silent-failure":
        this.silentFailures++;
        return json(200, { redirect_to: "https://rp.example.com/cb?error=login_required&state=s" });
      case "GET /v1/oauth2/requests/req-1":
        return authed ? json(200, this.authorization) : problem(401, "unauthenticated", "");
      case "POST /v1/oauth2/requests/req-1/decision": {
        if (!authed) return problem(401, "unauthenticated", "");
        const approve = body?.["approve"] === true;
        this.decisions.push(approve);
        return json(200, { redirect_to: approve ? "https://rp.example.com/cb?code=c-1&state=s" : "https://rp.example.com/cb?error=access_denied" });
      }
      case "GET /v1/me/connected-apps":
        return authed ? json(200, { data: this.connectedApps }) : problem(401, "unauthenticated", "");
      case "DELETE /v1/me/connected-apps/rp-1":
        this.connectedApps = [];
        return new Response(null, { status: 204 });
      case "GET /api/orders": // the app's own API
        return authed ? json(200, { orders: [] }) : new Response(null, { status: 401 });
      default:
        return problem(404, "not_found", "");
    }
  };
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function problem(status: number, code: string, detail: string, headers: Record<string, string> = {}, errors?: { field: string; message: string }[]): Response {
  return new Response(JSON.stringify({ type: `https://og-auth.dev/problems/${code}`, title: "Error", status, code, detail, ...(errors ? { errors } : {}) }), {
    status,
    headers: { "Content-Type": "application/problem+json", ...headers },
  });
}
