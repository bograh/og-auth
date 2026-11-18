/**
 * A simulated Og-Auth server, in memory, for the sandbox. It answers the
 * endpoints the real SDKs call with the shapes in api/openapi.yaml, and does
 * the real cryptography: access tokens are signed with an Ed25519 key made in
 * this tab, TOTP is RFC 6238 (a real authenticator app works), webhooks are
 * HMAC-signed like Og-Auth's. What it doesn't do is persist anything, rate
 * limit, send real email (the Sandbox inbox gets it), or WebAuthn and social
 * sign-in, which answer `not_available_in_sandbox`.
 *
 * It is a stand-in for teaching, not a reference: server/ is the real thing.
 */

import { base32, currentStep, generateSigningKey, hmacHex, randomBytes, randomToken, signJwt, TOTP_PERIOD, totpCode, verifyOwnJwt, type SigningKey } from "./crypto";
import { API_ORIGIN, Emitter, OGAUTH_ORIGIN, type SetCookie, type SimRequest, type SimResponse } from "./net";

/** Short, so the SDK's refresh is easy to watch (it refreshes a minute early). */
export const ACCESS_TTL = 300;
const MACHINE_TTL = 600;
const SESSION_TTL = 30 * 86400;
const REFRESH_GRACE_MS = 10_000;
const RECENT_AUTH_S = 300;

/** The roles examples/setup.mjs creates (examples/tasks-api.md). */
export const ROLE_PERMISSIONS: Record<string, string[]> = {
  "tasks:admin": ["tasks:read", "tasks:write", "tasks:delete", "tasks:export"],
  "tasks:member": ["tasks:read", "tasks:write"],
};

export interface Email {
  id: string;
  to: string;
  subject: string;
  body: string;
  /** The link to open, if any: the app's URL with og_action and og_token. */
  link: string | null;
  linkLabel: string;
  at: number;
  read: boolean;
}

export interface User {
  id: string;
  email: string;
  emailVerified: boolean;
  /** Plain text: this is a simulation. Og-Auth stores an Argon2id hash. */
  password: string | null;
  displayName: string | null;
  createdAt: string;
  identities: { id: string; provider: string; created_at: string }[];
  /** After "sign out everywhere": tokens issued before this (Unix seconds) are revoked. */
  tokensValidAfter: number | null;
}

export interface Session {
  id: string;
  userId: string;
  amr: string[];
  authTime: number;
  orgId: string | null;
  createdAt: number;
  lastActive: number;
  expiresAt: number;
  deviceLabel: string;
  ip: string;
  location: string;
  refresh: string;
  previousRefresh: { token: string; until: number } | null;
  revokedAt: number | null;
}

export interface TotpFactor {
  id: string;
  userId: string;
  name: string;
  secret: Uint8Array<ArrayBuffer>;
  secretB32: string;
  verified: boolean;
  createdAt: string;
  /** The last 30-second step a code was accepted for: a code works once (RFC 6238 §5.2). */
  lastUsedStep: number;
  lastUsedAt: string | null;
}

interface RecoveryCodes {
  factorId: string;
  codes: Set<string>;
  createdAt: string;
}

interface LinkToken {
  purpose: "verify_email" | "magic_link" | "reset_password" | "change_email";
  email: string;
  userId: string | null;
  expiresAt: number;
  used: boolean;
}

interface RevocationEvent {
  type: "session_revoked" | "user_revoked";
  at: number;
  data: Record<string, string>;
}

/** The demo organization and the operator's view of it. */
export interface Organization {
  id: string;
  name: string;
  slug: string;
  createdAt: string;
}

const iso = (ms = Date.now()) => new Date(ms).toISOString();
const nowS = () => Math.floor(Date.now() / 1000);
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

const STATUS_TITLE: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  409: "Conflict",
  422: "Unprocessable Entity",
  500: "Internal Server Error",
  501: "Not Implemented",
};

/** An RFC 9457 problem, as every Og-Auth error is. */
export function problem(status: number, code: string, detail: string, errors?: { field: string; message: string }[]): SimResponse {
  return {
    status,
    headers: { "Content-Type": "application/problem+json", "Cache-Control": "no-store" },
    json: { type: `https://og-auth.dev/problems/${code}`, title: STATUS_TITLE[status] ?? "Error", status, code, detail, ...(errors ? { errors } : {}) },
  };
}

const json = (status: number, body: unknown, setCookies?: SetCookie[]): SimResponse => ({
  status,
  headers: { "Cache-Control": "no-store" },
  json: body,
  ...(setCookies ? { setCookies } : {}),
});
const noContent = (setCookies?: SetCookie[]): SimResponse => ({ status: 204, ...(setCookies ? { setCookies } : {}) });
const accepted = () => json(202, { status: "accepted" });

/** `what` completes "… in the sandbox", e.g. "Passkeys aren't available". */
const notInSandbox = (what: string) =>
  problem(501, "not_available_in_sandbox", `${what} in the sandbox: that needs a real Og-Auth server. Run examples/setup.mjs against one to try it.`);

function parseBody(req: SimRequest): Record<string, unknown> {
  if (!req.body) return {};
  try {
    const v: unknown = JSON.parse(req.body);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");

function cookies(req: SimRequest): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of (req.headers.get("Cookie") ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
  }
  return out;
}

/** "Chrome on macOS", like Og-Auth's device labels. */
function deviceLabel(ua: string): string {
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "A browser";
  const os = /iPhone|iPad/.test(ua) ? "iOS" : /Android/.test(ua) ? "Android" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "an unknown OS";
  return `${browser} on ${os}`;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export interface OgAuthConfig {
  /** The page the emailed links open: the app's own URL. */
  appUrl: () => string;
  /** Origins allowed to use the refresh cookie (SEC-8). */
  allowedOrigins: string[];
  /** Sends a webhook (Og-Auth → API) through the sandbox network. */
  deliver: typeof fetch;
}

export class SimulatedOgAuth {
  readonly issuer = OGAUTH_ORIGIN;
  /** Fresh per tab, so two sandbox tabs never share the SDK's cross-tab channel. */
  readonly appId = crypto.randomUUID();
  readonly projectId = crypto.randomUUID();
  /** The API's Admin API key: revocations:read and sessions:write, as setup.mjs creates it. */
  readonly apiKey = `sk_sandbox_${randomToken(18)}`;
  /** The operator's key, used by the "setup.mjs grant" stand-in. */
  readonly operatorKey = `sk_sandbox_${randomToken(18)}`;
  readonly webhookSecret = `whsec_${randomToken(24)}`;
  readonly webhookUrl = `${API_ORIGIN}/webhooks/ogauth`;
  /** The machine app the worker uses (client credentials). */
  readonly machine = { clientId: crypto.randomUUID(), secret: `cs_${randomToken(24)}`, audience: "https://tasks-api.local", scopes: ["tasks:report"] };
  readonly acme: Organization = { id: crypto.randomUUID(), name: "Acme", slug: "acme", createdAt: iso() };

  readonly changes = new Emitter();
  readonly inbox: Email[] = [];
  readonly users = new Map<string, User>();
  readonly sessions = new Map<string, Session>();
  readonly totp = new Map<string, TotpFactor>();
  readonly memberships = new Map<string, string>(); // `${orgId}:${userId}` -> role
  /** Set once "sign out everywhere" went through, for the guide. */
  revokedAllAt: number | null = null;

  private readonly recovery = new Map<string, RecoveryCodes>(); // userId -> codes
  private readonly links = new Map<string, LinkToken>();
  private readonly mfaChallenges = new Map<string, { userId: string; amr: string[]; expiresAt: number }>();
  private readonly revocations: RevocationEvent[] = [];
  private readonly subscribers = new Set<(ev: RevocationEvent) => void>();
  private key!: SigningKey;
  private readonly cfg: OgAuthConfig;

  private constructor(cfg: OgAuthConfig) {
    this.cfg = cfg;
  }

  static async create(cfg: OgAuthConfig): Promise<SimulatedOgAuth> {
    const s = new SimulatedOgAuth(cfg);
    s.key = await generateSigningKey();
    return s;
  }

  get signingAlg(): string {
    return this.key.alg;
  }
  get kid(): string {
    return this.key.kid;
  }

  // --- helpers the sandbox UI uses ---------------------------------------------

  userByEmail(email: string): User | undefined {
    const e = email.trim().toLowerCase();
    for (const u of this.users.values()) if (u.email === e) return u;
    return undefined;
  }

  roleIn(orgId: string, userId: string): string | null {
    return this.memberships.get(`${orgId}:${userId}`) ?? null;
  }

  activeSessions(userId: string): Session[] {
    const now = nowS();
    return [...this.sessions.values()].filter((s) => s.userId === userId && s.revokedAt === null && s.expiresAt > now);
  }

  /** The user's authenticator factors, pending ones included, for the code helper. */
  factorsOf(userId: string): TotpFactor[] {
    return [...this.totp.values()].filter((f) => f.userId === userId);
  }

  /** A sign-in from somewhere else, to give "Devices" and "Sign out everywhere" something to show. */
  simulateOtherDevice(userId: string): void {
    const user = this.users.get(userId);
    if (!user) return;
    this.startSession(user, ["pwd"], { deviceLabel: "Safari on iOS", ip: "198.51.100.23", location: "Lisbon, PT" });
  }

  // --- email ---------------------------------------------------------------------

  private mail(to: string, subject: string, body: string, link?: { purpose: LinkToken["purpose"]; userId: string | null; ttl: number; action: string; label: string }): void {
    let url: string | null = null;
    if (link) {
      const token = randomToken(24);
      this.links.set(token, { purpose: link.purpose, email: to, userId: link.userId, expiresAt: Date.now() + link.ttl * 1000, used: false });
      const u = new URL(this.cfg.appUrl());
      u.hash = "";
      u.searchParams.set("og_action", link.action);
      u.searchParams.set("og_token", token);
      url = u.toString();
    }
    this.inbox.unshift({ id: crypto.randomUUID(), to, subject, body, link: url, linkLabel: link?.label ?? "", at: Date.now(), read: false });
    this.changes.emit();
  }

  private takeLink(token: string, purposes: LinkToken["purpose"][]): LinkToken | null {
    const l = this.links.get(token);
    if (!l || l.used || l.expiresAt < Date.now() || !purposes.includes(l.purpose)) return null;
    l.used = true;
    return l;
  }

  // --- webhooks (Og-Auth → API) ------------------------------------------------

  private emit(type: string, data: Record<string, unknown>): void {
    const event = { id: crypto.randomUUID(), type, created_at: iso(), data };
    // Delivered after the change commits, asynchronously, like Og-Auth's outbox.
    void this.deliver(event, 0);
  }

  private async deliver(event: { id: string; type: string }, attempt: number): Promise<void> {
    await sleep(attempt === 0 ? 250 + Math.random() * 450 : 2000 * 3 ** (attempt - 1));
    const body = JSON.stringify(event);
    const t = String(nowS());
    const signature = `t=${t},v1=${await hmacHex(this.webhookSecret, `${t}.${body}`)}`;
    try {
      const res = await this.cfg.deliver(this.webhookUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Og-Auth-Signature": signature, "Og-Auth-Webhook-Id": event.id, "Og-Auth-Webhook-Timestamp": t, "User-Agent": "Og-Auth-Webhooks/1.0" },
        body,
      });
      if (res.ok) return;
    } catch {
      // retried below
    }
    if (attempt < 2) await this.deliver(event, attempt + 1);
  }

  private userEvent(u: User): Record<string, unknown> {
    return { user: { id: u.id, email: u.email, email_verified: u.emailVerified, status: u.emailVerified ? "active" : "unverified", ...(u.displayName ? { display_name: u.displayName } : {}), created_at: u.createdAt } };
  }

  // --- revocation feed ---------------------------------------------------------

  private publish(ev: RevocationEvent): void {
    this.revocations.push(ev);
    // A short hop, like Og-Auth's pub/sub, then out on every open stream.
    setTimeout(() => {
      for (const s of this.subscribers) s(ev);
    }, 40 + Math.random() * 80);
  }

  private revokeSession(s: Session, reason: string): void {
    if (s.revokedAt !== null) return;
    s.revokedAt = Date.now();
    this.publish({ type: "session_revoked", at: s.revokedAt, data: { sid: s.id, revoked_at: iso(s.revokedAt), reason } });
    this.emit("session.revoked", { session_id: s.id, user_id: s.userId, app_id: this.appId, reason });
    this.changes.emit();
  }

  /** Every session of the user, and their tokens via tokens_valid_after (REV-2). */
  private revokeAllForUser(user: User, reason: string): void {
    const now = Date.now();
    // Whole seconds, rounded up: JWT iat has one-second resolution.
    const validAfter = Math.floor(now / 1000) + 1;
    user.tokensValidAfter = validAfter;
    for (const s of this.activeSessions(user.id)) {
      s.revokedAt = now;
      this.emit("session.revoked", { session_id: s.id, user_id: s.userId, app_id: this.appId, reason });
    }
    this.publish({ type: "user_revoked", at: now, data: { user_id: user.id, tokens_valid_after: iso(validAfter * 1000) } });
    this.changes.emit();
  }

  private sse(ev: RevocationEvent): string {
    return `id: ${ev.at}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev.data)}\n\n`;
  }

  // --- tokens and sessions -----------------------------------------------------

  private startSession(user: User, amr: string[], device?: { deviceLabel: string; ip: string; location: string }): Session {
    const now = nowS();
    const s: Session = {
      id: crypto.randomUUID(),
      userId: user.id,
      amr,
      authTime: now,
      orgId: null,
      createdAt: now,
      lastActive: now,
      expiresAt: now + SESSION_TTL,
      deviceLabel: device?.deviceLabel ?? deviceLabel(navigator.userAgent),
      ip: device?.ip ?? "203.0.113.10",
      location: device?.location ?? "Sandbox (this tab)",
      refresh: `rt_${randomToken(9)}.${randomToken(24)}`,
      previousRefresh: null,
      revokedAt: null,
    };
    this.sessions.set(s.id, s);
    this.emit("session.created", { session_id: s.id, user_id: user.id, app_id: this.appId });
    this.changes.emit();
    return s;
  }

  private async accessToken(s: Session, user: User): Promise<string> {
    const now = nowS();
    // After "sign out everywhere", new tokens carry iat = tokens_valid_after
    // so a token minted in the same second isn't caught by the cutoff.
    const iat = Math.max(now, user.tokensValidAfter ?? 0);
    const role = s.orgId ? this.roleIn(s.orgId, user.id) : null;
    const claims: Record<string, unknown> = {
      iss: this.issuer,
      sub: user.id,
      aud: [this.appId],
      exp: now + ACCESS_TTL,
      iat,
      jti: crypto.randomUUID(),
      sid: s.id,
      auth_time: s.authTime,
      amr: s.amr,
      acr: s.amr.includes("mfa") ? "aal2" : "aal1",
      ...(s.orgId ? { org_id: s.orgId } : {}),
      ...(role ? { roles: [role], perms: ROLE_PERMISSIONS[role] ?? [] } : {}),
      pid: this.projectId,
    };
    return signJwt(this.key, claims);
  }

  /** AuthTokens, with the refresh token rotated into the HttpOnly cookie. */
  private async tokens(s: Session, user: User, extra: Record<string, unknown> = {}): Promise<SimResponse> {
    s.previousRefresh = { token: s.refresh, until: Date.now() + REFRESH_GRACE_MS };
    s.refresh = `rt_${randomToken(9)}.${randomToken(24)}`;
    s.lastActive = nowS();
    const access = await this.accessToken(s, user);
    return json(200, { status: "authenticated", access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, session_id: s.id, ...extra }, [{ name: "og_rt", value: s.refresh }]);
  }

  private hasTotp(userId: string): boolean {
    return this.factorsOf(userId).some((f) => f.verified);
  }

  /** Sign-in finished its first factor: either a session, or an MFA challenge. */
  private async signedIn(user: User, amr: string[]): Promise<SimResponse> {
    if (this.hasTotp(user.id)) {
      const token = `mfa_${randomToken(24)}`;
      this.mfaChallenges.set(token, { userId: user.id, amr, expiresAt: Date.now() + 5 * 60_000 });
      return json(200, { status: "mfa_required", mfa_token: token, factors: ["totp", "recovery_codes"] });
    }
    return this.tokens(this.startSession(user, amr), user);
  }

  private async checkTotp(f: TotpFactor, code: string): Promise<boolean> {
    const c = code.replace(/\s/g, "");
    if (!/^\d{6}$/.test(c)) return false;
    const now = currentStep();
    for (const step of [now - 1, now, now + 1]) {
      if (step <= f.lastUsedStep) continue; // replay
      if ((await totpCode(f.secret, step)) === c) {
        f.lastUsedStep = step;
        f.lastUsedAt = iso();
        this.changes.emit();
        return true;
      }
    }
    return false;
  }

  /** A second factor for a user: an authenticator code or a recovery code. */
  private async secondFactor(userId: string, method: string, code: string): Promise<boolean> {
    if (method === "totp") {
      for (const f of this.factorsOf(userId)) if (f.verified && (await this.checkTotp(f, code))) return true;
      return false;
    }
    if (method === "recovery_code") {
      const rc = this.recovery.get(userId);
      const c = code.trim().toLowerCase();
      if (rc?.codes.delete(c)) {
        this.changes.emit();
        return true;
      }
    }
    return false;
  }

  /** The signed-in user behind a request's access token. */
  private async principal(req: SimRequest): Promise<{ user: User; session: Session; claims: Record<string, unknown> } | SimResponse> {
    const m = /^Bearer\s+(.+)$/i.exec(req.headers.get("Authorization") ?? "");
    const unauth = problem(401, "unauthenticated", "Sign in to continue.");
    if (!m?.[1]) return unauth;
    const claims = await verifyOwnJwt(this.key, m[1].trim());
    if (!claims || typeof claims["exp"] !== "number" || claims["exp"] <= Date.now() / 1000 || typeof claims["sid"] !== "string") return unauth;
    const session = this.sessions.get(claims["sid"]);
    const user = session ? this.users.get(session.userId) : undefined;
    if (!session || !user || session.revokedAt !== null) return unauth;
    if (user.tokensValidAfter !== null && typeof claims["iat"] === "number" && claims["iat"] < user.tokensValidAfter) return unauth;
    session.lastActive = nowS();
    return { user, session, claims };
  }

  private csrfOK(req: SimRequest): boolean {
    const origin = req.headers.get("Origin") ?? "";
    const header = req.headers.get("X-CSRF-Token") ?? "";
    return this.cfg.allowedOrigins.includes(origin) && header !== "" && header === cookies(req).get("og_csrf");
  }

  private userJSON(u: User): Record<string, unknown> {
    return {
      id: u.id,
      email: u.email,
      email_verified: u.emailVerified,
      phone: null,
      phone_verified: false,
      display_name: u.displayName,
      avatar_url: null,
      locale: null,
      status: u.emailVerified ? "active" : "unverified",
      mfa_enabled: this.hasTotp(u.id),
      public_metadata: {},
      created_at: u.createdAt,
    };
  }

  private sessionJSON(s: Session, current: string): Record<string, unknown> {
    return {
      id: s.id,
      user_id: s.userId,
      app_id: this.appId,
      amr: s.amr,
      ip: s.ip,
      user_agent: s.deviceLabel === deviceLabel(navigator.userAgent) ? navigator.userAgent : null,
      device_label: s.deviceLabel,
      location: s.location,
      current: s.id === current,
      org_id: s.orgId,
      created_at: iso(s.createdAt * 1000),
      last_active_at: iso(s.lastActive * 1000),
      expires_at: iso(s.expiresAt * 1000),
    };
  }

  private factorJSON(f: TotpFactor): Record<string, unknown> {
    return { id: f.id, type: "totp", name: f.name, verified: f.verified, last_used_at: f.lastUsedAt, created_at: f.createdAt };
  }

  private orgJSON(o: Organization): Record<string, unknown> {
    return { id: o.id, name: o.name, slug: o.slug, metadata: {}, created_at: o.createdAt };
  }

  private newRecoveryCodes(userId: string, factorId: string): string[] {
    const codes: string[] = [];
    for (let i = 0; i < 10; i++) {
      const raw = base32(randomBytes(10)).toLowerCase();
      codes.push(raw.match(/.{4}/g)?.join("-") ?? raw);
    }
    this.recovery.set(userId, { factorId, codes: new Set(codes), createdAt: iso() });
    return codes;
  }

  private createUser(email: string, password: string | null, displayName: string | null, verified: boolean, provider: string): User {
    const createdAt = iso();
    const u: User = {
      id: crypto.randomUUID(),
      email,
      emailVerified: verified,
      password,
      displayName,
      createdAt,
      identities: [{ id: crypto.randomUUID(), provider, created_at: createdAt }],
      tokensValidAfter: null,
    };
    this.users.set(u.id, u);
    this.emit("user.created", this.userEvent(u));
    this.changes.emit();
    return u;
  }

  // --- the HTTP API ------------------------------------------------------------

  handle = async (req: SimRequest): Promise<SimResponse> => {
    const path = req.url.pathname;
    const route = `${req.method} ${path}`;

    // Discovery and keys: public.
    if (route === "GET /.well-known/jwks.json") return { status: 200, headers: { "Cache-Control": "public, max-age=300" }, json: { keys: [this.key.jwk] } };
    if (route === "GET /.well-known/openid-configuration") {
      return json(200, {
        issuer: this.issuer,
        jwks_uri: `${this.issuer}/.well-known/jwks.json`,
        token_endpoint: `${this.issuer}/oauth2/token`,
        grant_types_supported: ["client_credentials"],
        id_token_signing_alg_values_supported: [this.key.alg],
      });
    }
    if (route === "POST /oauth2/token") return this.clientCredentials(req);
    if (path.startsWith("/v1/admin/") || path.startsWith("/v1/revocations")) return this.admin(req);
    if (path === `/v1/apps/${this.appId}` && req.method === "GET") {
      return json(200, { id: this.appId, name: "Acme Tasks", providers: [], oidc_providers: [] });
    }
    if (path.startsWith("/v1/apps/")) return problem(404, "unknown_app", "The app_id is not recognised.");

    // Features the sandbox doesn't fake.
    if (/^\/v1\/(webauthn|mfa\/enrollment\/passkey|mfa\/challenge\/webauthn)/.test(path)) return notInSandbox("Passkeys aren't available");
    if (/^\/v1\/(oauth\/|sso\/)|^\/v1\/me\/identities\/[^/]+\/link$/.test(path)) return notInSandbox("Social and SSO sign-in isn't available");
    if (/^\/v1\/(signin\/code|me\/phone)/.test(path)) return notInSandbox("Sign-in codes aren't available");
    if (path.startsWith("/v1/oauth2/")) return notInSandbox("Signing in to third-party apps isn't available");

    const body = parseBody(req);
    switch (route) {
      case "GET /v1/csrf": {
        const token = cookies(req).get("og_csrf") || randomToken(24);
        return json(200, { csrf_token: token }, [{ name: "og_csrf", value: token }]);
      }
      case "POST /v1/signup":
        return this.signUp(body);
      case "POST /v1/email/verify": {
        const l = this.takeLink(str(body["token"]), ["verify_email", "change_email"]);
        const user = l?.userId ? this.users.get(l.userId) : undefined;
        if (!l || !user) return problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
        if (l.purpose === "change_email") {
          if (this.userByEmail(l.email)) return problem(400, "invalid_token", "That address is already in use.");
          user.email = l.email;
        }
        user.emailVerified = true;
        this.emit("user.updated", this.userEvent(user));
        this.changes.emit();
        return noContent();
      }
      case "POST /v1/email/verify/resend": {
        const user = this.userByEmail(str(body["email"]));
        if (user && !user.emailVerified) this.sendVerification(user);
        return accepted();
      }
      case "POST /v1/signin/password": {
        const user = this.userByEmail(str(body["email"]));
        if (!user || user.password === null || user.password !== str(body["password"])) return problem(401, "invalid_credentials", "Email or password is incorrect.");
        if (!user.emailVerified) return problem(403, "email_not_verified", "Verify your email address before signing in.");
        return this.signedIn(user, ["pwd"]);
      }
      case "POST /v1/signin/magic-link": {
        const email = str(body["email"]).trim().toLowerCase();
        if (!EMAIL_RE.test(email)) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "email", message: "Enter a valid email address." }]);
        this.mail(email, "Your sign-in link for Acme Tasks", "Open this link to sign in to Acme Tasks. It works once, for 15 minutes. If you didn't ask for it, ignore this email.", {
          purpose: "magic_link",
          userId: this.userByEmail(email)?.id ?? null,
          ttl: 900,
          action: "magic_link",
          label: "Sign in to Acme Tasks",
        });
        return accepted();
      }
      case "POST /v1/signin/magic-link/verify": {
        const l = this.takeLink(str(body["token"]), ["magic_link"]);
        if (!l) return problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
        let user = this.userByEmail(l.email);
        if (!user) {
          user = this.createUser(l.email, null, null, true, "email");
        } else if (!user.emailVerified) {
          // Opening the link proves the address.
          user.emailVerified = true;
          this.emit("user.updated", this.userEvent(user));
        }
        return this.signedIn(user, ["email"]);
      }
      case "POST /v1/mfa/challenge/verify": {
        const token = str(body["mfa_token"]);
        const ch = this.mfaChallenges.get(token);
        const user = ch ? this.users.get(ch.userId) : undefined;
        if (!ch || !user || ch.expiresAt < Date.now()) return problem(401, "invalid_mfa_token", "This sign-in has expired. Start again.");
        if (str(body["method"]) === "webauthn") return notInSandbox("Passkeys aren't available");
        if (!(await this.secondFactor(user.id, str(body["method"]) || "totp", str(body["code"])))) return problem(401, "invalid_mfa_code", "That code is incorrect or has expired.");
        this.mfaChallenges.delete(token);
        return this.tokens(this.startSession(user, [...ch.amr, "otp", "mfa"]), user);
      }
      case "POST /v1/password/forgot": {
        const user = this.userByEmail(str(body["email"]));
        if (user) {
          this.mail(user.email, "Reset your Acme Tasks password", "Someone asked to reset your password. Open this link within an hour to choose a new one. If it wasn't you, ignore this email.", {
            purpose: "reset_password",
            userId: user.id,
            ttl: 3600,
            action: "reset_password",
            label: "Choose a new password",
          });
        }
        return accepted(); // the same answer either way: no account enumeration
      }
      case "POST /v1/password/reset": {
        const password = str(body["new_password"]);
        if (password.length < 10) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "new_password", message: "Use at least 10 characters." }]);
        const l = this.takeLink(str(body["token"]), ["reset_password"]);
        const user = l?.userId ? this.users.get(l.userId) : undefined;
        if (!user) return problem(400, "invalid_token", "This link is invalid or has expired. Request a new one.");
        user.password = password;
        user.emailVerified = true; // the link proved the address
        this.revokeAllForUser(user, "password_change");
        this.emit("password.changed", { user_id: user.id });
        return noContent();
      }
      case "POST /v1/token/refresh":
        return this.refresh(req);
      case "POST /v1/signout": {
        if (!this.csrfOK(req)) return problem(403, "csrf_failed", "The request could not be verified. Reload the page and try again.");
        const rt = cookies(req).get("og_rt");
        for (const s of this.sessions.values()) if (rt && s.refresh === rt) this.revokeSession(s, "user_logout");
        return noContent([{ name: "og_rt", value: "" }]);
      }
    }

    // Everything below needs a signed-in user.
    if (!path.startsWith("/v1/me")) return problem(404, "not_found", "There's no such endpoint.");
    const p = await this.principal(req);
    if ("status" in p) return p;
    return this.me(req, body, p.user, p.session);
  };

  private signUp(body: Record<string, unknown>): SimResponse {
    const email = str(body["email"]).trim().toLowerCase();
    const password = str(body["password"]);
    const errors: { field: string; message: string }[] = [];
    if (!EMAIL_RE.test(email)) errors.push({ field: "email", message: "Enter a valid email address." });
    if (password.length < 10) errors.push({ field: "password", message: "Use at least 10 characters." });
    if (password.length > 256) errors.push({ field: "password", message: "Use at most 256 characters." });
    if (errors.length) return problem(422, "validation_failed", "Some fields are invalid.", errors);
    const existing = this.userByEmail(email);
    if (existing) {
      // The same answer as for a new address, so sign-up can't be used to find accounts.
      this.mail(email, "You already have an Acme Tasks account", "Someone tried to sign up with this address, but you already have an account. Sign in, or reset your password if you've forgotten it.");
      return accepted();
    }
    const name = str(body["display_name"]).trim();
    this.sendVerification(this.createUser(email, password, name || null, false, "password"));
    return accepted();
  }

  private sendVerification(user: User): void {
    this.mail(user.email, "Confirm your email for Acme Tasks", "Welcome to Acme Tasks. Open this link to confirm your address, then sign in.", {
      purpose: "verify_email",
      userId: user.id,
      ttl: 86400,
      action: "verify_email",
      label: "Confirm my email",
    });
  }

  private async refresh(req: SimRequest): Promise<SimResponse> {
    if (!this.csrfOK(req)) return problem(403, "csrf_failed", "The request could not be verified. Reload the page and try again.");
    const rt = cookies(req).get("og_rt");
    const ended = { ...problem(401, "invalid_refresh_token", "The session has ended. Sign in again."), setCookies: [{ name: "og_rt", value: "" }] };
    if (!rt) return problem(401, "invalid_refresh_token", "The session has ended. Sign in again.");
    const now = Date.now();
    for (const s of this.sessions.values()) {
      const matches = s.refresh === rt || (s.previousRefresh?.token === rt && s.previousRefresh.until > now);
      if (!matches) continue;
      const user = this.users.get(s.userId);
      if (!user || s.revokedAt !== null || s.expiresAt < nowS()) return ended;
      return this.tokens(s, user);
    }
    return ended;
  }

  private async me(req: SimRequest, body: Record<string, unknown>, user: User, session: Session): Promise<SimResponse> {
    const path = req.url.pathname;
    const route = `${req.method} ${path}`;
    const recent = () => nowS() - session.authTime <= RECENT_AUTH_S;
    const reauth = () => problem(403, "reauthentication_required", "Sign in again to confirm this action.");

    switch (route) {
      case "GET /v1/me":
        return json(200, this.userJSON(user));
      case "PATCH /v1/me": {
        if ("display_name" in body) {
          const name = body["display_name"];
          if (name !== null && typeof name !== "string") return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "display_name", message: "Must be text." }]);
          user.displayName = name ? name.trim().slice(0, 100) || null : null;
        }
        this.emit("user.updated", this.userEvent(user));
        this.changes.emit();
        return json(200, this.userJSON(user));
      }
      case "DELETE /v1/me": {
        if (!recent()) return reauth();
        this.revokeAllForUser(user, "user_logout");
        this.users.delete(user.id);
        for (const k of [...this.memberships.keys()]) if (k.endsWith(`:${user.id}`)) this.memberships.delete(k);
        for (const f of this.factorsOf(user.id)) this.totp.delete(f.id);
        this.emit("user.deleted", { user: { id: user.id, email: user.email } });
        this.changes.emit();
        return noContent([{ name: "og_rt", value: "" }]);
      }
      case "GET /v1/me/sessions":
        return json(200, { data: this.activeSessions(user.id).map((s) => this.sessionJSON(s, session.id)) });
      case "DELETE /v1/me/sessions": {
        if (req.url.searchParams.get("except") === "current") {
          for (const s of this.activeSessions(user.id)) if (s.id !== session.id) this.revokeSession(s, "user_logout");
        } else {
          this.revokeAllForUser(user, "user_logout");
        }
        return noContent();
      }
      case "GET /v1/me/mfa": {
        const factors = this.factorsOf(user.id).filter((f) => f.verified).map((f) => this.factorJSON(f));
        const rc = this.recovery.get(user.id);
        if (rc) factors.push({ id: rc.factorId, type: "recovery_codes", name: null, verified: true, last_used_at: null, created_at: rc.createdAt });
        return json(200, { data: factors });
      }
      case "POST /v1/me/mfa/totp": {
        if (this.hasTotp(user.id)) return problem(409, "mfa_already_enrolled", "An authenticator app is already set up. Remove it first to add another.");
        for (const f of this.factorsOf(user.id)) if (!f.verified) this.totp.delete(f.id); // a fresh start replaces an unfinished one
        const secret = randomBytes(20);
        const f: TotpFactor = {
          id: crypto.randomUUID(),
          userId: user.id,
          name: typeof body["name"] === "string" && body["name"] ? body["name"] : "Authenticator app",
          secret,
          secretB32: base32(secret),
          verified: false,
          createdAt: iso(),
          lastUsedStep: -1,
          lastUsedAt: null,
        };
        this.totp.set(f.id, f);
        this.changes.emit();
        const label = encodeURIComponent(`Acme Tasks (sandbox):${user.email}`);
        return json(201, {
          factor_id: f.id,
          secret: f.secretB32,
          otpauth_uri: `otpauth://totp/${label}?secret=${f.secretB32}&issuer=${encodeURIComponent("Acme Tasks (sandbox)")}&algorithm=SHA1&digits=6&period=${TOTP_PERIOD}`,
        });
      }
      case "POST /v1/me/mfa/recovery-codes": {
        const totp = this.factorsOf(user.id).find((f) => f.verified);
        if (!totp) return problem(403, "mfa_not_enabled", "Turn on two-step verification first.");
        return json(200, { recovery_codes: this.newRecoveryCodes(user.id, this.recovery.get(user.id)?.factorId ?? crypto.randomUUID()) });
      }
      case "POST /v1/me/reauthenticate": {
        const method = str(body["method"]);
        let used: string;
        if (method === "password") {
          if (user.password === null || user.password !== str(body["password"])) return problem(401, "reauthentication_failed", "That didn't match. Try again.");
          used = "pwd";
        } else if (method === "totp" || method === "recovery_code") {
          if (!(await this.secondFactor(user.id, method, str(body["code"])))) return problem(401, "reauthentication_failed", "That didn't match. Try again.");
          used = "otp";
        } else {
          return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "method", message: "Must be password, totp or recovery_code." }]);
        }
        // Step-up: a fresh auth_time, and with a second factor, mfa in amr.
        session.authTime = nowS();
        for (const m of used === "otp" ? ["otp", "mfa"] : ["pwd"]) if (!session.amr.includes(m)) session.amr = [...session.amr, m];
        this.changes.emit();
        return this.tokens(session, user);
      }
      case "GET /v1/me/organizations": {
        const role = this.roleIn(this.acme.id, user.id);
        return json(200, { data: role ? [{ organization: this.orgJSON(this.acme), role }] : [] });
      }
      case "PUT /v1/me/organization": {
        const orgId = body["org_id"];
        if (orgId !== null && (typeof orgId !== "string" || !this.roleIn(orgId, user.id))) return problem(403, "forbidden", "You aren't a member of that organization.");
        session.orgId = orgId;
        this.changes.emit();
        return this.tokens(session, user);
      }
      case "GET /v1/me/identities":
        return json(200, { data: user.identities });
      case "GET /v1/me/connected-apps":
        return json(200, { data: [] });
      case "GET /v1/me/export":
        return json(200, {
          user: this.userJSON(user),
          sessions: this.activeSessions(user.id).map((s) => this.sessionJSON(s, session.id)),
          mfa_factors: this.factorsOf(user.id).filter((f) => f.verified).map((f) => this.factorJSON(f)),
          organizations: this.roleIn(this.acme.id, user.id) ? [{ organization: this.orgJSON(this.acme), role: this.roleIn(this.acme.id, user.id) }] : [],
          identities: user.identities,
        });
      case "POST /v1/me/password": {
        const next = str(body["new_password"]);
        if (user.password === null || user.password !== str(body["current_password"])) {
          return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "current_password", message: "That isn't your current password." }]);
        }
        if (next.length < 10) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "new_password", message: "Use at least 10 characters." }]);
        user.password = next;
        for (const s of this.activeSessions(user.id)) if (s.id !== session.id) this.revokeSession(s, "password_change");
        this.emit("password.changed", { user_id: user.id });
        return noContent();
      }
      case "POST /v1/me/email": {
        const next = str(body["new_email"]).trim().toLowerCase();
        if (!EMAIL_RE.test(next)) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "new_email", message: "Enter a valid email address." }]);
        if (user.password === null || user.password !== str(body["current_password"])) {
          return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "current_password", message: "That isn't your current password." }]);
        }
        this.mail(next, "Confirm your new email for Acme Tasks", `Open this link to make ${next} the address of your Acme Tasks account.`, {
          purpose: "change_email",
          userId: user.id,
          ttl: 86400,
          action: "verify_email",
          label: "Confirm my new email",
        });
        return accepted();
      }
    }

    let m = /^\/v1\/me\/sessions\/([^/]+)$/.exec(path);
    if (m && req.method === "DELETE") {
      const s = this.sessions.get(m[1] ?? "");
      if (!s || s.userId !== user.id || s.revokedAt !== null) return problem(404, "not_found", "There's no such session.");
      this.revokeSession(s, "user_logout");
      return noContent();
    }
    m = /^\/v1\/me\/mfa\/totp\/([^/]+)\/confirm$/.exec(path);
    if (m && req.method === "POST") {
      const f = this.totp.get(m[1] ?? "");
      if (!f || f.userId !== user.id) return problem(404, "not_found", "There's no such authenticator.");
      if (!(await this.checkTotp(f, str(body["code"])))) return problem(400, "invalid_mfa_code", "That code is incorrect. Check your authenticator app and try again.");
      const first = !this.hasTotp(user.id);
      f.verified = true;
      // Enrolling upgrades this session to two-step verified.
      for (const a of ["mfa", "otp"]) if (!session.amr.includes(a)) session.amr = [...session.amr, a];
      const codes = first ? this.newRecoveryCodes(user.id, crypto.randomUUID()) : undefined;
      this.emit("mfa.enrolled", { user_id: user.id, factor_id: f.id, type: "totp" });
      this.changes.emit();
      return json(200, { factor: this.factorJSON(f), ...(codes ? { recovery_codes: codes } : {}) });
    }
    m = /^\/v1\/me\/mfa\/([^/]+)$/.exec(path);
    if (m && req.method === "DELETE") {
      const id = m[1] ?? "";
      const f = this.totp.get(id);
      const rc = this.recovery.get(user.id);
      if ((!f || f.userId !== user.id) && rc?.factorId !== id) return problem(404, "not_found", "There's no such factor.");
      if (!recent()) return reauth();
      if (f) this.totp.delete(id);
      if (!this.hasTotp(user.id)) this.recovery.delete(user.id);
      this.emit("mfa.removed", { user_id: user.id, factor_id: id });
      this.changes.emit();
      return noContent();
    }
    m = /^\/v1\/me\/identities\/([^/]+)$/.exec(path);
    if (m && req.method === "DELETE") return problem(409, "last_identity", "This is your only way to sign in, so it can't be removed.");
    return problem(404, "not_found", "There's no such endpoint.");
  }

  // --- Admin API and revocation feed (API keys) ---------------------------------

  private async admin(req: SimRequest): Promise<SimResponse> {
    const key = /^Bearer\s+(.+)$/i.exec(req.headers.get("Authorization") ?? "")?.[1]?.trim();
    const scopes = key === this.operatorKey ? ["*"] : key === this.apiKey ? ["revocations:read", "sessions:write"] : null;
    if (!scopes) return problem(401, "unauthenticated", "Send an Admin API key in the Authorization header.");
    const need = (scope: string) => (scopes.includes("*") || scopes.includes(scope) ? null : problem(403, "insufficient_scope", `This API key lacks the ${scope} scope.`));
    const path = req.url.pathname;

    if (req.method === "GET" && path === "/v1/revocations") {
      const denied = need("revocations:read");
      if (denied) return denied;
      const now = Date.now();
      const sinceParam = req.url.searchParams.get("since");
      const since = Math.max(sinceParam ? Date.parse(sinceParam) || 0 : 0, now - ACCESS_TTL * 1000);
      const evs = this.revocations.filter((e) => e.at >= since);
      return json(200, {
        as_of: iso(now),
        access_token_ttl: ACCESS_TTL,
        sessions: evs.filter((e) => e.type === "session_revoked").map((e) => e.data),
        users: evs.filter((e) => e.type === "user_revoked").map((e) => e.data),
        global_valid_after: null,
        revoked_keys: [],
      });
    }
    if (req.method === "GET" && path === "/v1/revocations/stream") {
      const denied = need("revocations:read");
      if (denied) return denied;
      const last = Number(req.headers.get("Last-Event-ID"));
      const since = Math.max(Number.isFinite(last) && last > 0 ? last : 0, Date.now() - ACCESS_TTL * 1000);
      return {
        status: 200,
        headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-store" },
        stream: (write) => {
          write("retry: 2000\n\n");
          for (const ev of this.revocations) if (ev.at > since) write(this.sse(ev));
          const sub = (ev: RevocationEvent) => write(this.sse(ev));
          this.subscribers.add(sub);
          const ping = () => write(": ping\n\n");
          const beat = setInterval(ping, 15_000);
          // Background tabs throttle timers to about once a minute, which
          // would starve the heartbeat and make strict mode (60 s staleness
          // limit) refuse tokens on return. Ping as soon as the tab is back.
          const onVisible = () => document.visibilityState === "visible" && ping();
          document.addEventListener("visibilitychange", onVisible);
          return () => {
            clearInterval(beat);
            document.removeEventListener("visibilitychange", onVisible);
            this.subscribers.delete(sub);
          };
        },
      };
    }

    let m = /^\/v1\/admin\/users\/([^/]+)\/sessions$/.exec(path);
    if (m && req.method === "DELETE") {
      const denied = need("sessions:write");
      if (denied) return denied;
      const user = this.users.get(m[1] ?? "");
      if (!user) return problem(404, "not_found", "There's no such user.");
      this.revokeAllForUser(user, "admin");
      this.revokedAllAt = Date.now();
      return noContent();
    }
    m = /^\/v1\/admin\/orgs\/([^/]+)\/members\/([^/]+)$/.exec(path);
    if (m && (req.method === "PUT" || req.method === "DELETE")) {
      const denied = need("orgs:write");
      if (denied) return denied;
      const [orgId, userId] = [m[1] ?? "", m[2] ?? ""];
      if (orgId !== this.acme.id) return problem(404, "not_found", "There's no such organization.");
      if (!this.users.has(userId)) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "user_id", message: "No such user." }]);
      const k = `${orgId}:${userId}`;
      if (req.method === "PUT") {
        const role = str(parseBody(req)["role"]);
        if (!ROLE_PERMISSIONS[role]) return problem(422, "validation_failed", "Some fields are invalid.", [{ field: "role", message: "No such role." }]);
        const existed = this.memberships.has(k);
        this.memberships.set(k, role);
        this.emit(existed ? "org.member.updated" : "org.member.added", { org_id: orgId, user_id: userId, role });
        this.changes.emit();
        return noContent();
      }
      if (!this.memberships.delete(k)) return problem(404, "not_found", "That user isn't a member.");
      this.emit("org.member.removed", { org_id: orgId, user_id: userId });
      // Like Og-Auth: removing someone ends their sessions acting for the organization.
      for (const s of this.activeSessions(userId)) if (s.orgId === orgId) this.revokeSession(s, "policy");
      this.changes.emit();
      return noContent();
    }
    return problem(404, "not_found", "There's no such endpoint.");
  }

  // --- client credentials (M2M-2) ---------------------------------------------------

  private async clientCredentials(req: SimRequest): Promise<SimResponse> {
    const oauthError = (status: number, error: string, description: string, headers: Record<string, string> = {}): SimResponse => ({
      status,
      headers: { "Cache-Control": "no-store", ...headers },
      json: { error, error_description: description },
    });
    const form = new URLSearchParams(req.body);
    let id = form.get("client_id") ?? "";
    let secret = form.get("client_secret") ?? "";
    const basic = /^Basic\s+(.+)$/i.exec(req.headers.get("Authorization") ?? "")?.[1];
    if (basic) {
      try {
        const [u, p] = atob(basic).split(":", 2);
        id = decodeURIComponent(u ?? "");
        secret = decodeURIComponent(p ?? "");
      } catch {
        // falls through as a bad client
      }
    }
    if (id !== this.machine.clientId || secret !== this.machine.secret) {
      return oauthError(401, "invalid_client", "Client authentication failed.", { "WWW-Authenticate": 'Basic realm="og-auth"' });
    }
    if (form.get("grant_type") !== "client_credentials") return oauthError(400, "unauthorized_client", "Machine clients use the client_credentials grant only.");
    const asked = (form.get("scope") ?? "").split(" ").filter(Boolean);
    for (const s of asked) if (!this.machine.scopes.includes(s)) return oauthError(400, "invalid_scope", `The scope "${s}" is not allowed for this client.`);
    const scope = (asked.length ? asked : this.machine.scopes).join(" ");
    const now = nowS();
    const token = await signJwt(this.key, {
      iss: this.issuer,
      sub: this.machine.clientId,
      aud: this.machine.audience,
      client_id: this.machine.clientId,
      iat: now,
      exp: now + MACHINE_TTL,
      jti: crypto.randomUUID(),
      pid: this.projectId,
      scope,
    });
    return json(200, { access_token: token, token_type: "Bearer", expires_in: MACHINE_TTL, scope });
  }
}

/** A factor's code at a given time, for the sandbox's authenticator helper. */
export function codeFor(f: TotpFactor, at = Date.now()): Promise<string> {
  return totpCode(f.secret, currentStep(at));
}
