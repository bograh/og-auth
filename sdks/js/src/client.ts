import { errorFromResponse, networkError, OgAuthError } from "./errors";
import { creationOptions, credentialJSON, requestOptions } from "./webauthn";
import type {
  AuthState,
  MfaFactor,
  OgAuthOptions,
  PendingAction,
  Provider,
  PublicApp,
  Schemas,
  Session,
  SignInResult,
  TokenClaims,
  TotpEnrollment,
  User,
} from "./types";

/** Refresh this many seconds before the access token expires. */
const REFRESH_AHEAD_S = 60;
const CHANNEL = "og-auth";
const LOCK = "og-auth:refresh";

const socialErrors: Record<string, string> = {
  access_denied: "Sign-in was cancelled.",
  account_exists: "An account with this email already exists. Sign in with your password instead.",
  email_not_verified: "Your email address isn’t verified with that provider, so it can’t be used to sign in.",
  account_disabled: "This account has been disabled. Contact support.",
  sign_up_denied: "Sign-up isn’t available for this account.",
  sso_domain_not_allowed: "Your company’s sign-in vouched for an address outside its domain, so it can’t be used here.",
  sso_invalid_response: "Your company’s sign-in couldn’t be verified. Try again, or contact your IT team.",
  sso_no_email: "Your company’s sign-in didn’t share an email address. Contact your IT team.",
  sso_not_configured: "Single sign-on isn’t set up for this email domain.",
  sso_misconfigured: "Single sign-on is misconfigured. Contact your IT team.",
};

/** Decodes a JWT payload without verifying it. Verification is the API's job. */
export function decodeClaims(token: string): TokenClaims | null {
  try {
    const payload = token.split(".")[1];
    if (!payload) return null;
    const b64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes)) as TokenClaims;
  } catch {
    return null;
  }
}

type Listener = (state: AuthState) => void;
type ChannelMessage = { type: "token"; token: string } | { type: "signedOut" };

interface RequestOptions {
  method?: string;
  body?: unknown;
  /** Send the access token. */
  auth?: boolean;
  /** Send this specific access token (used while a session is being set up). */
  token?: string;
  /** Send cookies and the CSRF header (refresh and sign-out). */
  cookies?: boolean;
}

/**
 * Browser client for Og-Auth.
 *
 * The refresh token lives in an HttpOnly cookie the page cannot read; the
 * access token is kept in memory only, never in localStorage, so a script
 * injected into the page cannot steal a long-lived credential.
 */
export class OgAuthClient {
  readonly issuer: string;
  readonly appId: string;
  private readonly sessionCookie: string | undefined;

  private state: AuthState = { status: "loading", user: null, claims: null };
  private listeners = new Set<Listener>();
  private accessToken: string | null = null;
  private csrfToken: string | null = null;
  private refreshing: Promise<string | null> | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private channel: BroadcastChannel | undefined;
  private started: Promise<PendingAction | null> | null = null;
  private readonly fetchImpl: typeof fetch;

  constructor(options: OgAuthOptions) {
    if (!options.issuer || !options.appId) throw new Error("OgAuth: `issuer` and `appId` are required.");
    this.issuer = options.issuer.replace(/\/+$/, "");
    this.appId = options.appId;
    this.fetchImpl = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.sessionCookie = options.sessionCookie;
  }

  /**
   * Mirrors the access token into a first-party cookie, so a server that
   * renders pages (Next.js) can read the session. Off unless
   * `sessionCookie` is set. The cookie holds only the short-lived access
   * token, never the refresh token.
   */
  private syncCookie(token: string | null, exp?: number): void {
    if (!this.sessionCookie || typeof document === "undefined") return;
    const secure = location.protocol === "https:" ? "; Secure" : "";
    document.cookie = token
      ? `${this.sessionCookie}=${token}; Path=/; SameSite=Lax; Max-Age=${Math.max(0, Math.floor((exp ?? 0) - Date.now() / 1000))}${secure}`
      : `${this.sessionCookie}=; Path=/; SameSite=Lax; Max-Age=0${secure}`;
  }

  // --- state -------------------------------------------------------------

  getState(): AuthState {
    return this.state;
  }

  /** Calls `listener` on every state change. Returns an unsubscribe function. */
  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private setState(next: AuthState): void {
    this.state = next;
    for (const l of this.listeners) l(next);
  }

  // --- lifecycle ---------------------------------------------------------

  /**
   * Restores the session and handles any action in the page URL (an emailed
   * link or a social sign-in redirect). Safe to call more than once, and a
   * no-op on the server.
   */
  start(): Promise<PendingAction | null> {
    // Reopen cross-tab messaging if stop() closed it (React StrictMode
    // mounts, unmounts and mounts again).
    if (typeof window !== "undefined") this.openChannel();
    this.started ??= this.doStart();
    return this.started;
  }

  private async doStart(): Promise<PendingAction | null> {
    if (typeof window === "undefined") return null;
    this.openChannel();
    const action = await this.consumeUrlAction();
    // A reset or MFA step is about to replace the session; don't restore first.
    if (action?.type !== "reset_password" && action?.type !== "mfa" && action?.type !== "signed_in") {
      await this.refresh();
    }
    if (this.state.status === "loading") this.setState({ status: "signedOut", user: null, claims: null });
    return action;
  }

  /** Stops timers and cross-tab messaging. */
  stop(): void {
    clearTimeout(this.timer);
    this.channel?.close();
    this.channel = undefined;
  }

  private openChannel(): void {
    if (typeof BroadcastChannel === "undefined" || this.channel) return;
    this.channel = new BroadcastChannel(`${CHANNEL}:${this.appId}`);
    this.channel.onmessage = (ev: MessageEvent<ChannelMessage>) => {
      if (ev.data.type === "signedOut") {
        this.clearSession();
      } else if (ev.data.type === "token") {
        // Another tab refreshed: adopt its token instead of rotating again,
        // but only if it outlives ours. Messages can arrive late, and an
        // older token must never replace a newer one.
        const theirs = decodeClaims(ev.data.token);
        if (theirs && theirs.exp > (this.state.claims?.exp ?? 0)) {
          // If the token turns out to be unusable, keep what we have.
          this.adopt(ev.data.token, false).catch(() => undefined);
        }
      }
    };
  }

  private async consumeUrlAction(): Promise<PendingAction | null> {
    const url = new URL(window.location.href);
    const action = url.searchParams.get("og_action");
    const token = url.searchParams.get("og_token");
    const error = url.searchParams.get("og_error");
    const silent = url.searchParams.get("og_prompt") === "none";
    if (!action && !error) return null;

    // Tokens must not linger in the address bar, history or Referer headers.
    for (const p of ["og_action", "og_token", "og_error", "og_prompt"]) url.searchParams.delete(p);
    window.history.replaceState(window.history.state, "", url.toString());

    if (error) {
      return { type: "error", code: error, message: socialErrors[error] ?? "Sign-in didn’t complete. Try again." };
    }
    if (action === "verify_email" && token) {
      try {
        await this.verifyEmail(token);
        return { type: "email_verified" };
      } catch (err) {
        const e = err as OgAuthError;
        return { type: "error", code: e.code, message: e.message };
      }
    }
    if (action === "reset_password" && token) return { type: "reset_password", token };
    if (action === "mfa" && token) return { type: "mfa", mfaToken: token };
    if (action === "mfa_enroll" && token) return { type: "mfa_enroll", mfaToken: token };
    if (action === "accept_invitation" && token) return { type: "accept_invitation", token };
    if (action === "authorize" && token) return silent ? { type: "authorize", requestId: token, silent: true } : { type: "authorize", requestId: token };
    if (action === "identity_linked") return { type: "identity_linked" };
    if (action === "magic_link" && token) {
      try {
        const res = await this.request<Schemas["AuthResult"]>("/v1/signin/magic-link/verify", { body: { app_id: this.appId, token } });
        if (res.status === "mfa_required") return { type: "mfa", mfaToken: res.mfa_token };
        if (res.status === "mfa_enrollment_required") return { type: "mfa_enroll", mfaToken: res.mfa_token };
        await this.finishSignIn(res);
        return { type: "signed_in" };
      } catch (err) {
        const e = err as OgAuthError;
        return { type: "error", code: e.code, message: e.message };
      }
    }
    return null; // "signed_in": the refresh cookie is set; start() restores the session
  }

  // --- HTTP --------------------------------------------------------------

  private async request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = {};
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (opts.token) {
      headers["Authorization"] = `Bearer ${opts.token}`;
    } else if (opts.auth) {
      const token = await this.getToken();
      if (!token) throw new OgAuthError(401, "unauthenticated", "Sign in to continue.");
      headers["Authorization"] = `Bearer ${token}`;
    }
    if (opts.cookies && this.csrfToken) headers["X-CSRF-Token"] = this.csrfToken;

    let res: Response;
    try {
      res = await this.fetchImpl(this.issuer + path, {
        method: opts.method ?? (opts.body === undefined ? "GET" : "POST"),
        headers,
        // Cookies are always included: sign-in responses set the refresh cookie.
        credentials: "include",
        ...(opts.body === undefined ? {} : { body: JSON.stringify(opts.body) }),
      });
    } catch {
      throw networkError();
    }
    if (!res.ok) throw await errorFromResponse(res);
    if (res.status === 204) return undefined as T;
    // 202 may carry a body (a sign-in code token) or none (sign-up).
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  private async ensureCsrf(): Promise<void> {
    if (this.csrfToken) return;
    const res = await this.request<Schemas["CsrfTokenResponse"]>("/v1/csrf");
    this.csrfToken = res.csrf_token;
  }

  // --- tokens ------------------------------------------------------------

  /**
   * Returns a valid access token, refreshing first if it is about to
   * expire, or null when signed out. Use this, or `fetch`, to call your API.
   */
  async getToken(): Promise<string | null> {
    const exp = this.state.claims?.exp;
    if (this.accessToken && exp && exp - Date.now() / 1000 > 5) return this.accessToken;
    if (this.state.status === "signedOut") return null;
    return this.refresh();
  }

  /** Rotates the refresh token. Concurrent callers share one request. */
  refresh(): Promise<string | null> {
    this.refreshing ??= this.doRefresh().finally(() => {
      this.refreshing = null;
    });
    return this.refreshing;
  }

  private async doRefresh(): Promise<string | null> {
    const tokenBefore = this.accessToken;
    const run = async (): Promise<string | null> => {
      // Another tab may have refreshed, and broadcast its token, while this
      // one waited for the lock: use that instead of rotating again.
      const exp = this.state.claims?.exp;
      if (this.accessToken && this.accessToken !== tokenBefore && exp && exp - Date.now() / 1000 > REFRESH_AHEAD_S) {
        return this.accessToken;
      }
      try {
        await this.ensureCsrf();
        const tokens = await this.request<Schemas["AuthTokens"]>("/v1/token/refresh", { method: "POST", cookies: true });
        await this.adopt(tokens.access_token, true);
        return tokens.access_token;
      } catch (err) {
        const e = err as OgAuthError;
        if (e.status === 401 || e.status === 403) {
          this.clearSession(); // the session is over
          return null;
        }
        // Network trouble or a server error: keep the session and retry soon.
        if (this.accessToken) this.schedule(15);
        else if (this.state.status === "loading") this.setState({ status: "signedOut", user: null, claims: null });
        return this.accessToken;
      }
    };
    // One tab refreshes at a time (SDK-JS-2). Without the Web Locks API the
    // server's short grace window for rotated tokens covers the race.
    const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
    return locks ? locks.request(LOCK, run) : run();
  }

  /** Installs an access token and loads the user it belongs to. */
  private async adopt(token: string, broadcast: boolean): Promise<void> {
    const claims = decodeClaims(token);
    if (!claims) return;
    this.accessToken = token;
    let user = this.state.user;
    if (!user || user.id !== claims.sub) {
      user = await this.request<User>("/v1/me", { token });
    }
    this.setState({ status: "signedIn", user, claims });
    this.syncCookie(token, claims.exp);
    this.schedule(claims.exp - Date.now() / 1000 - REFRESH_AHEAD_S);
    if (broadcast) this.channel?.postMessage({ type: "token", token } satisfies ChannelMessage);
  }

  private schedule(inSeconds: number): void {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => void this.refresh(), Math.max(inSeconds, 1) * 1000);
  }

  private clearSession(): void {
    clearTimeout(this.timer);
    this.accessToken = null;
    this.syncCookie(null);
    if (this.state.status !== "signedOut") this.setState({ status: "signedOut", user: null, claims: null });
  }

  private async finishSignIn(tokens: Schemas["AuthTokens"]): Promise<User> {
    await this.adopt(tokens.access_token, true);
    return this.state.user as User;
  }

  /**
   * `fetch` for your own API: attaches the access token and, if the API
   * answers 401, refreshes once and retries (SDK-JS-3).
   */
  async fetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
    const send = async (token: string | null): Promise<Response> => {
      const headers = new Headers(init.headers);
      if (token) headers.set("Authorization", `Bearer ${token}`);
      return this.fetchImpl(input, { ...init, headers });
    };
    const res = await send(await this.getToken());
    if (res.status !== 401 || this.state.status !== "signedIn") return res;
    this.accessToken = null; // force a real refresh
    const fresh = await this.refresh();
    return fresh ? send(fresh) : res;
  }

  // --- sign-up and sign-in -----------------------------------------------

  /** Registers an account. The user must confirm their email before signing in. */
  signUp(input: { email: string; password: string; displayName?: string }): Promise<void> {
    return this.request("/v1/signup", {
      body: {
        app_id: this.appId,
        email: input.email,
        password: input.password,
        ...(input.displayName ? { display_name: input.displayName } : {}),
      },
    });
  }

  async signIn(input: { email: string; password: string }): Promise<SignInResult> {
    const res = await this.request<Schemas["AuthResult"]>("/v1/signin/password", {
      body: { app_id: this.appId, email: input.email, password: input.password },
    });
    return this.signInResult(res);
  }

  /**
   * Sends a one-time sign-in code by email, or by SMS to a verified number.
   * Returns the code token to pass to verifySignInCode; the answer is the
   * same whether or not an account exists.
   */
  async requestSignInCode(to: { email: string } | { phone: string }): Promise<string> {
    const res = await this.request<{ code_token: string }>("/v1/signin/code", { body: { app_id: this.appId, ...to } });
    return res.code_token;
  }

  /** Signs in with the six-digit code. An emailed code to a new address creates the account. */
  async verifySignInCode(codeToken: string, code: string): Promise<SignInResult> {
    const res = await this.request<Schemas["AuthResult"]>("/v1/signin/code/verify", {
      body: { app_id: this.appId, code_token: codeToken, code },
    });
    return this.signInResult(res);
  }

  /** Texts a code to add a phone number for SMS sign-in (needs a recent sign-in). */
  async addPhone(phone: string): Promise<string> {
    return (await this.request<{ code_token: string }>("/v1/me/phone", { body: { phone }, auth: true })).code_token;
  }

  /** Confirms the phone number with the texted code. */
  verifyPhone(codeToken: string, code: string): Promise<User> {
    return this.request("/v1/me/phone/verify", { body: { code_token: codeToken, code }, auth: true });
  }

  private async signInResult(res: Schemas["AuthResult"]): Promise<SignInResult> {
    if (res.status === "mfa_required") return { status: "mfaRequired", mfaToken: res.mfa_token, factors: res.factors };
    if (res.status === "mfa_enrollment_required") return { status: "mfaEnrollmentRequired", mfaToken: res.mfa_token };
    return { status: "signedIn", user: await this.finishSignIn(res) };
  }

  /**
   * Starts setting up an authenticator app when sign-in answered
   * `mfaEnrollmentRequired` (an MFA policy applies). Show the secret, or
   * `otpauth_uri` as a QR code, then call completeMfaEnrollment.
   */
  beginMfaEnrollment(mfaToken: string, name?: string): Promise<TotpEnrollment> {
    return this.request("/v1/mfa/enrollment/totp", { body: { mfa_token: mfaToken, ...(name ? { name } : {}) } });
  }

  /**
   * Confirms the authenticator. The session now exists; show the recovery
   * codes, then call `finish()` to enter the signed-in state. (Doing it in
   * that order keeps the codes on screen in apps that hide the sign-in form
   * as soon as someone is signed in.)
   */
  async completeMfaEnrollment(mfaToken: string, factorId: string, code: string): Promise<{ recoveryCodes: string[]; finish: () => Promise<User> }> {
    const res = await this.request<Schemas["MfaEnrollmentComplete"]>("/v1/mfa/enrollment/totp/confirm", {
      body: { mfa_token: mfaToken, factor_id: factorId, code },
    });
    return { recoveryCodes: res.recovery_codes, finish: () => this.finishSignIn(res) };
  }

  /**
   * The passkey alternative to beginMfaEnrollment: creates a passkey as the
   * required second factor. Like completeMfaEnrollment, show the recovery
   * codes (if any), then call `finish()`.
   */
  async enrollPasskeyForSignIn(mfaToken: string, name?: string): Promise<{ recoveryCodes: string[]; finish: () => Promise<User> }> {
    const begin = await this.request<{ challenge_id: string; options: Record<string, unknown> }>("/v1/mfa/enrollment/passkey", {
      body: { mfa_token: mfaToken, ...(name ? { name } : {}) },
    });
    const cred = (await navigator.credentials.create({ publicKey: creationOptions(begin.options) })) as PublicKeyCredential | null;
    if (!cred) throw new OgAuthError(0, "passkey_cancelled", "Passkey creation was cancelled.");
    const res = await this.request<Schemas["MfaEnrollmentComplete"]>("/v1/mfa/enrollment/passkey/confirm", {
      body: { mfa_token: mfaToken, challenge_id: begin.challenge_id, credential: credentialJSON(cred) },
    });
    return { recoveryCodes: res.recovery_codes, finish: () => this.finishSignIn(res) };
  }

  /** Completes sign-in with an authenticator or recovery code. */
  async verifyMfa(input: { mfaToken: string; code: string; method?: "totp" | "recovery_code" }): Promise<User> {
    const tokens = await this.request<Schemas["AuthTokens"]>("/v1/mfa/challenge/verify", {
      body: { mfa_token: input.mfaToken, code: input.code, method: input.method ?? "totp" },
    });
    return this.finishSignIn(tokens);
  }

  /** Emails a single-use sign-in link (signs the person up if the address is new). */
  requestMagicLink(email: string): Promise<void> {
    return this.request("/v1/signin/magic-link", { body: { app_id: this.appId, email } });
  }

  /** Signs in with a passkey, letting the browser offer any saved for this site. */
  async signInWithPasskey(): Promise<SignInResult> {
    const begin = await this.request<{ challenge_id: string; options: Record<string, unknown> }>("/v1/webauthn/login/begin", { body: { app_id: this.appId } });
    const cred = (await navigator.credentials.get({ publicKey: requestOptions(begin.options) })) as PublicKeyCredential | null;
    if (!cred) throw new OgAuthError(0, "passkey_cancelled", "No passkey was chosen.");
    const res = await this.request<Schemas["AuthResult"]>("/v1/webauthn/login/finish", { body: { challenge_id: begin.challenge_id, credential: credentialJSON(cred) } });
    return this.signInResult(res);
  }

  /** Completes a pending MFA step with a passkey. */
  async verifyMfaWithPasskey(mfaToken: string): Promise<User> {
    const begin = await this.request<{ challenge_id: string; options: Record<string, unknown> }>("/v1/mfa/challenge/webauthn", { body: { mfa_token: mfaToken } });
    const cred = (await navigator.credentials.get({ publicKey: requestOptions(begin.options) })) as PublicKeyCredential | null;
    if (!cred) throw new OgAuthError(0, "passkey_cancelled", "No passkey was chosen.");
    const tokens = await this.request<Schemas["AuthTokens"]>("/v1/mfa/challenge/verify", {
      body: { mfa_token: mfaToken, method: "webauthn", challenge_id: begin.challenge_id, credential: credentialJSON(cred) },
    });
    return this.finishSignIn(tokens);
  }

  /** The URL that starts sign-in with a social provider. */
  socialSignInUrl(provider: Provider, redirectUri: string): string {
    const q = new URLSearchParams({ app_id: this.appId, redirect_uri: redirectUri });
    return `${this.issuer}/v1/oauth/${encodeURIComponent(provider)}/authorize?${q.toString()}`;
  }

  /** Sends the browser to a social provider. `redirectUri` must be registered on the app. */
  signInWith(provider: Provider, redirectUri: string = window.location.origin + window.location.pathname): void {
    window.location.assign(this.socialSignInUrl(provider, redirectUri));
  }

  async signOut(): Promise<void> {
    const token = this.accessToken;
    this.clearSession();
    this.channel?.postMessage({ type: "signedOut" } satisfies ChannelMessage);
    try {
      await this.ensureCsrf();
      const headers: Record<string, string> = { "X-CSRF-Token": this.csrfToken ?? "" };
      if (token) headers["Authorization"] = `Bearer ${token}`;
      await this.fetchImpl(`${this.issuer}/v1/signout`, { method: "POST", credentials: "include", headers });
    } catch {
      // Signed out locally either way; the server session ends at expiry.
    }
  }

  /** What a sign-in screen needs to know: the app's name and social providers. */
  getApp(): Promise<PublicApp> {
    return this.request(`/v1/apps/${this.appId}`);
  }

  // --- email and password flows ------------------------------------------

  verifyEmail(token: string): Promise<void> {
    return this.request("/v1/email/verify", { body: { token } });
  }

  resendVerification(email: string): Promise<void> {
    return this.request("/v1/email/verify/resend", { body: { app_id: this.appId, email } });
  }

  forgotPassword(email: string): Promise<void> {
    return this.request("/v1/password/forgot", { body: { app_id: this.appId, email } });
  }

  resetPassword(token: string, newPassword: string): Promise<void> {
    return this.request("/v1/password/reset", { body: { token, new_password: newPassword } });
  }

  // --- the signed-in user ------------------------------------------------

  async reloadUser(): Promise<User> {
    const user = await this.request<User>("/v1/me", { auth: true });
    this.setState({ ...this.state, user });
    return user;
  }

  async updateProfile(patch: Schemas["UpdateMeRequest"]): Promise<User> {
    const user = await this.request<User>("/v1/me", { method: "PATCH", body: patch, auth: true });
    this.setState({ ...this.state, user });
    return user;
  }

  /** Changes the password and signs out the user's other devices. */
  changePassword(currentPassword: string, newPassword: string): Promise<void> {
    return this.request("/v1/me/password", { body: { current_password: currentPassword, new_password: newPassword }, auth: true });
  }

  async listSessions(): Promise<Session[]> {
    return (await this.request<Schemas["SessionList"]>("/v1/me/sessions", { auth: true })).data;
  }

  revokeSession(sessionId: string): Promise<void> {
    return this.request(`/v1/me/sessions/${sessionId}`, { method: "DELETE", auth: true });
  }

  /** Signs out every other device. */
  revokeOtherSessions(): Promise<void> {
    return this.request("/v1/me/sessions?except=current", { method: "DELETE", auth: true });
  }

  async listMfaFactors(): Promise<MfaFactor[]> {
    return (await this.request<Schemas["MfaFactorList"]>("/v1/me/mfa", { auth: true })).data;
  }

  enrollTotp(name?: string): Promise<TotpEnrollment> {
    return this.request("/v1/me/mfa/totp", { body: name ? { name } : {}, auth: true });
  }

  /** Activates an authenticator. Returns recovery codes the first time MFA is turned on. */
  async confirmTotp(factorId: string, code: string): Promise<string[] | undefined> {
    const res = await this.request<Schemas["TotpConfirmation"]>(`/v1/me/mfa/totp/${factorId}/confirm`, { body: { code }, auth: true });
    // Enrolling upgrades the session to MFA; get a token that says so.
    this.accessToken = null;
    await this.refresh();
    await this.reloadUser();
    return res.recovery_codes;
  }

  /** Adds a passkey to the account. Returns recovery codes the first time a second factor is added. */
  async registerPasskey(name?: string): Promise<string[] | undefined> {
    const begin = await this.request<{ challenge_id: string; options: Record<string, unknown> }>("/v1/webauthn/register/begin", { body: name ? { name } : {}, auth: true });
    const cred = (await navigator.credentials.create({ publicKey: creationOptions(begin.options) })) as PublicKeyCredential | null;
    if (!cred) throw new OgAuthError(0, "passkey_cancelled", "Passkey creation was cancelled.");
    const res = await this.request<Schemas["TotpConfirmation"]>("/v1/webauthn/register/finish", {
      body: { challenge_id: begin.challenge_id, credential: credentialJSON(cred) },
      auth: true,
    });
    await this.reloadUser();
    return res.recovery_codes;
  }

  /** Confirms it's still the user (step-up), refreshing auth_time for sensitive actions. */
  async reauthenticate(proof: { password: string } | { totp: string } | { recoveryCode: string }): Promise<void> {
    const body =
      "password" in proof ? { method: "password", password: proof.password } : "totp" in proof ? { method: "totp", code: proof.totp } : { method: "recovery_code", code: proof.recoveryCode };
    const tokens = await this.request<Schemas["AuthTokens"]>("/v1/me/reauthenticate", { body, auth: true });
    await this.adopt(tokens.access_token, true);
  }

  async listIdentities(): Promise<Schemas["Identity"][]> {
    return (await this.request<Schemas["IdentityList"]>("/v1/me/identities", { auth: true })).data;
  }

  unlinkIdentity(identityId: string): Promise<void> {
    return this.request(`/v1/me/identities/${identityId}`, { method: "DELETE", auth: true });
  }

  /** Starts linking a social account; the browser comes back with og_action=identity_linked. */
  async linkIdentity(provider: Provider, redirectUri: string = window.location.origin + window.location.pathname): Promise<void> {
    const res = await this.request<{ authorization_url: string }>(`/v1/me/identities/${provider}/link`, { body: { redirect_uri: redirectUri }, auth: true });
    window.location.assign(res.authorization_url);
  }

  async listOrganizations(): Promise<Schemas["MyOrganization"][]> {
    return (await this.request<Schemas["MyOrganizationList"]>("/v1/me/organizations", { auth: true })).data;
  }

  /** Chooses the organization the session acts for (null for none); the new token carries its roles. */
  async switchOrganization(orgId: string | null): Promise<void> {
    const tokens = await this.request<Schemas["AuthTokens"]>("/v1/me/organization", { method: "PUT", body: { org_id: orgId }, auth: true });
    await this.adopt(tokens.access_token, true);
  }

  acceptInvitation(token: string): Promise<Schemas["Organization"]> {
    return this.request("/v1/me/invitations/accept", { body: { token }, auth: true });
  }

  /**
   * Starts single sign-on (SAML) for a work email: the browser goes to the
   * company's identity provider and comes back signed in
   * (og_action=signed_in), as with social sign-in.
   */
  async signInWithSSO(email: string, redirectUri: string = window.location.origin + window.location.pathname): Promise<void> {
    const res = await this.request<{ authorization_url: string }>("/v1/sso/start", { body: { app_id: this.appId, email, redirect_uri: redirectUri } });
    window.location.assign(res.authorization_url);
  }

  /** Describes a third-party app's pending sign-in request (portal apps). */
  getAuthorizationRequest(requestId: string): Promise<Schemas["AuthorizationRequest"]> {
    return this.request(`/v1/oauth2/requests/${encodeURIComponent(requestId)}`, { auth: true });
  }

  /**
   * Approves or denies a third-party app's request and returns where to
   * send the browser: back to the app, with a code or `access_denied`.
   */
  async decideAuthorization(requestId: string, approve: boolean): Promise<string> {
    const res = await this.request<{ redirect_to: string }>(`/v1/oauth2/requests/${encodeURIComponent(requestId)}/decision`, {
      body: { approve },
      auth: true,
    });
    return res.redirect_to;
  }

  /**
   * Ends a silent (prompt=none) request when nobody is signed in, and
   * returns where to send the browser: the app, with login_required.
   */
  async failSilentAuthorization(requestId: string): Promise<string> {
    const res = await this.request<{ redirect_to: string }>(`/v1/oauth2/requests/${encodeURIComponent(requestId)}/silent-failure`, { body: {} });
    return res.redirect_to;
  }

  /** Third-party apps the user has signed in to. */
  async listConnectedApps(): Promise<Schemas["ConnectedApp"][]> {
    return (await this.request<Schemas["ConnectedAppList"]>("/v1/me/connected-apps", { auth: true })).data;
  }

  /** Withdraws a third-party app's access and signs it out. */
  disconnectApp(appId: string): Promise<void> {
    return this.request(`/v1/me/connected-apps/${encodeURIComponent(appId)}`, { method: "DELETE", auth: true });
  }

  /** Everything Og-Auth holds about the user (GDPR). */
  exportMyData(): Promise<Record<string, unknown>> {
    return this.request("/v1/me/export", { auth: true });
  }

  /** Signs out every device, this one included. */
  async revokeAllSessions(): Promise<void> {
    await this.request("/v1/me/sessions", { method: "DELETE", auth: true });
    this.clearSession();
  }

  changeEmail(newEmail: string, currentPassword: string): Promise<void> {
    return this.request("/v1/me/email", { body: { new_email: newEmail, current_password: currentPassword }, auth: true });
  }

  async deleteAccount(): Promise<void> {
    await this.request("/v1/me", { method: "DELETE", auth: true });
    this.clearSession();
  }

  regenerateRecoveryCodes(): Promise<{ recovery_codes: string[] }> {
    return this.request("/v1/me/mfa/recovery-codes", { method: "POST", auth: true });
  }

  removeMfaFactor(factorId: string): Promise<void> {
    return this.request(`/v1/me/mfa/${factorId}`, { method: "DELETE", auth: true });
  }
}

/** Creates the client. Call `start()` once the page has loaded. */
export function createOgAuth(options: OgAuthOptions): OgAuthClient {
  return new OgAuthClient(options);
}
