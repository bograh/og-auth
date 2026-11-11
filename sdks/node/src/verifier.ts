/** Errors from verify(). Check `code`. */
export class OgAuthVerifyError extends Error {
  readonly code: "invalid_token" | "revoked" | "revocation_unavailable";
  constructor(code: OgAuthVerifyError["code"], message: string) {
    super(message);
    this.name = "OgAuthVerifyError";
    this.code = code;
  }
}

export interface Claims {
  /** User ID. */
  sub: string;
  /** App ID the token was issued for. */
  aud: string;
  /** Session ID: the unit of revocation. Empty on machine tokens. */
  sid: string;
  /** Set on machine tokens (client credentials): the machine app's ID, also `sub`. */
  clientId?: string;
  /** Granted scopes: a machine client's, or those a user granted a third-party app. */
  scopes: string[];
  jti?: string;
  iat: number;
  exp: number;
  authTime: number;
  amr: string[];
  /** "aal2" after a second factor, else "aal1". */
  acr?: string;
  roles: string[];
  permissions: string[];
  orgId?: string;
  /** Set when an operator is impersonating the user. */
  actorId?: string;
  /** The project the user belongs to (multi-project tenancy). */
  projectId?: string;
  /** Claims added by the project's pre_token hook. */
  custom: Record<string, unknown>;
}

const STANDARD_CLAIMS = new Set(["iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "auth_time", "amr", "acr", "org_id", "roles", "perms", "act", "pid", "scope", "client_id"]);

export interface VerifierOptions {
  /** Your Og-Auth server, e.g. https://auth.example.com. */
  issuer: string;
  /** The app ID tokens must be issued for. Required unless `anyAudience`. */
  audience?: string;
  anyAudience?: boolean;
  /**
   * Also accept client credentials tokens (M2M-2): a machine app acting for
   * itself, with no user or session. Off by default, so an API for users
   * never mistakes a service for a user. Check `clientId` and `scopes`.
   */
  acceptMachineTokens?: boolean;
  /** Reject revoked sessions within seconds (needs `apiKey` with revocations:read). */
  strict?: boolean;
  apiKey?: string;
  /** Keep accepting tokens when the revocation feed is unreachable. Default false. */
  failOpen?: boolean;
  /** How long strict mode tolerates losing contact, in ms. Default 60 000. */
  maxStalenessMs?: number;
  /** Clock skew tolerated on expiry, in seconds. Default 5. */
  leewaySeconds?: number;
  fetch?: typeof fetch;
  /** Called with operational warnings. Default: silent. */
  onWarning?: (message: string) => void;
}

interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  x?: string;
  y?: string;
}

const JWKS_TTL_MS = 5 * 60_000;
const JWKS_MIN_INTERVAL_MS = 10_000;
const POLL_MS = 15_000;
const STREAM_IDLE_MS = 45_000;
const enc = new TextEncoder();

function b64urlBytes(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlJSON(s: string): unknown {
  return JSON.parse(new TextDecoder().decode(b64urlBytes(s)));
}

interface KeyEntry {
  alg: "EdDSA" | "ES256";
  key: CryptoKey;
}

async function importKey(jwk: Jwk): Promise<KeyEntry | null> {
  try {
    if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x) {
      const key = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: jwk.x }, { name: "Ed25519" }, false, ["verify"]);
      return { alg: "EdDSA", key };
    }
    if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.x && jwk.y) {
      const key = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return { alg: "ES256", key };
    }
  } catch {
    // unusable key: skip it rather than fail the whole set
  }
  return null;
}

/**
 * Verifies Og-Auth access tokens locally. Create one per process with
 * `createVerifier` and reuse it.
 */
export class Verifier {
  private readonly opts: Required<Pick<VerifierOptions, "maxStalenessMs" | "leewaySeconds">> & VerifierOptions;
  private readonly issuer: string;
  private readonly fetchImpl: typeof fetch;
  private keys = new Map<string, KeyEntry>();
  private revokedKeys = new Set<string>();
  private fetchedAt = 0;
  private lastTry = 0;
  private fetching: Promise<void> | null = null;

  // strict mode state
  private sessions = new Map<string, number>(); // sid -> drop-after (ms)
  private users = new Map<string, number>(); // sub -> tokens valid after (s)
  private globalValidAfter = 0; // seconds
  private retentionMs = 3_600_000;
  private lastSync = 0;
  private asOf: string | undefined;
  private lastEventId: string | undefined;
  private abort = new AbortController();

  constructor(options: VerifierOptions) {
    if (!/^https?:\/\/[^/]+/.test(options.issuer ?? "")) throw new Error("og-auth: `issuer` must be the http(s) URL of your Og-Auth server");
    if (!options.audience && !options.anyAudience) throw new Error("og-auth: `audience` (your app ID) is required; set anyAudience to accept every app");
    if (options.strict && !options.apiKey) throw new Error("og-auth: strict mode needs `apiKey` with the revocations:read scope");
    this.opts = { maxStalenessMs: 60_000, leewaySeconds: 5, ...options };
    this.issuer = options.issuer.replace(/\/+$/, "");
    this.fetchImpl = options.fetch ?? ((i, init) => globalThis.fetch(i, init));
  }

  /** Loads keys (and, in strict mode, the revocation list). Called by createVerifier. */
  async start(): Promise<void> {
    await this.loadKeys();
    if (this.opts.strict) {
      try {
        await this.sync();
      } catch (err) {
        if (!this.opts.failOpen) throw err;
      }
      void this.run();
    }
  }

  /** Stops background work. */
  close(): void {
    this.abort.abort();
  }

  private warn(msg: string): void {
    this.opts.onWarning?.(msg);
  }

  private loadKeys(): Promise<void> {
    this.fetching ??= (async () => {
      this.lastTry = Date.now();
      try {
        const res = await this.fetchImpl(`${this.issuer}/.well-known/jwks.json`);
        if (!res.ok) throw new Error(`og-auth: fetching JWKS returned ${res.status}`);
        const doc = (await res.json()) as { keys?: Jwk[] };
        const next = new Map<string, KeyEntry>();
        for (const jwk of doc.keys ?? []) {
          if (!jwk.kid || this.revokedKeys.has(jwk.kid) || (jwk.use && jwk.use !== "sig")) continue;
          const entry = await importKey(jwk);
          if (entry) next.set(jwk.kid, entry);
        }
        if (next.size === 0) throw new Error("og-auth: JWKS contains no usable keys");
        this.keys = next;
        this.fetchedAt = Date.now();
      } finally {
        this.fetching = null;
      }
    })();
    return this.fetching;
  }

  private async key(kid: string): Promise<KeyEntry | undefined> {
    const cached = this.keys.get(kid);
    const canTry = Date.now() - this.lastTry > JWKS_MIN_INTERVAL_MS;
    if (cached) {
      if (Date.now() - this.fetchedAt > JWKS_TTL_MS && canTry) this.loadKeys().catch(() => undefined);
      return cached;
    }
    if (!canTry) return undefined;
    await this.loadKeys().catch(() => undefined);
    return this.keys.get(kid);
  }

  /** Verifies a token and returns its claims, or throws OgAuthVerifyError. No network calls on the hot path. */
  async verify(token: string): Promise<Claims> {
    const invalid = () => new OgAuthVerifyError("invalid_token", "The access token is invalid, expired or revoked.");
    if (typeof token !== "string" || token.length === 0 || token.length > 8192) throw invalid();
    const parts = token.split(".");
    if (parts.length !== 3) throw invalid();
    const [h, p, s] = parts as [string, string, string];
    let header: { alg?: string; kid?: string; typ?: string };
    let payload: Record<string, unknown>;
    let sig: Uint8Array<ArrayBuffer>;
    try {
      header = b64urlJSON(h) as typeof header;
      payload = b64urlJSON(p) as Record<string, unknown>;
      sig = b64urlBytes(s);
    } catch {
      throw invalid();
    }
    if (header.typ !== "at+jwt" || !header.kid) throw invalid();
    const entry = await this.key(header.kid);
    // The algorithm comes from the trusted key; the header must agree.
    if (!entry || entry.alg !== header.alg || this.revokedKeys.has(header.kid)) throw invalid();
    const data = enc.encode(`${h}.${p}`);
    const ok =
      entry.alg === "EdDSA"
        ? await crypto.subtle.verify({ name: "Ed25519" }, entry.key, sig, data)
        : sig.length === 64 && (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, entry.key, sig, data));
    if (!ok) throw invalid();

    const aud = Array.isArray(payload["aud"]) ? (payload["aud"] as unknown[]) : [payload["aud"]];
    const now = Date.now() / 1000;
    if (
      payload["iss"] !== this.issuer ||
      aud.length !== 1 ||
      typeof aud[0] !== "string" ||
      (!this.opts.anyAudience && aud[0] !== this.opts.audience) ||
      typeof payload["sub"] !== "string" ||
      typeof payload["exp"] !== "number" ||
      typeof payload["iat"] !== "number" ||
      now >= payload["exp"] + this.opts.leewaySeconds ||
      payload["iat"] > now + this.opts.leewaySeconds + 2
    ) {
      throw invalid();
    }
    // A user's token has a session; a machine token has a client and no
    // session. Anything else, or a machine token not asked for, is refused.
    const sid = typeof payload["sid"] === "string" ? payload["sid"] : "";
    const clientId = typeof payload["client_id"] === "string" ? payload["client_id"] : "";
    const userToken = sid !== "" && clientId === "";
    const machineToken = sid === "" && clientId !== "" && clientId === payload["sub"] && this.opts.acceptMachineTokens === true;
    if (!userToken && !machineToken) throw invalid();
    const claims: Claims = {
      custom: {},
      sub: payload["sub"],
      aud: aud[0],
      sid,
      scopes: typeof payload["scope"] === "string" ? payload["scope"].split(" ").filter(Boolean) : [],
      iat: payload["iat"],
      exp: payload["exp"],
      authTime: typeof payload["auth_time"] === "number" ? payload["auth_time"] : payload["iat"],
      amr: Array.isArray(payload["amr"]) ? (payload["amr"] as string[]) : [],
      roles: Array.isArray(payload["roles"]) ? (payload["roles"] as string[]) : [],
      permissions: Array.isArray(payload["perms"]) ? (payload["perms"] as string[]) : [],
    };
    if (typeof payload["jti"] === "string") claims.jti = payload["jti"];
    if (typeof payload["acr"] === "string") claims.acr = payload["acr"];
    if (typeof payload["org_id"] === "string") claims.orgId = payload["org_id"];
    const act = payload["act"] as { sub?: unknown } | undefined;
    if (act && typeof act.sub === "string") claims.actorId = act.sub;
    if (typeof payload["pid"] === "string") claims.projectId = payload["pid"];
    if (clientId) claims.clientId = clientId;
    for (const [k, v] of Object.entries(payload)) if (!STANDARD_CLAIMS.has(k)) claims.custom[k] = v;
    if (this.opts.strict) this.checkRevocation(claims);
    return claims;
  }

  private checkRevocation(c: Claims): void {
    if (this.sessions.has(c.sid)) throw new OgAuthVerifyError("revoked", "The session has been revoked.");
    const userCutoff = this.users.get(c.sub);
    if ((userCutoff !== undefined && c.iat < userCutoff) || c.iat < this.globalValidAfter) {
      throw new OgAuthVerifyError("revoked", "The session has been revoked.");
    }
    if (!this.opts.failOpen && Date.now() - this.lastSync > this.opts.maxStalenessMs) {
      throw new OgAuthVerifyError("revocation_unavailable", "Revocation state is unavailable.");
    }
  }

  // --- strict mode ---------------------------------------------------------

  private apply(event: string, data: string): void {
    try {
      const d = JSON.parse(data) as Record<string, string>;
      if (event === "session_revoked" && d["sid"]) {
        this.sessions.set(d["sid"], Date.parse(d["revoked_at"] ?? "") + this.retentionMs || Date.now() + this.retentionMs);
      } else if (event === "user_revoked" && d["user_id"]) {
        const t = Date.parse(d["tokens_valid_after"] ?? "") / 1000;
        if (t > (this.users.get(d["user_id"]) ?? 0)) this.users.set(d["user_id"], t);
      } else if (event === "global_revoked" && d["valid_after"]) {
        this.globalValidAfter = Math.max(this.globalValidAfter, Date.parse(d["valid_after"]) / 1000);
      } else if (event === "key_revoked" && d["kid"]) {
        this.revokedKeys.add(d["kid"]);
        this.keys.delete(d["kid"]);
      }
    } catch {
      // ignore malformed events
    }
  }

  private headers(): Record<string, string> {
    return { Authorization: `Bearer ${this.opts.apiKey ?? ""}` };
  }

  private async sync(): Promise<void> {
    const since = this.asOf ? `?since=${encodeURIComponent(new Date(Date.parse(this.asOf) - 5000).toISOString())}` : "";
    const res = await this.fetchImpl(`${this.issuer}/v1/revocations${since}`, { headers: this.headers() });
    if (!res.ok) throw new Error(`og-auth: revocation snapshot returned ${res.status} (does the API key have the revocations:read scope?)`);
    const snap = (await res.json()) as {
      as_of: string;
      access_token_ttl?: number;
      sessions: { sid: string; revoked_at: string }[];
      users: { user_id: string; tokens_valid_after: string }[];
      global_valid_after?: string | null;
      revoked_keys?: string[];
    };
    if (snap.access_token_ttl) this.retentionMs = snap.access_token_ttl * 1000;
    this.asOf = snap.as_of;
    for (const s of snap.sessions) this.apply("session_revoked", JSON.stringify(s));
    for (const u of snap.users) this.apply("user_revoked", JSON.stringify(u));
    if (snap.global_valid_after) this.apply("global_revoked", JSON.stringify({ valid_after: snap.global_valid_after }));
    for (const kid of snap.revoked_keys ?? []) this.apply("key_revoked", JSON.stringify({ kid }));
    this.lastSync = Date.now();
  }

  private prune(): void {
    const now = Date.now();
    for (const [sid, until] of this.sessions) if (now > until) this.sessions.delete(sid);
    for (const [uid, after] of this.users) if (now > after * 1000 + this.retentionMs) this.users.delete(uid);
  }

  private async stream(): Promise<void> {
    const ctrl = new AbortController();
    const onAbort = () => ctrl.abort();
    this.abort.signal.addEventListener("abort", onAbort);
    let idle: ReturnType<typeof setTimeout> | undefined;
    const bump = () => {
      clearTimeout(idle);
      idle = setTimeout(() => ctrl.abort(), STREAM_IDLE_MS);
    };
    try {
      const headers: Record<string, string> = { ...this.headers(), Accept: "text/event-stream" };
      if (this.lastEventId) headers["Last-Event-ID"] = this.lastEventId;
      const res = await this.fetchImpl(`${this.issuer}/v1/revocations/stream`, { headers, signal: ctrl.signal });
      if (!res.ok || !res.body) throw new Error(`og-auth: revocation stream returned ${res.status}`);
      this.lastSync = Date.now();
      bump();
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      let id = "";
      let event = "";
      let data = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        bump();
        this.lastSync = Date.now();
        buf += value;
        let nl: number;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).replace(/\r$/, "");
          buf = buf.slice(nl + 1);
          if (line === "") {
            if (event) {
              this.apply(event, data);
              if (id) this.lastEventId = id;
            }
            id = event = data = "";
          } else if (line.startsWith("id:")) id = line.slice(3).trim();
          else if (line.startsWith("event:")) event = line.slice(6).trim();
          else if (line.startsWith("data:")) data = line.slice(5).trim();
        }
      }
    } finally {
      clearTimeout(idle);
      this.abort.signal.removeEventListener("abort", onAbort);
    }
  }

  private async run(): Promise<void> {
    let backoff = 1000;
    while (!this.abort.signal.aborted) {
      const started = Date.now();
      try {
        await this.stream();
      } catch (err) {
        if (this.abort.signal.aborted) return;
        this.warn(`og-auth: revocation stream interrupted; polling until it reconnects (${(err as Error).message})`);
      }
      if (Date.now() - started > 60_000) backoff = 1000;
      try {
        await this.sync();
      } catch (err) {
        if (!this.abort.signal.aborted) this.warn(`og-auth: revocation poll failed (${(err as Error).message})`);
      }
      this.prune();
      await new Promise((r) => setTimeout(r, Math.min(backoff, POLL_MS)));
      backoff = Math.min(backoff * 2, POLL_MS);
    }
  }
}

/** Creates a verifier and loads its keys. Reuse the result across requests. */
export async function createVerifier(options: VerifierOptions): Promise<Verifier> {
  const v = new Verifier(options);
  await v.start();
  return v;
}
