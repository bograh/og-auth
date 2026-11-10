/** An error answer from the Admin API (RFC 9457). */
export class OgAuthAdminError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | undefined;
  readonly fields: Record<string, string>;
  constructor(status: number, code: string, message: string, fields: Record<string, string>, requestId?: string) {
    super(message);
    this.name = "OgAuthAdminError";
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.requestId = requestId;
  }
}

export interface AdminClientOptions {
  issuer: string;
  apiKey: string;
  /** Retries on network errors, 429 and 5xx. Default 3. */
  retries?: number;
  fetch?: typeof fetch;
  /**
   * Act in this project, by ID or slug (the Og-Auth-Project header). An API
   * key already acts in its own project; this is for default-project keys
   * holding `projects:manage`.
   */
  project?: string;
}

export interface Project {
  id: string;
  slug: string;
  name: string;
  created_at: string;
  updated_at: string;
}

export interface User {
  id: string;
  email: string;
  email_verified: boolean;
  status: string;
  display_name?: string | null;
  mfa_enabled: boolean;
  public_metadata: Record<string, unknown>;
  private_metadata?: Record<string, unknown>;
  server_metadata?: Record<string, unknown>;
  created_at: string;
}

export interface Session {
  id: string;
  user_id: string;
  app_id: string;
  device_label?: string | null;
  ip?: string | null;
  last_active_at: string;
  created_at: string;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Typed client for the Og-Auth Admin API. POSTs carry an Idempotency-Key
 * reused across retries, so a retry after a timeout never duplicates.
 */
export class AdminClient {
  private readonly base: string;
  private readonly key: string;
  private readonly retries: number;
  private readonly fetchImpl: typeof fetch;
  private readonly project: string | undefined;
  private readonly opts: AdminClientOptions;
  /** Base delay between retries, in ms. */
  backoffMs = 200;

  constructor(opts: AdminClientOptions) {
    if (!/^https?:\/\//.test(opts.issuer)) throw new Error("og-auth: `issuer` must be the http(s) URL of your Og-Auth server");
    if (!opts.apiKey) throw new Error("og-auth: an API key is required");
    this.base = opts.issuer.replace(/\/+$/, "");
    this.key = opts.apiKey;
    this.retries = opts.retries ?? 3;
    this.fetchImpl = opts.fetch ?? ((i, init) => globalThis.fetch(i, init));
    this.project = opts.project;
    this.opts = opts;
  }

  /** A client like this one that acts in another project. */
  forProject(project: string): AdminClient {
    const c = new AdminClient({ ...this.opts, project });
    c.backoffMs = this.backoffMs;
    return c;
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const idem = method === "POST" ? crypto.randomUUID() : undefined;
    let lastError: Error = new Error("og-auth: request failed");
    for (let attempt = 0; ; attempt++) {
      const headers: Record<string, string> = { Authorization: `Bearer ${this.key}`, Accept: "application/json" };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      if (idem) headers["Idempotency-Key"] = idem;
      if (this.project) headers["Og-Auth-Project"] = this.project;
      let wait = this.backoffMs * 2 ** attempt;
      try {
        const res = await this.fetchImpl(this.base + path, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
        if (res.ok) return (res.status === 204 ? undefined : await res.json()) as T;
        const p = (await res.json().catch(() => ({}))) as { code?: string; detail?: string; request_id?: string; errors?: { field: string; message: string }[] };
        const fields: Record<string, string> = {};
        for (const f of p.errors ?? []) fields[f.field] = f.message;
        const err = new OgAuthAdminError(res.status, p.code ?? "request_failed", p.detail || `Og-Auth answered ${res.status}`, fields, p.request_id);
        if (res.status !== 429 && res.status < 500) throw err;
        lastError = err;
        const ra = Number(res.headers.get("Retry-After"));
        if (ra > 0) wait = Math.min(ra * 1000, 30_000);
      } catch (err) {
        if (err instanceof OgAuthAdminError && err.status !== 429 && err.status < 500) throw err;
        if (!(err instanceof OgAuthAdminError)) lastError = new Error("og-auth: request to Og-Auth failed"); // never echo the URL or key
      }
      if (attempt >= this.retries) throw lastError;
      await sleep(wait);
    }
  }

  readonly users = {
    list: (params: { q?: string; status?: string; limit?: number; cursor?: string } = {}) => {
      const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]));
      return this.request<{ data: User[]; next_cursor: string | null }>("GET", `/v1/admin/users${qs.size ? `?${qs}` : ""}`);
    },
    get: (id: string) => this.request<User>("GET", `/v1/admin/users/${encodeURIComponent(id)}`),
    create: (input: { email: string; password?: string; email_verified?: boolean; display_name?: string; public_metadata?: Record<string, unknown> }) =>
      this.request<User>("POST", "/v1/admin/users", input),
    update: (id: string, patch: Record<string, unknown>) => this.request<User>("PATCH", `/v1/admin/users/${encodeURIComponent(id)}`, patch),
    disable: (id: string) => this.request<User>("POST", `/v1/admin/users/${encodeURIComponent(id)}/disable`),
    enable: (id: string) => this.request<User>("POST", `/v1/admin/users/${encodeURIComponent(id)}/enable`),
    resetMfa: (id: string) => this.request<undefined>("POST", `/v1/admin/users/${encodeURIComponent(id)}/reset-mfa`),
    delete: (id: string, hard = false) => this.request<undefined>("DELETE", `/v1/admin/users/${encodeURIComponent(id)}${hard ? "?hard=true" : ""}`),
  };

  readonly sessions = {
    listForUser: async (userId: string) => (await this.request<{ data: Session[] }>("GET", `/v1/admin/users/${encodeURIComponent(userId)}/sessions`)).data,
    revoke: (sessionId: string) => this.request<undefined>("DELETE", `/v1/admin/sessions/${encodeURIComponent(sessionId)}`),
    revokeAllForUser: (userId: string) => this.request<undefined>("DELETE", `/v1/admin/users/${encodeURIComponent(userId)}/sessions`),
  };

  readonly orgs = {
    create: (input: { name: string; slug: string; metadata?: Record<string, unknown> }) => this.request<{ id: string; name: string; slug: string }>("POST", "/v1/admin/orgs", input),
    setMember: (orgId: string, userId: string, role: string) =>
      this.request<undefined>("PUT", `/v1/admin/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}`, { role }),
    removeMember: (orgId: string, userId: string) => this.request<undefined>("DELETE", `/v1/admin/orgs/${encodeURIComponent(orgId)}/members/${encodeURIComponent(userId)}`),
  };

  /** RFC 7662 introspection: exact, but a network call per token. Prefer a Verifier. */
  introspect(token: string) {
    return this.request<{ active: boolean; sub?: string; sid?: string; client_id?: string; exp?: number }>("POST", "/v1/admin/introspect", { token });
  }

  /** Projects. Creating, renaming and deleting need `projects:manage`. */
  readonly projects = {
    list: async () => (await this.request<{ data: Project[] }>("GET", "/v1/admin/projects")).data,
    create: (slug: string, name: string) => this.request<Project>("POST", "/v1/admin/projects", { slug, name }),
    rename: (id: string, name: string) => this.request<Project>("PATCH", `/v1/admin/projects/${encodeURIComponent(id)}`, { name }),
    /** Deletes the project and everything in it; its users are signed out. */
    delete: (id: string) => this.request<undefined>("DELETE", `/v1/admin/projects/${encodeURIComponent(id)}`),
  };
}
