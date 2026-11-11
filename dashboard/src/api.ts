import { OgAuthError, type OgAuthClient, type Schemas } from "@og-auth/js";

import { currentProject } from "./project";

export type AdminUser = Schemas["AdminUser"];
export type Session = Schemas["Session"];
export type App = Schemas["App"];
export type OAuthProvider = Schemas["OAuthProvider"];
export type ApiKey = Schemas["ApiKey"];
export type AuditEvent = Schemas["AuditEvent"];
export type Project = Schemas["Project"];

/** The built-in app the dashboard signs in to (see server: service.DashboardAppID). */
export const DASHBOARD_APP_ID = "00000000-0000-7000-8000-00000000da5b";

export const ALL_SCOPES = [
  "users:read", "users:write", "sessions:read", "sessions:write", "apps:read", "apps:write",
  "providers:read", "providers:write", "api_keys:read", "api_keys:write", "audit:read",
  "signing_keys:rotate", "revocations:read",
] as const;

/** Calls the Admin API with the operator's session. Throws OgAuthError on failure. */
export function adminApi(client: OgAuthClient) {
  return async function call<T>(path: string, init: { method?: string; body?: unknown; file?: { data: Blob; type: string } } = {}): Promise<T> {
    let res: Response;
    try {
      const headers: Record<string, string> = {};
      if (init.body !== undefined) headers["Content-Type"] = "application/json";
      if (init.file) headers["Content-Type"] = init.file.type;
      const project = currentProject();
      if (project) headers["Og-Auth-Project"] = project;
      const body = init.file ? init.file.data : init.body === undefined ? undefined : JSON.stringify(init.body);
      res = await client.fetch(`${client.issuer}/v1/admin${path}`, {
        method: init.method ?? (body === undefined ? "GET" : "POST"),
        headers,
        ...(body === undefined ? {} : { body }),
      });
    } catch {
      throw new OgAuthError(0, "network_error", "Can’t reach the server. Check your connection and try again.");
    }
    if (res.status === 204) return undefined as T;
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const fields: Record<string, string> = {};
      for (const f of (body["errors"] as { field: string; message: string }[] | undefined) ?? []) fields[f.field] = f.message;
      throw new OgAuthError(res.status, String(body["code"] ?? "request_failed"), String(body["detail"] || "Something went wrong. Try again."), fields);
    }
    return body as T;
  };
}

export type AdminApi = ReturnType<typeof adminApi>;

export function errorMessage(err: unknown): string {
  if (err instanceof OgAuthError) {
    const field = Object.values(err.fields)[0];
    return field ?? err.message;
  }
  return "Something went wrong. Try again.";
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function formatDate(iso: string | null | undefined): string {
  return iso ? dateTime.format(new Date(iso)) : "—";
}

/** "3 minutes ago"-style time for recent activity. */
export function timeAgo(iso: string, now = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (seconds < 60) return "just now";
  const units: [number, string][] = [[86400, "day"], [3600, "hour"], [60, "minute"]];
  for (const [size, name] of units) {
    if (seconds >= size) {
      const n = Math.floor(seconds / size);
      return `${n} ${name}${n === 1 ? "" : "s"} ago`;
    }
  }
  return "just now";
}
