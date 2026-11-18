import { useSession } from "@og-auth/react";
import { useCallback } from "react";

/**
 * The Acme Tasks API: Node on 8091 by default, or point it at Python on 8092.
 * The sandbox build simulates it in the page under a reserved .test host.
 */
export const API_URL = (
  import.meta.env.MODE === "sandbox" ? "https://api.acme-tasks.test" : (import.meta.env.VITE_API_URL ?? "http://localhost:8091")
).replace(/\/+$/, "");

/**
 * fetch for calls that carry no token (GET /healthz). The sandbox swaps in
 * its in-page network; everywhere else it is the browser's own.
 */
let plainFetch: typeof fetch = (input, init) => window.fetch(input, init);
export function setPlainFetch(f: typeof fetch): void {
  plainFetch = f;
}
export function checkHealth(): Promise<Response> {
  return plainFetch(`${API_URL}/healthz`);
}

/** A task, as both APIs return it. */
export interface Task {
  id: string;
  title: string;
  done: boolean;
  created_by: string;
  /** ISO 8601 or Unix seconds; formatTime takes either. */
  created_at: string | number;
}

/** GET /api/me: what the API read from the verified token. */
export interface Me {
  user_id: string;
  session_id: string;
  org_id: string | null;
  roles: string[];
  permissions: string[];
  mfa: boolean;
  auth_time: number;
  expires_at: number;
}

export interface ActivityEvent {
  id: string;
  type: string;
  created_at: string | number;
}

/**
 * A problem+json answer (examples/tasks-api.md, "Errors"), or a request
 * that never got one: `network_error` when the API is unreachable.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

/**
 * Friendly copy for every code the API can answer with. The API's `detail`
 * is written for developers; this is what the person using the app reads.
 */
const copy: Record<string, string> = {
  unauthenticated: "You're signed out. Sign in again to continue.",
  invalid_token: "Your session has ended, maybe because you signed out on another device. Sign in again.",
  auth_unavailable: "The API can't check sign-ins right now. Try again in a few seconds.",
  insufficient_permission: "Your role in this organization doesn't allow that.",
  insufficient_role: "Your role in this organization doesn't allow that.",
  mfa_required: "This needs two-step verification.",
  reauthentication_required: "For your security, confirm it's you first.",
  insufficient_scope: "The token wasn't granted the scope this needs.",
  invalid_request: "That didn't look right. Check what you entered and try again.",
  not_found: "That task no longer exists. Someone may have deleted it.",
  not_configured: "This feature isn't turned on in the API.",
  upstream_error: "The API couldn't reach Og-Auth to do that. Try again shortly.",
  internal_error: "The API ran into a problem. Try again.",
  network_error: `Can't reach the Acme Tasks API at ${API_URL}. Is it running?`,
};

/** What to show the user for an error from the API. */
export function describe(err: unknown): string {
  if (err instanceof ApiError) return copy[err.code] ?? (err.message || `The API answered ${err.status}.`);
  return "Something went wrong. Try again.";
}

/**
 * Calls the API with the user's access token. `useSession().fetch` attaches
 * the token, and on a 401 refreshes it once and retries, so an expired
 * token never reaches the user as an error.
 */
export function useApi() {
  const { fetch } = useSession();
  return useCallback(
    async <T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> => {
      let res: Response;
      try {
        res = await fetch(API_URL + path, {
          method: init.method ?? "GET",
          ...(init.body === undefined ? {} : { body: JSON.stringify(init.body), headers: { "Content-Type": "application/json" } }),
        });
      } catch {
        throw new ApiError(0, "network_error", "");
      }
      if (res.status === 204) return undefined as T;
      const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
      if (!res.ok) {
        const code = typeof body?.["code"] === "string" ? body["code"] : "internal_error";
        throw new ApiError(res.status, code, typeof body?.["detail"] === "string" ? body["detail"] : "");
      }
      return body as T;
    },
    [fetch],
  );
}

/** A time from the API (ISO string or Unix seconds) as a Date. */
export function toDate(t: string | number): Date {
  return typeof t === "number" ? new Date(t * 1000) : new Date(t);
}

const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

/** "2 minutes ago", "in 9 minutes". */
export function relative(t: string | number | Date, now = Date.now()): string {
  const s = Math.round(((t instanceof Date ? t : toDate(t)).getTime() - now) / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return rtf.format(s, "second");
  if (abs < 2700) return rtf.format(Math.round(s / 60), "minute");
  if (abs < 86400) return rtf.format(Math.round(s / 3600), "hour");
  return rtf.format(Math.round(s / 86400), "day");
}
