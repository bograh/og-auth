import type { Problem } from "./types";

/** A failed call to Og-Auth, with the server's machine-readable code. */
export class OgAuthError extends Error {
  /** HTTP status, or 0 when the request never reached the server. */
  readonly status: number;
  /** Stable code such as `invalid_credentials` or `rate_limited`. */
  readonly code: string;
  /** Per-field validation messages, keyed by field name. */
  readonly fields: Record<string, string>;
  /** Seconds to wait before retrying, when the server said so. */
  readonly retryAfter: number | undefined;

  constructor(status: number, code: string, message: string, fields: Record<string, string> = {}, retryAfter?: number) {
    super(message);
    this.name = "OgAuthError";
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.retryAfter = retryAfter;
  }
}

const fallbackMessages: Record<string, string> = {
  network_error: "Can’t reach the sign-in service. Check your connection and try again.",
  rate_limited: "Too many attempts. Wait a moment and try again.",
};

export async function errorFromResponse(res: Response): Promise<OgAuthError> {
  let problem: Partial<Problem> = {};
  try {
    problem = (await res.json()) as Partial<Problem>;
  } catch {
    // Not JSON (a proxy error page, say): fall through to a generic message.
  }
  const code = problem.code ?? "request_failed";
  const fields: Record<string, string> = {};
  for (const f of problem.errors ?? []) fields[f.field] = f.message;
  const retry = Number(res.headers.get("Retry-After"));
  const message = problem.detail || fallbackMessages[code] || "Something went wrong. Try again.";
  return new OgAuthError(res.status, code, message, fields, Number.isFinite(retry) && retry > 0 ? retry : undefined);
}

export function networkError(): OgAuthError {
  return new OgAuthError(0, "network_error", fallbackMessages["network_error"] as string);
}
