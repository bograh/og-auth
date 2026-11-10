const enc = new TextEncoder();

export class OgAuthWebhookError extends Error {
  constructor() {
    super("og-auth: invalid webhook signature");
    this.name = "OgAuthWebhookError";
  }
}

export interface WebhookEvent<T = unknown> {
  id: string;
  type: string;
  created_at: string;
  data: T;
}

function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Verifies an Og-Auth webhook and returns the event. Pass the raw body
 * (before JSON parsing) and the `Og-Auth-Signature` header. Rejects
 * deliveries older than `toleranceSeconds` (default 300) to stop replays.
 */
export async function verifyWebhook<T = unknown>(secret: string, signatureHeader: string | null | undefined, rawBody: string, toleranceSeconds = 300): Promise<WebhookEvent<T>> {
  let ts = "";
  const sigs: string[] = [];
  for (const part of (signatureHeader ?? "").split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (k === "t" && v) ts = v;
    if (k === "v1" && v) sigs.push(v);
  }
  const t = Number(ts);
  if (!ts || !Number.isInteger(t) || sigs.length === 0 || Math.abs(Date.now() / 1000 - t) > toleranceSeconds) throw new OgAuthWebhookError();
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const want = hex(await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}.${rawBody}`)));
  if (!sigs.some((s) => timingSafeEqual(s, want))) throw new OgAuthWebhookError();
  try {
    return JSON.parse(rawBody) as WebhookEvent<T>;
  } catch {
    throw new OgAuthWebhookError();
  }
}
