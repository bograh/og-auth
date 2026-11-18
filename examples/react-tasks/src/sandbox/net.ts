/**
 * The sandbox's network: one `fetch` per caller (the browser, the API, the
 * worker...) that routes by host to the simulated Og-Auth or the in-page
 * Tasks API, adds a little latency, keeps the browser's cookies, and records
 * every exchange for the network inspector. Nothing goes to the real network.
 */

/** Who sends a request. */
export type Actor = "browser" | "api" | "ogauth" | "worker" | "cli";
/** Who answers it. */
export type Target = "ogauth" | "api";

/** Reserved .test hosts (RFC 2606): they never resolve, so nothing could leak. */
export const OGAUTH_ORIGIN = "https://auth.og-auth.test";
export const API_ORIGIN = "https://api.acme-tasks.test";

export const ACTOR_LABEL: Record<Actor, string> = { browser: "Browser", api: "API", ogauth: "Og-Auth", worker: "Worker", cli: "Operator CLI" };
export const TARGET_LABEL: Record<Target, string> = { ogauth: "Og-Auth", api: "API" };

/** A cookie the simulated server sets. An empty value deletes it. */
export interface SetCookie {
  name: string;
  value: string;
}

/** A request as a simulated server sees it. */
export interface SimRequest {
  method: string;
  url: URL;
  headers: Headers;
  body: string;
  actor: Actor;
  signal: AbortSignal | undefined;
  /** Adds an explanation to the inspector entry (e.g. "verified locally"). */
  note: (text: string) => void;
}

/** A simulated server's answer. `stream` makes it a Server-Sent Events response. */
export interface SimResponse {
  status: number;
  headers?: Record<string, string>;
  /** JSON-encoded and sent as application/json unless `headers` says otherwise. */
  json?: unknown;
  text?: string;
  setCookies?: SetCookie[];
  /** Starts the stream; `write` sends text. Returns a function that stops it. */
  stream?: (write: (text: string) => void) => () => void;
}

export type Handler = (req: SimRequest) => Promise<SimResponse>;

export interface Entry {
  id: number;
  actor: Actor;
  target: Target;
  method: string;
  url: string;
  path: string;
  startedAt: number;
  /** Until the answer arrives, or while a stream is open: null. */
  durationMs: number | null;
  status: number | null;
  requestHeaders: [string, string][];
  requestBody: string;
  responseHeaders: [string, string][];
  responseBody: string;
  /** For event streams: what was sent, line by line (most recent kept). */
  streamLines: string[];
  streaming: boolean;
  notes: string[];
  error: string | null;
}

/** Notifies subscribers that something changed, batched per microtask. */
export class Emitter {
  private version = 0;
  private listeners = new Set<() => void>();
  private queued = false;

  subscribe = (l: () => void): (() => void) => {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  };

  getVersion = (): number => this.version;

  emit(): void {
    if (this.queued) return;
    this.queued = true;
    queueMicrotask(() => {
      this.queued = false;
      this.version++;
      for (const l of this.listeners) l();
    });
  }
}

const MAX_ENTRIES = 400;
const MAX_STREAM_LINES = 200;
const enc = new TextEncoder();

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
/** 80–200 ms, so loading states are visible. */
const latency = () => 80 + Math.random() * 120;

function bodyText(body: BodyInit | null | undefined): string {
  if (body === undefined || body === null) return "";
  if (typeof body === "string") return body;
  if (body instanceof URLSearchParams) return body.toString();
  throw new TypeError("sandbox fetch: only string and URLSearchParams bodies are supported");
}

function abortError(): DOMException {
  return new DOMException("The operation was aborted.", "AbortError");
}

export class Network {
  readonly changes = new Emitter();
  entries: Entry[] = [];
  private nextId = 1;
  private handlers = new Map<string, { target: Target; handler: Handler }>();
  /** The simulated browser's cookie jar for Og-Auth: HttpOnly, so page scripts never see it. */
  readonly browserCookies = new Map<string, string>();
  /** The last access token the browser sent to the API, for the "replay a revoked token" check. */
  lastUserToken: string | null = null;
  /** The page's origin, sent as Origin on the browser's requests (Og-Auth checks it, SEC-8). */
  readonly pageOrigin = window.location.origin;

  route(origin: string, target: Target, handler: Handler): void {
    this.handlers.set(new URL(origin).host, { target, handler });
  }

  clear(): void {
    this.entries = this.entries.filter((e) => e.streaming);
    this.changes.emit();
  }

  /** How many requests `actor` has sent to `path` so far. */
  count(actor: Actor, path: string): number {
    let n = 0;
    for (const e of this.entries) if (e.actor === actor && e.path === path) n++;
    return n;
  }

  private record(e: Entry): void {
    this.entries.push(e);
    if (this.entries.length > MAX_ENTRIES) this.entries.splice(0, this.entries.length - MAX_ENTRIES);
    this.changes.emit();
  }

  /** The fetch `actor` uses. */
  fetchFor(actor: Actor): typeof fetch {
    return (input, init) => this.send(actor, input, init ?? {});
  }

  private async send(actor: Actor, input: RequestInfo | URL, init: RequestInit): Promise<Response> {
    if (input instanceof Request) throw new TypeError("sandbox fetch: pass a URL, not a Request");
    const url = new URL(String(input), window.location.href);
    const route = this.handlers.get(url.host);
    if (!route) {
      // Never fall through to the real network.
      console.error(`sandbox: no simulated server for ${url.host}`);
      throw new TypeError("Failed to fetch");
    }
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers);
    if (actor === "browser") {
      headers.set("Origin", this.pageOrigin);
      // A browser sends cookies with credentials: "include" (the SDK always
      // does for Og-Auth); the page's own script never sees them.
      if (route.target === "ogauth" && init.credentials === "include" && this.browserCookies.size > 0) {
        headers.set("Cookie", [...this.browserCookies].map(([k, v]) => `${k}=${v}`).join("; "));
      }
      const auth = /^Bearer\s+(.+)$/i.exec(headers.get("Authorization") ?? "");
      if (route.target === "api" && auth?.[1]) this.lastUserToken = auth[1];
    }
    const body = bodyText(init.body);
    const entry: Entry = {
      id: this.nextId++,
      actor,
      target: route.target,
      method,
      url: url.href,
      path: url.pathname,
      startedAt: Date.now(),
      durationMs: null,
      status: null,
      requestHeaders: [...headers],
      requestBody: body,
      responseHeaders: [],
      responseBody: "",
      streamLines: [],
      streaming: false,
      notes: [],
      error: null,
    };
    this.record(entry);
    const signal = init.signal ?? undefined;

    await sleep(latency());
    if (signal?.aborted) {
      entry.error = "aborted";
      this.changes.emit();
      throw abortError();
    }
    let sim: SimResponse;
    try {
      sim = await route.handler({ method, url, headers, body, actor, signal, note: (t) => entry.notes.push(t) });
    } catch (err) {
      console.error("sandbox: simulated server failed", err);
      sim = { status: 500, json: { type: "https://og-auth.dev/problems/internal_error", title: "Internal Server Error", status: 500, code: "internal_error", detail: "The sandbox hit a bug." } };
    }

    const resHeaders = new Headers(sim.headers);
    let text = sim.text ?? "";
    if (sim.json !== undefined) {
      text = JSON.stringify(sim.json);
      if (!resHeaders.has("Content-Type")) resHeaders.set("Content-Type", "application/json");
    }
    entry.status = sim.status;
    entry.responseHeaders = [...resHeaders];
    for (const c of sim.setCookies ?? []) {
      // Shown in the inspector as the server sent it; kept by the "browser".
      const attrs = "Path=/; HttpOnly; Secure; SameSite=Lax";
      entry.responseHeaders.push(["set-cookie", c.value ? `${c.name}=${c.value}; ${attrs}` : `${c.name}=; Max-Age=0; ${attrs}`]);
      if (actor === "browser") {
        if (c.value) this.browserCookies.set(c.name, c.value);
        else this.browserCookies.delete(c.name);
      }
    }
    entry.responseBody = text;
    entry.durationMs = Date.now() - entry.startedAt;

    if (sim.stream) {
      entry.streaming = true;
      entry.durationMs = null;
      this.changes.emit();
      return new Response(this.openStream(entry, sim.stream, signal), { status: sim.status, headers: resHeaders });
    }
    this.changes.emit();
    const nullBody = sim.status === 204 || sim.status === 205 || sim.status === 304;
    return new Response(nullBody ? null : text, { status: sim.status, headers: resHeaders });
  }

  private openStream(entry: Entry, start: NonNullable<SimResponse["stream"]>, signal: AbortSignal | undefined): ReadableStream<Uint8Array> {
    let stop: (() => void) | undefined;
    const finish = (why: string) => {
      stop?.();
      stop = undefined;
      if (!entry.streaming) return;
      entry.streaming = false;
      entry.durationMs = Date.now() - entry.startedAt;
      entry.notes.push(`Stream closed (${why}).`);
      this.changes.emit();
    };
    return new ReadableStream<Uint8Array>({
      start: (controller) => {
        if (signal?.aborted) {
          controller.error(abortError());
          return;
        }
        signal?.addEventListener("abort", () => {
          finish("the client aborted it");
          try {
            controller.error(abortError());
          } catch {
            // already closed
          }
        });
        stop = start((text) => {
          for (const line of text.split("\n")) if (line) entry.streamLines.push(line);
          if (entry.streamLines.length > MAX_STREAM_LINES) entry.streamLines.splice(0, entry.streamLines.length - MAX_STREAM_LINES);
          this.changes.emit();
          try {
            controller.enqueue(enc.encode(text));
          } catch {
            // the reader is gone
          }
        });
      },
      cancel: () => finish("the client cancelled it"),
    });
  }
}
