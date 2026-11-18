import { useMemo, useState, type ReactNode } from "react";

import { decodeJwt } from "./crypto";
import { useSandbox } from "./hooks";
import { ACTOR_LABEL, TARGET_LABEL, type Actor, type Entry, type Target } from "./net";
import type { Sandbox } from "./sandbox";

/** The boundaries a request can cross, in the order the filter shows them. */
const BOUNDARIES: { key: string; actor: Actor; target: Target }[] = [
  { key: "browser>ogauth", actor: "browser", target: "ogauth" },
  { key: "browser>api", actor: "browser", target: "api" },
  { key: "api>ogauth", actor: "api", target: "ogauth" },
  { key: "ogauth>api", actor: "ogauth", target: "api" },
  { key: "worker>ogauth", actor: "worker", target: "ogauth" },
  { key: "worker>api", actor: "worker", target: "api" },
  { key: "cli>ogauth", actor: "cli", target: "ogauth" },
];

const boundaryOf = (e: Entry) => `${e.actor}>${e.target}`;
const label = (actor: Actor, target: Target) => `${ACTOR_LABEL[actor]} → ${TARGET_LABEL[target]}`;

function clock(ms: number): string {
  const d = new Date(ms);
  return `${d.toLocaleTimeString([], { hour12: false })}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

function pretty(text: string): string {
  if (!text) return "";
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

function statusClass(e: Entry): string {
  if (e.error) return "err";
  if (e.status === null) return "pending";
  return e.status >= 500 ? "err" : e.status >= 400 ? "warn" : "ok";
}

/** JWTs in a request or response: the bearer token, and any access_token in a JSON body. */
function tokensIn(e: Entry): { where: string; token: string }[] {
  const out: { where: string; token: string }[] = [];
  for (const [k, v] of e.requestHeaders) {
    const m = /^Bearer\s+([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(v);
    if (k.toLowerCase() === "authorization" && m?.[1]) out.push({ where: "Authorization header (request)", token: m[1] });
  }
  try {
    const body = JSON.parse(e.responseBody) as { access_token?: unknown };
    if (typeof body.access_token === "string" && body.access_token.split(".").length === 3) out.push({ where: "access_token (response)", token: body.access_token });
  } catch {
    // not JSON
  }
  return out;
}

export function Inspector({ sandbox }: { sandbox: Sandbox }) {
  useSandbox(sandbox);
  const { net } = sandbox;
  const [open, setOpen] = useState(false);
  const [hidden, setHidden] = useState<Set<string>>(() => new Set());
  const [selected, setSelected] = useState<number | null>(null);

  const entries = net.entries;
  const shown = useMemo(() => entries.filter((e) => !hidden.has(boundaryOf(e))).slice().reverse(), [entries, hidden, entries.length]);
  const current = selected === null ? null : (entries.find((e) => e.id === selected) ?? null);
  const last = entries.at(-1);

  function toggle(key: string) {
    setHidden((h) => {
      const next = new Set(h);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  return (
    <section className={open ? "sbx-net open" : "sbx-net"} aria-label="Network inspector">
      <div className="sbx-net-bar">
        <button type="button" className="sbx-net-toggle" aria-expanded={open} aria-controls="sbx-net-body" onClick={() => setOpen((o) => !o)}>
          <span className="sbx-chevron" aria-hidden="true">
            {open ? "▾" : "▴"}
          </span>
          Network <span className="sbx-count-plain">{entries.length}</span>
        </button>
        {last && !open ? (
          <span className="sbx-net-last" aria-hidden="true">
            <span className={`sbx-dot ${statusClass(last)}`} />
            <span className="sbx-net-boundary">{label(last.actor, last.target)}</span>
            <code>
              {last.method} {last.path}
            </code>
            <span className="sbx-net-status">{last.status ?? "…"}</span>
          </span>
        ) : null}
        {open ? (
          <button type="button" className="button button-ghost button-small sbx-net-clear" onClick={() => (net.clear(), setSelected(null))}>
            Clear
          </button>
        ) : null}
      </div>
      {open ? (
        <div id="sbx-net-body" className={current ? "sbx-net-body has-detail" : "sbx-net-body"}>
          <fieldset className="sbx-filters">
            <legend className="visually-hidden">Show requests crossing</legend>
            {BOUNDARIES.map((b) => (
              <label key={b.key} className={hidden.has(b.key) ? "sbx-chip" : "sbx-chip on"}>
                <input type="checkbox" checked={!hidden.has(b.key)} onChange={() => toggle(b.key)} />
                <span className={`sbx-swatch b-${b.actor}`} aria-hidden="true" />
                {label(b.actor, b.target)}
              </label>
            ))}
          </fieldset>
          <div className="sbx-net-split">
            <ol className="sbx-net-list" aria-label="Requests, newest first">
              {shown.length === 0 ? <li className="sbx-empty">No requests yet.</li> : null}
              {shown.map((e) => (
                <li key={e.id}>
                  <button type="button" className="sbx-net-row" aria-current={e.id === selected ? "true" : undefined} onClick={() => setSelected(e.id)}>
                    <span className={`sbx-swatch b-${e.actor}`} aria-hidden="true" />
                    <span className="sbx-net-boundary">{label(e.actor, e.target)}</span>
                    <span className="sbx-net-method">{e.method}</span>
                    <span className="sbx-net-path">{e.path}</span>
                    <span className={`sbx-net-status ${statusClass(e)}`}>{e.error ? "failed" : (e.status ?? "…")}</span>
                    <span className="sbx-net-time">{e.streaming ? "open" : e.durationMs === null ? "" : `${e.durationMs} ms`}</span>
                  </button>
                </li>
              ))}
            </ol>
            {current ? <Detail entry={current} onBack={() => setSelected(null)} /> : <p className="sbx-net-placeholder sbx-hint">Choose a request to see its headers, bodies and tokens.</p>}
          </div>
        </div>
      ) : null}
    </section>
  );
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="sbx-block">
      <h4>{title}</h4>
      {children}
    </div>
  );
}

function Headers({ headers }: { headers: [string, string][] }) {
  if (headers.length === 0) return <p className="sbx-hint">None.</p>;
  return (
    <dl className="sbx-headers">
      {headers.map(([k, v], i) => (
        <div key={`${k}-${i}`}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

const TIME_CLAIMS = new Set(["exp", "iat", "auth_time", "nbf"]);

function Token({ where, token }: { where: string; token: string }) {
  const d = decodeJwt(token);
  if (!d) return null;
  return (
    <div className="sbx-jwt">
      <p className="sbx-hint">{where}: decoded, not verified. The signature is the third part.</p>
      <pre className="sbx-pre">{JSON.stringify(d.header, null, 2)}</pre>
      <dl className="sbx-claims">
        {Object.entries(d.claims).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>
              <code>{JSON.stringify(v)}</code>
              {TIME_CLAIMS.has(k) && typeof v === "number" ? <span className="sbx-hint"> {new Date(v * 1000).toLocaleTimeString([], { hour12: false })}</span> : null}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Detail({ entry: e, onBack }: { entry: Entry; onBack: () => void }) {
  const tokens = tokensIn(e);
  const cookieNote = e.responseHeaders.some(([k]) => k === "set-cookie") || e.requestHeaders.some(([k]) => k.toLowerCase() === "cookie");
  return (
    <article className="sbx-net-detail" aria-label="Request details">
      <button type="button" className="button button-ghost button-small sbx-net-back" onClick={onBack}>
        ← All requests
      </button>
      <header className="sbx-detail-head">
        <p className="sbx-net-boundary">{label(e.actor, e.target)}</p>
        <p className="sbx-detail-line">
          <strong>{e.method}</strong> <code>{e.url}</code>
        </p>
        <p className="sbx-hint">
          <span className={`sbx-net-status ${statusClass(e)}`}>{e.error ? "failed" : (e.status ?? "pending")}</span> · started {clock(e.startedAt)}
          {e.durationMs !== null ? ` · ${e.durationMs} ms` : e.streaming ? " · stream open" : ""}
        </p>
      </header>
      {e.notes.length ? (
        <div className="sbx-notes">
          {e.notes.map((n, i) => (
            <p key={i}>{n}</p>
          ))}
        </div>
      ) : null}
      {cookieNote ? (
        <p className="sbx-hint">
          Cookies here are HttpOnly: the page's JavaScript (and the SDK) can't read them. The browser sends them; in the sandbox, a stand-in
          cookie jar does.
        </p>
      ) : null}
      {tokens.length ? (
        <Block title="Tokens">
          {tokens.map((t, i) => (
            <Token key={i} where={t.where} token={t.token} />
          ))}
        </Block>
      ) : null}
      <Block title="Request headers">
        <Headers headers={e.requestHeaders} />
      </Block>
      {e.requestBody ? (
        <Block title="Request body">
          <pre className="sbx-pre">{pretty(e.requestBody)}</pre>
        </Block>
      ) : null}
      <Block title="Response headers">
        <Headers headers={e.responseHeaders} />
      </Block>
      {e.streamLines.length ? (
        <Block title="Event stream">
          <pre className="sbx-pre">{e.streamLines.join("\n")}</pre>
        </Block>
      ) : e.responseBody ? (
        <Block title="Response body">
          <pre className="sbx-pre">{pretty(e.responseBody)}</pre>
        </Block>
      ) : null}
    </article>
  );
}
