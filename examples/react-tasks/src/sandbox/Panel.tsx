import { useOgAuth, useSession, useUser } from "@og-auth/react";
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

import { relative } from "../api";
import { useNow } from "../ui";
import { currentStep, decodeJwt, TOTP_PERIOD } from "./crypto";
import { useSandbox } from "./hooks";
import { API_ORIGIN } from "./net";
import { codeFor, type Email, type TotpFactor } from "./og-auth";
import type { Sandbox } from "./sandbox";
import { GO_SOURCE } from "./worker";

const TABS = [
  { id: "guide", label: "Guide" },
  { id: "inbox", label: "Inbox" },
  { id: "tools", label: "Tools" },
  { id: "worker", label: "Worker" },
] as const;
type TabId = (typeof TABS)[number]["id"];

interface PanelProps {
  sandbox: Sandbox;
  /** On narrow screens the panel is a sheet the banner opens. */
  open: boolean;
  onClose: () => void;
  onOpenLink: (url: string) => void;
  /** The app reloads its organization list, as a page reload would. */
  onMembershipChanged: () => void;
}

export function SandboxPanel({ sandbox, open, onClose, onOpenLink, onMembershipChanged }: PanelProps) {
  useSandbox(sandbox);
  const [tab, setTab] = useState<TabId>("guide");
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});
  const unread = sandbox.og.inbox.filter((e) => !e.read).length;

  function onKeyDown(e: KeyboardEvent) {
    const i = TABS.findIndex((t) => t.id === tab);
    const next = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? TABS.length - 1 : null;
    if (next === null) return;
    e.preventDefault();
    const target = TABS[(next + TABS.length) % TABS.length];
    if (!target) return;
    setTab(target.id);
    tabRefs.current[target.id]?.focus();
  }

  return (
    <aside id="sbx-panel" className={open ? "sbx-panel open" : "sbx-panel"} aria-label="Sandbox tools">
      <div className="sbx-panel-head">
        <div role="tablist" aria-label="Sandbox tools" className="sbx-tabs" onKeyDown={onKeyDown}>
          {TABS.map((t) => (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[t.id] = el;
              }}
              id={`sbx-tab-${t.id}`}
              role="tab"
              type="button"
              aria-selected={tab === t.id}
              aria-controls={`sbx-tabpanel-${t.id}`}
              tabIndex={tab === t.id ? 0 : -1}
              className="sbx-tab"
              onClick={() => setTab(t.id)}
            >
              {t.label}
              {t.id === "inbox" && unread > 0 ? (
                <span className="sbx-count" aria-label={`${unread} unread`}>
                  {unread}
                </span>
              ) : null}
            </button>
          ))}
        </div>
        <button type="button" className="button button-ghost button-small sbx-panel-close" onClick={onClose}>
          Close
        </button>
      </div>
      <div id={`sbx-tabpanel-${tab}`} role="tabpanel" aria-labelledby={`sbx-tab-${tab}`} className="sbx-panel-body" tabIndex={0}>
        {tab === "guide" && <Guide sandbox={sandbox} goTo={setTab} />}
        {tab === "inbox" && <Inbox sandbox={sandbox} onOpenLink={onOpenLink} />}
        {tab === "tools" && <Tools sandbox={sandbox} onMembershipChanged={onMembershipChanged} />}
        {tab === "worker" && <Worker sandbox={sandbox} />}
      </div>
    </aside>
  );
}

function Section({ title, children, hint }: { title: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <section className="sbx-section">
      <h3>{title}</h3>
      {hint ? <p className="sbx-hint">{hint}</p> : null}
      {children}
    </section>
  );
}

// --- Guide ----------------------------------------------------------------------

function Guide({ sandbox, goTo }: { sandbox: Sandbox; goTo: (t: TabId) => void }) {
  const { og, api, worker } = sandbox;
  const { session } = useSession();
  const users = [...og.users.values()];
  const sessions = [...og.sessions.values()];
  const steps: { done: boolean; title: string; detail: ReactNode }[] = [
    { done: users.length > 0, title: "Sign up", detail: "Any email works; the password needs 10 characters. The SDK's <SignUp> calls POST /v1/signup." },
    {
      done: users.some((u) => u.emailVerified),
      title: "Confirm your email from the inbox",
      detail: (
        <>
          Open the link in the{" "}
          <button type="button" className="sbx-link" onClick={() => goTo("inbox")}>
            Inbox
          </button>
          , then sign in. The SDK reads <code>og_action</code> and <code>og_token</code> from the URL.
        </>
      ),
    },
    {
      done: [...og.memberships.values()].includes("tasks:admin"),
      title: "Make yourself tasks:admin of Acme",
      detail: (
        <>
          In{" "}
          <button type="button" className="sbx-link" onClick={() => goTo("tools")}>
            Tools
          </button>
          , as <code>setup.mjs grant</code> would. Og-Auth sends <code>org.member.added</code> to the API's webhook.
        </>
      ),
    },
    { done: sessions.some((s) => s.orgId === og.acme.id), title: "Switch to Acme", detail: "With the switcher at the top. The new token carries org_id, roles and perms." },
    { done: api.tasks.summary().some((o) => o.total > 0), title: "Add a task", detail: "The API checks tasks:write in the token, locally, with @og-auth/node." },
    {
      done: api.exports > 0,
      title: "Export, to see step-up",
      detail: "The export needs MFA and a sign-in within 5 minutes. Set up an authenticator; its codes are in Tools.",
    },
    {
      done: worker.successes > 0,
      title: "Run the worker",
      detail: (
        <>
          A service with no user: client credentials, then <code>/internal/summary</code>. In{" "}
          <button type="button" className="sbx-link" onClick={() => goTo("worker")}>
            Worker
          </button>
          .
        </>
      ),
    },
    {
      done: og.revokedAllAt !== null,
      title: "Sign out everywhere",
      detail: "Account → Sign out everywhere. Then replay the old token from Tools: the strict verifier refuses it within seconds.",
    },
  ];
  const doneCount = steps.filter((s) => s.done).length;

  return (
    <>
      <Section title="Try it" hint={`${doneCount} of ${steps.length} done. Watch the Network drawer below as you go: every request is there.`}>
        <ol className="sbx-steps">
          {steps.map((s, i) => (
            <li key={s.title} className={s.done ? "done" : ""}>
              <span className="sbx-step-mark" aria-hidden="true">
                {s.done ? "✓" : i + 1}
              </span>
              <div>
                <p className="sbx-step-title">
                  {s.title}
                  <span className="visually-hidden">{s.done ? " (done)" : ""}</span>
                </p>
                <p className="sbx-hint">{s.detail}</p>
              </div>
            </li>
          ))}
        </ol>
        {sandbox.replay ? (
          <p className="notice notice-success">
            The replayed token got {sandbox.replay.status} <code>{sandbox.replay.code}</code>: revoked, though its signature is still valid.
          </p>
        ) : null}
        {session ? null : <p className="sbx-hint">Signed out. Sign in or sign up on the left.</p>}
      </Section>
      <Section title="What's real, what's simulated">
        <dl className="sbx-real">
          <dt>Real</dt>
          <dd>
            <code>@og-auth/react</code> and <code>@og-auth/js</code>: every component, hook, the in-memory token, refresh and CSRF.{" "}
            <code>@og-auth/node</code> in the API: Ed25519 signature checks, the strict revocation stream, <code>verifyWebhook</code>,{" "}
            <code>AdminClient</code>. The keys, JWTs, HMACs and RFC 6238 codes (a real authenticator app works).
          </dd>
          <dt>Simulated</dt>
          <dd>
            The Og-Auth server, in memory in this tab. Email (the Inbox). The network: an in-page router with a little latency; nothing goes
            over the wire. The HttpOnly refresh cookie, kept by the sandbox's stand-in for the browser. The Go worker, ported to TypeScript.
          </dd>
          <dt>Not here</dt>
          <dd>Passkeys, social and SSO sign-in: they need a real server and domain. They answer "not available in the sandbox".</dd>
        </dl>
      </Section>
    </>
  );
}

// --- Inbox ------------------------------------------------------------------------

function Inbox({ sandbox, onOpenLink }: { sandbox: Sandbox; onOpenLink: (url: string) => void }) {
  const now = useNow(15_000);
  const emails = sandbox.og.inbox;
  useEffect(() => {
    // Opening the tab reads the messages.
    let changed = false;
    for (const e of emails) {
      if (!e.read) {
        e.read = true;
        changed = true;
      }
    }
    if (changed) sandbox.og.changes.emit();
  }, [emails, emails.length, sandbox]);

  return (
    <Section
      title="Inbox"
      hint="Every email the simulated Og-Auth sends, to any address. In real life a link opens the app in a new page load; here the tab moves to the link and the SDK starts again, while the simulated server keeps its state."
    >
      {emails.length === 0 ? (
        <p className="sbx-empty">No email yet. Sign up, or ask for a sign-in link or a password reset.</p>
      ) : (
        <ul className="sbx-mails">
          {emails.map((e) => (
            <MailItem key={e.id} email={e} now={now} onOpenLink={onOpenLink} />
          ))}
        </ul>
      )}
    </Section>
  );
}

function MailItem({ email, now, onOpenLink }: { email: Email; now: number; onOpenLink: (url: string) => void }) {
  return (
    <li className="sbx-mail">
      <div className="row spread">
        <strong className="sbx-mail-subject">{email.subject}</strong>
        <time className="sbx-hint" dateTime={new Date(email.at).toISOString()}>
          {relative(new Date(email.at), now)}
        </time>
      </div>
      <p className="sbx-hint">
        To <span className="mono">{email.to}</span> · from Acme Tasks &lt;no-reply@auth.og-auth.test&gt;
      </p>
      <p>{email.body}</p>
      {email.link ? (
        <div className="sbx-mail-link">
          <button type="button" className="button button-primary button-small" onClick={() => onOpenLink(email.link ?? "")}>
            {email.linkLabel || "Open link"}
          </button>
          <code className="sbx-url">{email.link.replace(/og_token=[^&]+/, (m) => `${m.slice(0, 17)}…`)}</code>
        </div>
      ) : null}
    </li>
  );
}

// --- Tools ------------------------------------------------------------------------

function Tools({ sandbox, onMembershipChanged }: { sandbox: Sandbox; onMembershipChanged: () => void }) {
  const { og } = sandbox;
  const { user } = useUser();
  const client = useOgAuth();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const role = user ? og.roleIn(og.acme.id, user.id) : null;

  async function setRole(next: "tasks:admin" | "tasks:member" | null) {
    if (!user) return;
    setBusy(true);
    setMessage("");
    try {
      await sandbox.setRole(user.id, next);
      // A real app would see the change on its next token refresh or page
      // load; the sandbox does both now so you don't have to wait.
      onMembershipChanged();
      if (client.getState().claims?.org_id === og.acme.id) await client.refresh();
      setMessage(next ? `You're now ${next} in Acme.` : "You're no longer in Acme. Og-Auth ended your sessions acting for it.");
    } catch (err) {
      setMessage(`That failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Authenticator sandbox={sandbox} />
      <Section
        title="Your role in Acme"
        hint={
          <>
            Stands in for <code>node examples/setup.mjs grant {user?.email ?? "you@example.com"} tasks:admin</code>: the operator's{" "}
            <code>AdminClient</code> calls Og-Auth's Admin API.
          </>
        }
      >
        {user ? (
          <>
            <p>
              {role ? (
                <>
                  You're <code>{role}</code> in Acme.
                </>
              ) : (
                "You're not in Acme."
              )}
            </p>
            <div className="row sbx-actions">
              <button type="button" className="button button-secondary button-small" disabled={busy || role === "tasks:admin"} onClick={() => void setRole("tasks:admin")}>
                Make me tasks:admin
              </button>
              <button type="button" className="button button-secondary button-small" disabled={busy || role === "tasks:member"} onClick={() => void setRole("tasks:member")}>
                Make me tasks:member
              </button>
              <button type="button" className="button button-danger button-small" disabled={busy || !role} onClick={() => void setRole(null)}>
                Remove me
              </button>
            </div>
            <div className="notice-slot" role="status">
              {message ? <p className="notice notice-info">{message}</p> : null}
            </div>
          </>
        ) : (
          <p className="sbx-empty">Sign in first: the role is for the signed-in user.</p>
        )}
      </Section>
      <Section title="Another device" hint="Adds a session for you, as if you'd signed in on a phone. It shows under Account → Devices, and Og-Auth sends session.created.">
        <button type="button" className="button button-secondary button-small" disabled={!user} onClick={() => user && og.simulateOtherDevice(user.id)}>
          Simulate a sign-in elsewhere
        </button>
      </Section>
      <ReplayToken sandbox={sandbox} />
      <Section title="Reset" hint="Everything lives in this tab's memory: reloading starts from nothing.">
        <button
          type="button"
          className="button button-danger button-small"
          onClick={() => {
            const u = new URL(window.location.href);
            for (const p of ["og_action", "og_token", "og_error", "og_prompt"]) u.searchParams.delete(p);
            u.hash = "";
            window.location.replace(u.toString());
          }}
        >
          Reset the sandbox
        </button>
      </Section>
    </>
  );
}

function Authenticator({ sandbox }: { sandbox: Sandbox }) {
  const { user } = useUser();
  const factors = user ? sandbox.og.factorsOf(user.id) : [];
  return (
    <Section
      title="Authenticator"
      hint="Your authenticator app, so you don't need a phone. Codes are real RFC 6238 codes: add the setup key to a real app and they match."
    >
      {!user ? (
        <p className="sbx-empty">Sign in to see your codes.</p>
      ) : factors.length === 0 ? (
        <p className="sbx-empty">No authenticator yet. Set one up from Export or Account → Security; its codes appear here.</p>
      ) : (
        <ul className="sbx-factors">
          {factors.map((f) => (
            <FactorCode key={f.id} factor={f} />
          ))}
        </ul>
      )}
    </Section>
  );
}

function FactorCode({ factor }: { factor: TotpFactor }) {
  const now = useNow(1000);
  const [code, setCode] = useState("");
  const [copied, setCopied] = useState(false);
  const step = currentStep(now);
  useEffect(() => {
    let cancelled = false;
    void codeFor(factor).then((c) => !cancelled && setCode(c));
    return () => {
      cancelled = true;
    };
  }, [factor, step]);
  const left = TOTP_PERIOD - (Math.floor(now / 1000) % TOTP_PERIOD);
  const used = factor.lastUsedStep >= step;

  return (
    <li className="sbx-factor">
      <div className="row spread">
        <span>
          <strong>{factor.name}</strong> <span className="pill">{factor.verified ? "active" : "being set up"}</span>
        </span>
        <span className="sbx-hint" aria-hidden="true">
          {left}s
        </span>
      </div>
      <div className="row">
        <output className="sbx-code mono" aria-label="Current code">
          {code ? `${code.slice(0, 3)} ${code.slice(3)}` : "··· ···"}
        </output>
        <button
          type="button"
          className="button button-secondary button-small"
          onClick={() =>
            void navigator.clipboard
              .writeText(code)
              .then(() => setCopied(true))
              .catch(() => setCopied(false))
          }
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <div className="sbx-meter" aria-hidden="true">
        <span style={{ width: `${(left / TOTP_PERIOD) * 100}%` }} />
      </div>
      {used ? <p className="sbx-hint sbx-warn">This code was just used. Each code works once (replay protection): wait {left}s for the next.</p> : null}
      <p className="sbx-hint">
        Setup key <code>{factor.secretB32.replace(/(.{4})/g, "$1 ").trim()}</code>
      </p>
    </li>
  );
}

function ReplayToken({ sandbox }: { sandbox: Sandbox }) {
  const token = sandbox.net.lastUserToken;
  const decoded = token ? decodeJwt(token) : null;
  const [result, setResult] = useState<{ status: number; code: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function replay() {
    if (!token) return;
    setBusy(true);
    try {
      // Straight to the API with the old token: no SDK, so no refresh and retry.
      const res = await sandbox.net.fetchFor("browser")(`${API_ORIGIN}/api/me`, { headers: { Authorization: `Bearer ${token}` } });
      const body = (await res.json().catch(() => ({}))) as { code?: string };
      const r = { status: res.status, code: body.code ?? (res.ok ? "ok" : "") };
      setResult(r);
      if (res.status === 401 && sandbox.og.revokedAllAt !== null) {
        sandbox.replay = { ...r, at: Date.now() };
        sandbox.changes.emit();
      }
    } finally {
      setBusy(false);
    }
  }

  const sid = typeof decoded?.claims["sid"] === "string" ? decoded.claims["sid"] : "";
  const exp = typeof decoded?.claims["exp"] === "number" ? decoded.claims["exp"] : 0;
  return (
    <Section
      title="Replay the last token"
      hint="Sends the last access token the app used to GET /api/me, without the SDK. After Sign out everywhere it is refused, though it hasn't expired: the strict verifier heard about the revocation on Og-Auth's stream."
    >
      {token ? (
        <>
          <p className="sbx-hint">
            Session <code>{sid.slice(0, 8)}…</code>, expires {relative(new Date(exp * 1000))}
          </p>
          <button type="button" className="button button-secondary button-small" disabled={busy} onClick={() => void replay()}>
            Replay it
          </button>
          <div className="notice-slot" role="status">
            {result ? (
              <p className={`notice ${result.status === 200 ? "notice-info" : "notice-success"}`}>
                {result.status === 200 ? (
                  "200: still accepted. Sign out everywhere, then try again."
                ) : (
                  <>
                    {result.status} <code>{result.code}</code>: refused.
                  </>
                )}
              </p>
            ) : null}
          </div>
        </>
      ) : (
        <p className="sbx-empty">The app hasn't called the API with a token yet.</p>
      )}
    </Section>
  );
}

// --- Worker -----------------------------------------------------------------------

function Worker({ sandbox }: { sandbox: Sandbox }) {
  const { worker, og } = sandbox;
  const { getToken } = useSession();
  const [busy, setBusy] = useState(false);
  const [userTry, setUserTry] = useState("");
  const out = useRef<HTMLPreElement>(null);
  useEffect(() => {
    out.current?.scrollTo({ top: out.current.scrollHeight });
  }, [worker.output.length]);

  async function run() {
    setBusy(true);
    await worker.report();
    setBusy(false);
  }

  async function tryUserToken() {
    const token = await getToken();
    if (!token) {
      setUserTry("Sign in first.");
      return;
    }
    const res = await sandbox.net.fetchFor("browser")(`${API_ORIGIN}/internal/summary`, { headers: { Authorization: `Bearer ${token}` } });
    const body = (await res.json().catch(() => ({}))) as { code?: string };
    setUserTry(`${res.status} ${body.code ?? ""}: the machine verifier refuses a user's token, whatever it carries.`);
  }

  const exp = worker.tokenExpiresAt;
  return (
    <>
      <Section
        title="The report worker"
        hint={
          <>
            <code>examples/go-worker</code>, a service with no user. It gets a machine token with the client credentials grant and reads{" "}
            <code>/internal/summary</code>, which only takes machine tokens with <code>tasks:report</code>. The Go SDK can't run in a browser,
            so this is a TypeScript port of the same steps.
          </>
        }
      >
        <dl className="sbx-kv">
          <dt>Client ID</dt>
          <dd>
            <code>{og.machine.clientId}</code>
          </dd>
          <dt>Audience</dt>
          <dd>
            <code>{og.machine.audience}</code>
          </dd>
          <dt>Scope</dt>
          <dd>
            <code>tasks:report</code>
          </dd>
          <dt>Cached token</dt>
          <dd>{exp ? `expires ${relative(new Date(exp * 1000))}` : "none yet"}</dd>
        </dl>
        <div className="row sbx-actions">
          <button type="button" className="button button-primary button-small" disabled={busy} onClick={() => void run()}>
            {busy ? "Running…" : "go run ."}
          </button>
          <button type="button" className="button button-ghost button-small" disabled={!exp} onClick={() => worker.forgetToken()}>
            Drop the cached token
          </button>
        </div>
        <pre ref={out} className="sbx-terminal" tabIndex={0} aria-label="Worker output" aria-live="polite">
          {worker.output.length ? worker.output.join("\n") : "$ go run .\n"}
        </pre>
        <p className="sbx-hint">Run it twice: the token request is logged once, because the token is cached until shortly before it expires.</p>
      </Section>
      <Section title="And with a user's token?">
        <button type="button" className="button button-secondary button-small" onClick={() => void tryUserToken()}>
          Send my token to /internal/summary
        </button>
        <div className="notice-slot" role="status">
          {userTry ? <p className="notice notice-info">{userTry}</p> : null}
        </div>
      </Section>
      <Section title="main.go">
        <pre className="sbx-source" tabIndex={0} aria-label="Go source excerpt">
          {GO_SOURCE}
        </pre>
      </Section>
    </>
  );
}
