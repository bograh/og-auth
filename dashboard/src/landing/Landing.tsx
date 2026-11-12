import { ArrowRight, Building2, Fingerprint, Gauge, ScrollText, ShieldCheck, Webhook } from "lucide-react";
import { useEffect, useState, type CSSProperties, type ReactNode } from "react";

import { LogoMark } from "../Logo";

const DASHBOARD = "/dashboard/";
const SIGN_UP = "/dashboard/#/sign-up";

/** In hosted mode, people can sign up and start a workspace right away. */
function useSelfServe() {
  const [selfServe, setSelfServe] = useState(false);
  useEffect(() => {
    let live = true;
    fetch("/v1/platform")
      .then((r) => (r.ok ? (r.json() as Promise<{ self_serve: boolean }>) : { self_serve: false }))
      .then((p) => live && setSelfServe(p.self_serve))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, []);
  return selfServe;
}

/** Adds .in to every .reveal element once it scrolls into view. */
function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add("in"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        }
      },
      { rootMargin: "0px 0px -10% 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, []);
}

const delay = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;

// An illustrative access token: header, claims, signature.
const segments = [
  { text: "eyJhbGciOiJFZERTQSIsImtpZCI6IjAxOWEtazciLCJ0eXAiOiJKV1QifQ", tone: "text-[oklch(0.62_0.17_25)]" },
  { text: "eyJpc3MiOiJodHRwczovL2F1dGguYWNtZS5pbyIsInN1YiI6IjAxOWE0YjJjIiwib3JnX2lkIjoiYWNtZSIsInJvbGVzIjpbImFkbWluIl0sImFtciI6WyJwd2QiLCJvdHAiXX0", tone: "text-[oklch(0.6_0.13_250)]" },
  { text: "axTGyPHduvKjNLCXOQeonCqtIpXQrI0ZJhArrVhH32DA0CPngUGA_mc2qAZH2_wiipTBEk3jhNuNX7IVDjB1VQ", tone: "text-[oklch(0.62_0.12_160)]" },
];
const claims: [string, string][] = [
  ["iss", '"https://auth.acme.io"'],
  ["sub", '"019a4b2c"'],
  ["org_id", '"acme"'],
  ["roles", '["admin"]'],
  ["amr", '["pwd", "otp"]'],
];

/** Types the token out, then shows what it decodes to. Respects reduced motion. */
function TokenCard() {
  const total = segments.reduce((n, s) => n + s.text.length + 1, -1);
  const reduce = typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const [shown, setShown] = useState(reduce ? total : 0);
  useEffect(() => {
    if (shown >= total) return;
    const t = setTimeout(() => setShown((n) => Math.min(total, n + 3)), shown === 0 ? 1000 : 14);
    return () => clearTimeout(t);
  }, [shown, total]);

  let left = shown;
  const parts: ReactNode[] = [];
  segments.forEach((s, i) => {
    if (i > 0) {
      if (left <= 0) return;
      parts.push(<span key={`d${i}`} className="text-subtle">.</span>);
      left -= 1;
    }
    if (left <= 0) return;
    parts.push(
      <span key={i} className={s.tone}>
        {s.text.slice(0, left)}
      </span>,
    );
    left -= s.text.length;
  });
  const done = shown >= total;

  return (
    <div className="overflow-hidden rounded-2xl border border-line bg-surface shadow-pop">
      <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
        <div className="flex gap-1.5" aria-hidden>
          <span className="size-2.5 rounded-full bg-surface-3" />
          <span className="size-2.5 rounded-full bg-surface-3" />
          <span className="size-2.5 rounded-full bg-surface-3" />
        </div>
        <span className="font-mono text-[11px] text-subtle">access_token</span>
      </div>
      <p className="min-h-[7.5rem] px-5 pt-4 pb-3 font-mono text-[12px] leading-[1.7] break-all" aria-label="An example access token">
        {parts}
        {!done && <span className="caret ml-px inline-block h-[1.05em] w-[0.5ch] translate-y-[0.15em] bg-accent" aria-hidden />}
      </p>
      <div className={`border-t border-line bg-surface-2/60 px-5 py-4 transition-opacity duration-700 ${done ? "opacity-100" : "opacity-0"}`}>
        <div className="mb-2 flex items-center justify-between">
          <span className="text-[11px] font-medium tracking-[0.08em] text-subtle uppercase">Verified locally · EdDSA</span>
          <span className="inline-flex items-center gap-1.5 rounded-md bg-success-soft px-1.5 py-px text-[11px] font-medium text-success">
            <span className="size-1.5 rounded-full bg-current" /> valid
          </span>
        </div>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 font-mono text-[12px]">
          {claims.map(([k, v], i) => (
            <div key={k} className={`contents ${done ? "[&>*]:animate-rise" : ""}`} style={{ animationDelay: `${i * 70}ms` }}>
              <dt className="text-muted" style={{ animationDelay: `${i * 70}ms` }}>
                {k}
              </dt>
              <dd className="truncate text-fg-2" style={{ animationDelay: `${i * 70}ms` }}>
                {v}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}

/** A still of the sign-in card the React components render. */
function SignInPreview() {
  return (
    <div aria-hidden className="w-[17.5rem] rounded-2xl border border-line bg-surface p-5 shadow-pop">
      <div className="mb-4 flex items-center gap-2">
        <LogoMark className="size-5" />
        <span className="text-[13px] font-semibold">Sign in to Acme</span>
      </div>
      <div className="flex flex-col gap-2.5 text-[12px]">
        <div className="flex h-8 items-center justify-center gap-2 rounded-lg border border-line-strong font-medium">
          <span className="size-3 rounded-full bg-[conic-gradient(#ea4335_0_25%,#fbbc05_0_50%,#34a853_0_75%,#4285f4_0)]" /> Continue with Google
        </div>
        <div className="flex items-center gap-2 text-[11px] text-subtle">
          <span className="h-px flex-1 bg-line" />
          or
          <span className="h-px flex-1 bg-line" />
        </div>
        <div className="flex h-8 items-center rounded-lg border border-line-strong px-2.5 text-muted">ama@acme.io</div>
        <div className="flex h-8 items-center justify-center rounded-lg bg-accent font-medium text-accent-fg">Continue</div>
        <div className="flex h-8 items-center justify-center gap-1.5 rounded-lg border border-line-strong font-medium">
          <Fingerprint className="size-3.5" /> Use a passkey
        </div>
      </div>
    </div>
  );
}

const standards = ["OAuth 2.1", "OpenID Connect", "SAML 2.0", "SCIM 2.0", "WebAuthn", "TOTP"];

const features = [
  { icon: Fingerprint, title: "Every way to sign in", body: "Passwords, passkeys, magic links, email and SMS codes, and social sign-in with Google, GitHub, Microsoft, Apple or any OIDC provider." },
  { icon: Building2, title: "Organizations and roles", body: "Put users in tenants with a role each. Their org, roles and permissions travel in the token, so your API checks them without a lookup." },
  { icon: ShieldCheck, title: "Enterprise SSO and SCIM", body: "Let each customer bring their own SAML or OIDC identity provider, enforce it for their domain, and provision users and groups with SCIM." },
  { icon: Gauge, title: "Sessions you control", body: "Tokens are verified in your process with no network call. Revoke a session and strict verifiers reject it within seconds." },
  { icon: Webhook, title: "Hooks and webhooks", body: "Add claims or block a sign-in with a pre-token hook. Get signed webhooks for every user, session and org change." },
  { icon: ScrollText, title: "Audit log and analytics", body: "Every action recorded and streamable to your SIEM. Sign-ups, sign-ins and weekly retention, per app, in any time zone." },
];

const goSnippet = `v, _ := ogauth.NewVerifier(ctx, ogauth.Config{
    Issuer:   "https://auth.acme.io",
    Audience: appID,
    Strict:   true, // revoked sessions rejected in seconds
})

r.Use(v.Middleware())
r.With(ogauth.RequireMFA()).Post("/payouts", payouts)`;

const reactSnippet = `<OgAuthProvider issuer="https://auth.acme.io" appId={appId}>
  <SignedOut>
    <SignIn />
  </SignedOut>
  <SignedIn>
    <UserButton />
  </SignedIn>
</OgAuthProvider>`;

function Code() {
  const [tab, setTab] = useState<"go" | "react">("go");
  return (
    <div className="overflow-hidden rounded-2xl border border-side-line bg-side shadow-pop">
      <div role="tablist" aria-label="Example" className="flex gap-1 border-b border-side-line px-3 pt-3">
        {(
          [
            ["go", "api/main.go"],
            ["react", "web/App.tsx"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            role="tab"
            type="button"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className="rounded-t-md border-b-2 border-transparent px-3 pb-2 font-mono text-[12px] text-side-muted transition-colors hover:text-side-fg aria-selected:border-accent aria-selected:text-side-fg"
          >
            {label}
          </button>
        ))}
      </div>
      <pre key={tab} className="animate-fade overflow-x-auto p-5 font-mono text-[12.5px] leading-[1.75] text-side-fg">
        <code>{tab === "go" ? goSnippet : reactSnippet}</code>
      </pre>
    </div>
  );
}

export function Landing() {
  useReveal();
  const selfServe = useSelfServe();
  const start = selfServe ? SIGN_UP : DASHBOARD;
  return (
    <div className="landing min-h-screen overflow-x-clip bg-canvas text-fg">
      <header className="sticky top-0 z-30 border-b border-line/60 bg-canvas/75 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <a href="/" className="flex items-center gap-2.5 font-semibold tracking-tight">
            <LogoMark /> Og-Auth
          </a>
          <nav aria-label="Main" className="flex items-center gap-1 text-[14px] sm:gap-2">
            <a href="#features" className="hidden rounded-md px-3 py-1.5 text-muted transition-colors hover:text-fg sm:block">
              Features
            </a>
            <a href="#developers" className="hidden rounded-md px-3 py-1.5 text-muted transition-colors hover:text-fg sm:block">
              Developers
            </a>
            <a href={DASHBOARD} className="rounded-md px-3 py-1.5 text-muted transition-colors hover:text-fg">
              Sign in
            </a>
            <a
              href={start}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-fg px-3.5 font-medium text-canvas transition-transform hover:-translate-y-px"
            >
              {selfServe ? "Sign up" : "Get started"} <ArrowRight className="size-4" />
            </a>
          </nav>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="relative">
          <div aria-hidden className="grid-bg pointer-events-none absolute inset-0" />
          <div aria-hidden className="glow pointer-events-none absolute -top-40 right-[-10%] size-[40rem] rounded-full bg-accent opacity-[0.13] blur-[140px]" />
          <div className="relative mx-auto grid max-w-6xl items-center gap-14 px-4 pt-20 pb-24 sm:px-6 lg:grid-cols-[1.05fr_1fr] lg:pt-28 lg:pb-32">
            <div>
              <p className="animate-rise mb-6 inline-flex items-center gap-2 rounded-full border border-line bg-surface/70 px-3 py-1 text-[12.5px] text-muted shadow-card">
                <span className="size-1.5 rounded-full bg-accent" /> Open source · Apache 2.0
              </p>
              <h1 className="animate-rise font-display text-[clamp(2.9rem,7vw,5.2rem)] leading-[0.98] tracking-[-0.02em] text-balance [animation-delay:80ms]">
                Authentication you can <em className="text-accent">own</em>.
              </h1>
              <p className="animate-rise mt-6 max-w-xl text-[17px] leading-relaxed text-muted [animation-delay:160ms]">
                Sign-in, sessions, organizations and enterprise SSO for your apps. One binary next to PostgreSQL and Redis, with tokens your
                services verify on their own.
              </p>
              <div className="animate-rise mt-9 flex flex-wrap items-center gap-3 [animation-delay:240ms]">
                <a
                  href={start}
                  className="inline-flex h-11 items-center gap-2 rounded-xl bg-accent px-5 text-[15px] font-medium text-accent-fg shadow-[0_8px_24px_-8px_var(--accent)] transition-[transform,background-color] hover:-translate-y-0.5 hover:bg-accent-hover"
                >
                  {selfServe ? "Start for free" : "Open the dashboard"} <ArrowRight className="size-4" />
                </a>
                <a
                  href="#developers"
                  className="inline-flex h-11 items-center rounded-xl border border-line-strong bg-surface px-5 text-[15px] font-medium shadow-card transition-colors hover:bg-surface-2"
                >
                  See the code
                </a>
              </div>
            </div>

            <div className="relative mx-auto w-full max-w-md sm:max-w-lg sm:pt-24 sm:pl-20 lg:max-w-none">
              {/* The sign-in card sits behind; the token it produced sits in front. */}
              <div className="animate-rise absolute top-0 left-0 hidden rotate-[-4deg] [animation-delay:120ms] sm:block">
                <SignInPreview />
              </div>
              <div className="animate-rise relative [animation-delay:380ms]">
                <TokenCard />
              </div>
            </div>
          </div>
        </section>

        {/* Standards */}
        <section aria-label="Standards" className="border-y border-line bg-surface/60">
          <ul className="mx-auto flex max-w-6xl flex-wrap items-center justify-center gap-x-10 gap-y-3 px-4 py-7 font-mono text-[12.5px] text-subtle sm:justify-between">
            {standards.map((s, i) => (
              <li key={s} className="reveal" style={delay(i * 60)}>
                {s}
              </li>
            ))}
          </ul>
        </section>

        {/* Features */}
        <section id="features" className="mx-auto max-w-6xl scroll-mt-20 px-4 py-24 sm:px-6 lg:py-32">
          <div className="reveal max-w-2xl">
            <p className="text-[13px] font-medium tracking-[0.08em] text-accent uppercase">Everything sign-in needs</p>
            <h2 className="mt-3 font-display text-[clamp(2.2rem,4.5vw,3.4rem)] leading-[1.05] tracking-[-0.015em]">
              From the first sign-up to the enterprise deal.
            </h2>
          </div>
          <div className="mt-14 grid gap-px overflow-hidden rounded-2xl border border-line bg-line sm:grid-cols-2 lg:grid-cols-3">
            {features.map(({ icon: Icon, title, body }, i) => (
              <div key={title} className="reveal group bg-surface p-7 transition-colors hover:bg-surface-2" style={delay((i % 3) * 90)}>
                <span className="grid size-9 place-items-center rounded-lg bg-accent-soft text-accent transition-transform duration-300 group-hover:-translate-y-0.5">
                  <Icon className="size-[18px]" />
                </span>
                <h3 className="mt-5 text-[16px] font-semibold tracking-tight">{title}</h3>
                <p className="mt-2 text-[14px] leading-relaxed text-muted">{body}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Developers */}
        <section id="developers" className="scroll-mt-20 border-t border-line bg-surface/50">
          <div className="mx-auto grid max-w-6xl items-center gap-14 px-4 py-24 sm:px-6 lg:grid-cols-[1fr_1.1fr] lg:py-32">
            <div className="reveal">
              <p className="text-[13px] font-medium tracking-[0.08em] text-accent uppercase">For developers</p>
              <h2 className="mt-3 font-display text-[clamp(2.2rem,4.5vw,3.4rem)] leading-[1.05] tracking-[-0.015em]">
                A few lines in your API. <em>None</em> in your hot path.
              </h2>
              <p className="mt-5 text-[16px] leading-relaxed text-muted">
                SDKs for Go, Node, Python, React and Next.js. Middleware checks the token&apos;s signature against cached keys, so a request costs
                microseconds, not a round trip.
              </p>
              <ul className="mt-7 flex flex-col gap-3 text-[14.5px]">
                {["Prebuilt, themeable sign-in components", "Typed Admin API from an OpenAPI spec", "Webhooks signed and retried for you"].map((t) => (
                  <li key={t} className="flex items-center gap-3">
                    <span className="grid size-5 place-items-center rounded-full bg-success-soft text-success">
                      <svg viewBox="0 0 12 12" className="size-3" aria-hidden>
                        <path d="m2.5 6.2 2.3 2.3 4.7-5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                      </svg>
                    </span>
                    {t}
                  </li>
                ))}
              </ul>
            </div>
            <div className="reveal" style={delay(120)}>
              <Code />
            </div>
          </div>
        </section>

        {/* Call to action */}
        <section className="relative overflow-hidden bg-side text-side-fg">
          <div aria-hidden className="glow absolute -bottom-48 left-1/2 size-[36rem] -translate-x-1/2 rounded-full bg-accent opacity-25 blur-[140px]" />
          <div className="reveal relative mx-auto max-w-3xl px-4 py-24 text-center sm:px-6 lg:py-28">
            <h2 className="font-display text-[clamp(2.4rem,5vw,3.8rem)] leading-[1.02] tracking-[-0.015em]">
              Ship sign-in today. <em className="text-accent">Keep</em> it for good.
            </h2>
            <p className="mx-auto mt-5 max-w-xl text-[16px] leading-relaxed text-side-muted">
              {selfServe
                ? "Create a workspace in a minute, with production and development environments from the start. Or run it on your own infrastructure."
                : "Run it on your own infrastructure, with your data in your database, or start in the dashboard right now."}
            </p>
            <a
              href={start}
              className="mt-9 inline-flex h-11 items-center gap-2 rounded-xl bg-accent px-5 text-[15px] font-medium text-accent-fg transition-[transform,background-color] hover:-translate-y-0.5 hover:bg-accent-hover"
            >
              Get started <ArrowRight className="size-4" />
            </a>
          </div>
        </section>
      </main>

      <footer className="border-t border-side-line bg-side text-side-muted">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-8 text-[13px] sm:px-6">
          <span className="flex items-center gap-2">
            <LogoMark className="size-5" /> Og-Auth
          </span>
          <span>Open source under the Apache License 2.0</span>
        </div>
      </footer>
    </div>
  );
}
