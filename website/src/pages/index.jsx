// The site's landing page. The same design as the dashboard's landing page
// (dashboard/src/landing), leading to the docs instead of a deployment.
import Link from "@docusaurus/Link";
import useBaseUrl from "@docusaurus/useBaseUrl";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";
import Layout from "@theme/Layout";
import { useEffect, useState } from "react";

import { Icon, LogoMark } from "../components/icons";
import s from "./index.module.css";

/** Adds s.in to every [data-reveal] element once it scrolls into view. */
function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll("[data-reveal]");
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add(s.in));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add(s.in);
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

const delay = (ms) => ({ "--d": `${ms}ms` });

// An illustrative access token: header, claims, signature.
const segments = [
  { text: "eyJhbGciOiJFZERTQSIsImtpZCI6IjAxOWEtazciLCJ0eXAiOiJKV1QifQ", cls: s.tokHeader },
  { text: "eyJpc3MiOiJodHRwczovL2F1dGguYWNtZS5pbyIsInN1YiI6IjAxOWE0YjJjIiwib3JnX2lkIjoiYWNtZSIsInJvbGVzIjpbImFkbWluIl0sImFtciI6WyJwd2QiLCJvdHAiXX0", cls: s.tokClaims },
  { text: "axTGyPHduvKjNLCXOQeonCqtIpXQrI0ZJhArrVhH32DA0CPngUGA_mc2qAZH2_wiipTBEk3jhNuNX7IVDjB1VQ", cls: s.tokSig },
];
const claims = [
  ["iss", '"https://auth.acme.io"'],
  ["sub", '"019a4b2c"'],
  ["org_id", '"acme"'],
  ["roles", '["admin"]'],
  ["amr", '["pwd", "otp"]'],
];

/** Types the token out, then shows what it decodes to. Respects reduced motion. */
function TokenCard() {
  const total = segments.reduce((n, t) => n + t.text.length + 1, -1);
  const [shown, setShown] = useState(0);
  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) setShown(total);
  }, [total]);
  useEffect(() => {
    if (shown >= total) return;
    const t = setTimeout(() => setShown((n) => Math.min(total, n + 3)), shown === 0 ? 1000 : 14);
    return () => clearTimeout(t);
  }, [shown, total]);

  let left = shown;
  const parts = [];
  segments.forEach((seg, i) => {
    if (i > 0) {
      if (left <= 0) return;
      parts.push(
        <span key={`d${i}`} className={s.subtle}>
          .
        </span>,
      );
      left -= 1;
    }
    if (left <= 0) return;
    parts.push(
      <span key={i} className={seg.cls}>
        {seg.text.slice(0, left)}
      </span>,
    );
    left -= seg.text.length;
  });
  const done = shown >= total;

  return (
    <div className={s.tokenCard}>
      <div className={s.windowBar}>
        <div className={s.dots} aria-hidden>
          <span />
          <span />
          <span />
        </div>
        <span className={s.windowTitle}>access_token</span>
      </div>
      <p className={s.token} aria-label="An example access token">
        {parts}
        {!done && <span className={s.caret} aria-hidden />}
      </p>
      <div className={`${s.decoded} ${done ? s.decodedIn : ""}`}>
        <div className={s.decodedHead}>
          <span className={s.eyebrowSmall}>Verified locally · EdDSA</span>
          <span className={s.valid}>
            <span /> valid
          </span>
        </div>
        <dl className={s.claims}>
          {claims.map(([k, v], i) => (
            <div key={k} className={done ? s.claimIn : s.claim} style={{ animationDelay: `${i * 70}ms` }}>
              <dt>{k}</dt>
              <dd>{v}</dd>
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
    <div aria-hidden className={s.signIn}>
      <div className={s.signInHead}>
        <LogoMark size={20} />
        <span>Sign in to Acme</span>
      </div>
      <div className={s.signInBody}>
        <div className={s.btnOutline}>
          <span className={s.google} /> Continue with Google
        </div>
        <div className={s.or}>
          <span />
          or
          <span />
        </div>
        <div className={s.field}>ama@acme.io</div>
        <div className={s.btnAccent}>Continue</div>
        <div className={s.btnOutline}>
          <Icon name="fingerprint" size={14} /> Use a passkey
        </div>
      </div>
    </div>
  );
}

const standards = ["OAuth 2.1", "OpenID Connect", "SAML 2.0", "SCIM 2.0", "WebAuthn", "TOTP"];

const features = [
  {
    icon: "fingerprint",
    title: "Every way to sign in",
    body: "Passwords, passkeys, magic links, email and SMS codes, and social sign-in with Google, GitHub, Microsoft, Apple or any OIDC provider.",
    to: "/docs/social-sign-in",
  },
  {
    icon: "building",
    title: "Organizations and roles",
    body: "Put users in tenants with a role each. Their org, roles and permissions travel in the token, so your API checks them without a lookup.",
    to: "/docs/organizations",
  },
  {
    icon: "shield",
    title: "Enterprise SSO and SCIM",
    body: "Let each customer bring their own SAML or OIDC identity provider, enforce it for their domain, and provision users and groups with SCIM.",
    to: "/docs/sso",
  },
  {
    icon: "gauge",
    title: "Sessions you control",
    body: "Tokens are verified in your process with no network call. Revoke a session and strict verifiers reject it within seconds.",
    to: "/docs/sdk-go",
  },
  {
    icon: "webhook",
    title: "Hooks and webhooks",
    body: "Add claims or block a sign-in with a pre-token hook. Get signed webhooks for every user, session and org change.",
    to: "/docs/webhooks",
  },
  {
    icon: "scroll",
    title: "Audit log and streaming",
    body: "Every action recorded and streamable to your SIEM over HTTP or into S3. Two-step verification policies per app, role or org.",
    to: "/docs/audit-streaming",
  },
];

const snippets = [
  {
    id: "go",
    file: "api/main.go",
    doc: "/docs/sdk-go",
    code: `v, _ := ogauth.NewVerifier(ctx, ogauth.Config{
    Issuer:   "https://auth.acme.io",
    Audience: appID,
    Strict:   true, // revoked sessions rejected in seconds
})

r.Use(v.Middleware())
r.With(ogauth.RequireMFA()).Post("/payouts", payouts)`,
  },
  {
    id: "react",
    file: "web/App.tsx",
    doc: "/docs/sdk-js",
    code: `<OgAuthProvider issuer="https://auth.acme.io" appId={appId}>
  <SignedOut>
    <SignIn />
  </SignedOut>
  <SignedIn>
    <UserButton />
  </SignedIn>
</OgAuthProvider>`,
  },
  {
    id: "node",
    file: "server.ts",
    doc: "/docs/sdk-node",
    code: `const verifier = await createVerifier({
  issuer: "https://auth.acme.io",
  audience: process.env.OGAUTH_APP_ID,
  strict: true,
});

app.use("/api", expressAuth(verifier));
app.get("/api/admin", expressAuth(verifier, requireRole("admin")), handler);`,
  },
  {
    id: "python",
    file: "app.py",
    doc: "/docs/sdk-python",
    code: `from ogauth import Claims, require_role
from ogauth.fastapi import Authenticated

auth = Authenticated(verifier)

@app.get("/me")
def me(claims: Claims = Depends(auth)): ...

@app.delete("/users/{id}")
def remove(claims: Claims = Depends(Authenticated(verifier, require_role("admin")))): ...`,
  },
];

function Code() {
  const [tab, setTab] = useState("go");
  const current = snippets.find((x) => x.id === tab);
  return (
    <div className={s.code}>
      <div role="tablist" aria-label="Example" className={s.tabs}>
        {snippets.map((x) => (
          <button key={x.id} role="tab" type="button" aria-selected={tab === x.id} onClick={() => setTab(x.id)} className={s.tab}>
            {x.file}
          </button>
        ))}
      </div>
      <pre key={tab} className={s.pre}>
        <code>{current.code}</code>
      </pre>
      <Link to={current.doc} className={s.codeLink}>
        Read the {current.id === "react" ? "React" : current.id === "go" ? "Go" : current.id === "node" ? "Node.js" : "Python"} SDK guide <Icon name="arrow" size={14} />
      </Link>
    </div>
  );
}

function CopyCommand({ command }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className={s.command}>
      <span className={s.prompt} aria-hidden>
        $
      </span>
      <code>{command}</code>
      <button
        type="button"
        className={s.copy}
        aria-label={copied ? "Copied" : "Copy command"}
        onClick={() => {
          navigator.clipboard?.writeText(command).then(
            () => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1600);
            },
            () => undefined,
          );
        }}
      >
        <Icon name={copied ? "check" : "copy"} size={14} />
      </button>
    </div>
  );
}

const runOptions = [
  {
    icon: "box",
    title: "Docker Compose",
    body: "Og-Auth, PostgreSQL, Redis and Mailpit on your laptop in one command. The quickstart takes you to a protected API.",
    to: "/docs/quickstart",
    cta: "Quickstart",
  },
  {
    icon: "cluster",
    title: "Kubernetes",
    body: "A Helm chart with the migrations job, probes, autoscaling and a disruption budget. Stateless, so it scales sideways.",
    to: "/docs/kubernetes",
    cta: "Helm chart",
  },
  {
    icon: "cloud",
    title: "As a service",
    body: "Turn on hosted mode to run Og-Auth for others: self-serve sign-up, workspaces, production and development environments, plans.",
    to: "/docs/saas",
    cta: "Hosted mode",
  },
];

/** How the pieces fit: the browser signs in, your API verifies on its own. */
function Architecture() {
  return (
    <div className={s.arch} aria-label="Your app signs users in with Og-Auth; your API verifies their tokens with cached keys.">
      <div className={s.archNode}>
        <Icon name="browser" size={18} />
        <strong>Your app</strong>
        <span>React components or hosted pages</span>
      </div>
      <div className={s.archLink}>
        <span>sign in</span>
        <i />
      </div>
      <div className={`${s.archNode} ${s.archCore}`}>
        <LogoMark size={22} />
        <strong>Og-Auth</strong>
        <span>One Go binary</span>
        <div className={s.archStores}>
          <em>PostgreSQL</em>
          <em>Redis</em>
        </div>
      </div>
      <div className={s.archLink}>
        <span>keys, once</span>
        <i />
      </div>
      <div className={s.archNode}>
        <Icon name="server" size={18} />
        <strong>Your API</strong>
        <span>Verifies tokens in-process</span>
      </div>
    </div>
  );
}

/** A still of the sandbox: the Acme Tasks app above its network panel. */
function DemoPreview() {
  const rows = [
    ["Browser → Og-Auth", "POST", "/v1/signin/password", "200"],
    ["API → Og-Auth", "GET", "/.well-known/jwks.json", "200"],
    ["Browser → API", "GET", "/api/tasks", "200"],
    ["Browser → API", "POST", "/api/tasks/export", "403"],
    ["Og-Auth → API", "POST", "/webhooks/ogauth", "204"],
  ];
  return (
    <div className={s.demo} aria-hidden>
      <div className={s.windowBar}>
        <div className={s.dots}>
          <span />
          <span />
          <span />
        </div>
        <span className={s.windowTitle}>Sandbox · Acme Tasks</span>
      </div>
      <div className={s.demoApp}>
        <div className={s.demoHead}>
          <strong>Acme&apos;s tasks</strong>
          <span className={s.demoOrg}>Acme ▾</span>
        </div>
        {[
          ["Ship the demos", true],
          ["Review the SDK docs", false],
          ["Rotate signing keys", false],
        ].map(([t, done]) => (
          <div key={t} className={s.demoTask}>
            <span className={done ? s.demoBoxDone : s.demoBox}>{done ? <Icon name="check" size={10} /> : null}</span>
            <span className={done ? s.demoDone : undefined}>{t}</span>
          </div>
        ))}
      </div>
      <div className={s.demoNet}>
        <span className={s.eyebrowSmall}>Network</span>
        {rows.map(([who, m, path, status]) => (
          <div key={path} className={s.demoRow}>
            <span className={s.demoWho}>{who}</span>
            <code>
              {m} {path}
            </code>
            <span className={status.startsWith("2") ? s.demoOk : s.demoWarn}>{status}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

const docGroups = [
  { title: "Quickstart", body: "From docker compose up to a protected Go API and a React sign-in page.", to: "/docs/quickstart", icon: "rocket" },
  { title: "SDKs", body: "Go, Node.js, Python, JavaScript and React, and Next.js.", to: "/docs/sdk-go", icon: "code" },
  { title: "Guides", body: "Projects, SSO, organizations, MFA policies, M2M, webhooks and hooks.", to: "/docs/projects", icon: "book" },
  { title: "Running Og-Auth", body: "Configuration, operations, Kubernetes, hosted mode and performance.", to: "/docs/configuration", icon: "settings" },
];

export default function Home() {
  useReveal();
  const { siteConfig } = useDocusaurusContext();
  const api = useBaseUrl("/api/");
  const playground = useBaseUrl("/playground/");
  return (
    <Layout title="Authentication you can own" description={siteConfig.themeConfig.metadata?.[0]?.content}>
      <main className={s.landing}>
        {/* Hero */}
        <section className={s.hero}>
          <div aria-hidden className={s.grid} />
          <div aria-hidden className={`${s.glow} ${s.glowHero}`} />
          <div className={`${s.container} ${s.heroInner}`}>
            <div>
              <p className={`${s.badge} ${s.rise}`}>
                <span /> Open source · Apache 2.0
              </p>
              <h1 className={`${s.display} ${s.rise}`} style={{ animationDelay: "80ms" }}>
                Authentication you can <em>own</em>.
              </h1>
              <p className={`${s.lede} ${s.rise}`} style={{ animationDelay: "160ms" }}>
                Sign-in, sessions, organizations and enterprise SSO for your apps. One binary next to PostgreSQL and Redis, with tokens your services
                verify on their own.
              </p>
              <div className={`${s.actions} ${s.rise}`} style={{ animationDelay: "240ms" }}>
                <Link to="/docs/quickstart" className={s.primary}>
                  Read the quickstart <Icon name="arrow" size={16} />
                </Link>
                <a href={playground} target="_self" className={s.secondary}>
                  <Icon name="play" size={15} /> Try it in your browser
                </a>
              </div>
              <div className={s.rise} style={{ animationDelay: "320ms" }}>
                <CopyCommand command="docker compose up --build -d" />
              </div>
            </div>

            <div className={s.heroArt}>
              {/* The sign-in card sits behind; the token it produced sits in front. */}
              <div className={`${s.signInWrap} ${s.rise}`} style={{ animationDelay: "120ms" }}>
                <SignInPreview />
              </div>
              <div className={`${s.tokenWrap} ${s.rise}`} style={{ animationDelay: "380ms" }}>
                <TokenCard />
              </div>
            </div>
          </div>
        </section>

        {/* Standards */}
        <section aria-label="Standards" className={s.standards}>
          <ul className={s.container}>
            {standards.map((x, i) => (
              <li key={x} data-reveal className={s.reveal} style={delay(i * 60)}>
                {x}
              </li>
            ))}
          </ul>
        </section>

        {/* Features */}
        <section id="features" className={`${s.container} ${s.section}`}>
          <div data-reveal className={`${s.reveal} ${s.heading}`}>
            <p className={s.eyebrow}>Everything sign-in needs</p>
            <h2 className={s.h2}>From the first sign-up to the enterprise deal.</h2>
          </div>
          <div className={s.features}>
            {features.map((f, i) => (
              <Link key={f.title} to={f.to} data-reveal className={`${s.reveal} ${s.feature}`} style={delay((i % 3) * 90)}>
                <span className={s.featureIcon}>
                  <Icon name={f.icon} size={18} />
                </span>
                <h3>{f.title}</h3>
                <p>{f.body}</p>
                <span className={s.more}>
                  Read the guide <Icon name="arrow" size={13} />
                </span>
              </Link>
            ))}
          </div>
        </section>

        {/* Developers */}
        <section id="developers" className={s.band}>
          <div className={`${s.container} ${s.section} ${s.split}`}>
            <div data-reveal className={s.reveal}>
              <p className={s.eyebrow}>For developers</p>
              <h2 className={s.h2}>
                A few lines in your API. <em>None</em> in your hot path.
              </h2>
              <p className={s.body}>
                SDKs for Go, Node, Python, React and Next.js. Middleware checks the token&apos;s signature against cached keys, so a request costs
                microseconds, not a round trip.
              </p>
              <ul className={s.checks}>
                {["Prebuilt, themeable sign-in components", "Typed Admin API from an OpenAPI spec", "Webhooks signed and retried for you"].map((t) => (
                  <li key={t}>
                    <span>
                      <Icon name="check" size={12} />
                    </span>
                    {t}
                  </li>
                ))}
              </ul>
            </div>
            <div data-reveal className={s.reveal} style={delay(120)}>
              <Code />
            </div>
          </div>
        </section>

        {/* How it fits */}
        <section className={`${s.container} ${s.section}`}>
          <div data-reveal className={`${s.reveal} ${s.heading} ${s.centered}`}>
            <p className={s.eyebrow}>How it fits</p>
            <h2 className={s.h2}>
              Sign in once. Verify <em>everywhere</em>, offline.
            </h2>
            <p className={s.body}>
              Og-Auth issues short-lived tokens signed with keys your services fetch once and cache. Strict verifiers also follow a live stream of
              revocations, so a signed-out session stops working within seconds.
            </p>
          </div>
          <div data-reveal className={s.reveal} style={delay(100)}>
            <Architecture />
          </div>
          <div className={s.runGrid}>
            {runOptions.map((o, i) => (
              <div key={o.title} data-reveal className={`${s.reveal} ${s.run}`} style={delay(i * 90)}>
                <span className={s.featureIcon}>
                  <Icon name={o.icon} size={18} />
                </span>
                <h3>{o.title}</h3>
                <p>{o.body}</p>
                <Link to={o.to} className={s.more}>
                  {o.cta} <Icon name="arrow" size={13} />
                </Link>
              </div>
            ))}
          </div>
        </section>

        {/* Live demo */}
        <section id="demo" className={s.band}>
          <div className={`${s.container} ${s.section} ${s.split}`}>
            <div data-reveal className={s.reveal}>
              <p className={s.eyebrow}>Live demo</p>
              <h2 className={s.h2}>
                Try it <em>before</em> you install anything.
              </h2>
              <p className={s.body}>
                Acme Tasks is a small app built with every SDK. The sandbox runs it in your browser: the real React components and the real
                Node.js verifier, against a simulated Og-Auth. A network panel shows each request and decodes every token.
              </p>
              <ol className={s.steps}>
                {[
                  "Sign up, and confirm your email from the sandbox inbox",
                  "Join an organization and watch roles appear in your token",
                  "Export your tasks to see step-up verification",
                  "Sign out everywhere, and watch the API refuse the old token",
                ].map((t, i) => (
                  <li key={t}>
                    <span>{i + 1}</span>
                    {t}
                  </li>
                ))}
              </ol>
              <div className={s.actions}>
                <a href={playground} target="_self" className={s.primary}>
                  Open the sandbox <Icon name="arrow" size={16} />
                </a>
                <Link to="/docs/examples" className={s.secondary}>
                  Run the demos locally
                </Link>
              </div>
            </div>
            <a href={playground} target="_self" data-reveal className={`${s.reveal} ${s.demoLink}`} style={delay(120)} aria-label="Open the sandbox">
              <DemoPreview />
            </a>
          </div>
        </section>

        {/* The docs */}
        <section className={s.band}>
          <div className={`${s.container} ${s.section}`}>
            <div data-reveal className={`${s.reveal} ${s.heading}`}>
              <p className={s.eyebrow}>Documentation</p>
              <h2 className={s.h2}>Start reading.</h2>
            </div>
            <div className={s.docsGrid}>
              {docGroups.map((g, i) => (
                <Link key={g.title} to={g.to} data-reveal className={`${s.reveal} ${s.docCard}`} style={delay(i * 70)}>
                  <Icon name={g.icon} size={18} />
                  <h3>{g.title}</h3>
                  <p>{g.body}</p>
                  <span className={s.docArrow}>
                    <Icon name="arrow" size={16} />
                  </span>
                </Link>
              ))}
              <a href={api} target="_self" data-reveal className={`${s.reveal} ${s.docCard} ${s.docWide}`} style={delay(280)}>
                <Icon name="braces" size={18} />
                <h3>API reference</h3>
                <p>Every endpoint of the Auth, Admin and Platform APIs, rendered from the OpenAPI spec.</p>
                <span className={s.docArrow}>
                  <Icon name="arrow" size={16} />
                </span>
              </a>
            </div>
          </div>
        </section>

        {/* Call to action */}
        <section className={s.cta}>
          <div aria-hidden className={`${s.glow} ${s.glowCta}`} />
          <div data-reveal className={`${s.reveal} ${s.ctaInner}`}>
            <h2 className={s.display2}>
              Ship sign-in today. <em>Keep</em> it for good.
            </h2>
            <p>Run it on your own infrastructure, with your data in your database. The quickstart gets you from a clone to a protected API.</p>
            <div className={s.ctaActions}>
              <Link to="/docs/quickstart" className={s.primary}>
                Get started <Icon name="arrow" size={16} />
              </Link>
              <Link href={siteConfig.customFields?.repo} className={s.ghost}>
                <Icon name="github" size={16} /> View on GitHub
              </Link>
            </div>
          </div>
        </section>
      </main>
    </Layout>
  );
}
