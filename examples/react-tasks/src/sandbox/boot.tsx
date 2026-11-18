import "./sandbox.css";

import { createOgAuth, OgAuthProvider, type OgAuthClient } from "@og-auth/react";
import { StrictMode, useCallback, useState } from "react";
import { createRoot } from "react-dom/client";

import { App } from "../App";
import { Inspector } from "./Inspector";
import { SandboxPanel } from "./Panel";
import { createSandbox, type Sandbox } from "./sandbox";

/** Starts the simulated Og-Auth and API, then renders the app inside the sandbox chrome. */
export async function boot(root: HTMLElement): Promise<void> {
  root.innerHTML = '<p class="sbx-starting" role="status">Starting the sandbox…</p>';
  let sandbox: Sandbox;
  try {
    sandbox = await createSandbox();
  } catch (err) {
    console.error(err);
    root.innerHTML =
      '<div class="sbx-starting" role="alert"><p><strong>The sandbox couldn\'t start.</strong></p><p>It needs Web Crypto, which browsers only offer on https pages (or localhost). Try a current version of Chrome, Firefox, Safari or Edge.</p></div>';
    return;
  }
  root.innerHTML = "";
  createRoot(root).render(
    <StrictMode>
      <Shell sandbox={sandbox} />
    </StrictMode>,
  );
}

/** Where "Back to the docs" goes: a same-origin ?back= URL, or the previous page. */
function backTarget(): { href: string } | { history: true } | null {
  const raw = new URL(window.location.href).searchParams.get("back");
  if (raw) {
    try {
      const u = new URL(raw, window.location.href);
      if (u.origin === window.location.origin && (u.protocol === "https:" || u.protocol === "http:")) return { href: u.toString() };
    } catch {
      // ignore a malformed parameter
    }
  }
  try {
    if (document.referrer && new URL(document.referrer).origin === window.location.origin && window.history.length > 1) return { history: true };
  } catch {
    // no usable referrer
  }
  return null;
}

function Shell({ sandbox }: { sandbox: Sandbox }) {
  const make = useCallback(() => createOgAuth({ issuer: sandbox.og.issuer, appId: sandbox.og.appId, fetch: sandbox.net.fetchFor("browser") }), [sandbox]);
  // A new client per "page load": opening an emailed link replaces it.
  const [page, setPage] = useState<{ n: number; client: OgAuthClient }>(() => ({ n: 0, client: make() }));
  const [appKey, setAppKey] = useState(0);
  const [panelOpen, setPanelOpen] = useState(false);
  const [back] = useState(backTarget);

  /**
   * In real life an emailed link opens the app in a fresh page load. Here the
   * tab moves to the link's URL and the SDK starts again from scratch, while
   * the simulated server keeps its state (as a real one would).
   */
  const openLink = useCallback(
    (url: string) => {
      page.client.stop();
      window.history.replaceState(null, "", url);
      setPage((p) => ({ n: p.n + 1, client: make() }));
      setPanelOpen(false);
    },
    [page.client, make],
  );

  return (
    <div className="sbx">
      <header className="sbx-banner">
        <span className="sbx-badge">Sandbox</span>
        <p className="sbx-banner-text">
          Runs entirely in your browser. Og-Auth is simulated; the React and Node SDKs are the real ones. Nothing leaves this tab; reloading
          resets it.
        </p>
        <div className="sbx-banner-actions">
          {back ? (
            "href" in back ? (
              <a className="sbx-banner-link" href={back.href}>
                ← Back to the docs
              </a>
            ) : (
              <button type="button" className="sbx-banner-link" onClick={() => window.history.back()}>
                ← Back to the docs
              </button>
            )
          ) : null}
          <button type="button" className="sbx-banner-button sbx-panel-toggle" aria-expanded={panelOpen} aria-controls="sbx-panel" onClick={() => setPanelOpen((o) => !o)}>
            {panelOpen ? "Close tools" : "Sandbox tools"}
          </button>
        </div>
      </header>
      <OgAuthProvider key={page.n} client={page.client}>
        <div className="sbx-body">
          <div className="sbx-app">
            <App key={appKey} />
          </div>
          <SandboxPanel sandbox={sandbox} open={panelOpen} onClose={() => setPanelOpen(false)} onOpenLink={openLink} onMembershipChanged={() => setAppKey((k) => k + 1)} />
        </div>
      </OgAuthProvider>
      <Inspector sandbox={sandbox} />
    </div>
  );
}
