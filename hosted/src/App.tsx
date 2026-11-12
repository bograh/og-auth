import { OAuthConsent, SignedIn, SignedOut, SignIn, SignUp, UserButton, UserProfile, useOgAuth } from "@og-auth/react";
import { useEffect, useState } from "react";

import type { Brand } from "./brand";

// "#sign-up" switches to the sign-up form; links in the forms use it.
function useHashMode(): "sign-in" | "sign-up" {
  const read = (): "sign-in" | "sign-up" => (window.location.hash === "#sign-up" ? "sign-up" : "sign-in");
  const [mode, setMode] = useState(read);
  useEffect(() => {
    const onHash = () => setMode(read());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  return mode;
}

function SignInOrUp() {
  const mode = useHashMode();
  return mode === "sign-up" ? <SignUp signInUrl="#sign-in" /> : <SignIn signUpUrl="#sign-up" sso />;
}

/**
 * The hosted pages: a third-party (OIDC) sign-in in progress gets sign-in
 * and consent; otherwise the person can sign in, sign up, reset their
 * password from the emailed link, and manage their account.
 */
export function HostedApp({ brand }: { brand?: Brand }) {
  const client = useOgAuth();
  useEffect(() => {
    if (brand?.locale) document.documentElement.lang = brand.locale;
    if (brand?.background) document.documentElement.style.setProperty("--hosted-background", brand.background);
  }, [brand]);
  const [name, setName] = useState("");
  // Decided once, from the URL as it arrived (the SDK then removes og_*), so
  // the page doesn't swap forms while the request is being picked up.
  const [authorizing] = useState(() => new URLSearchParams(window.location.search).get("og_action") === "authorize");
  useEffect(() => {
    let cancelled = false;
    client
      .getApp()
      .then((app) => {
        if (cancelled) return;
        setName(app.name);
        document.title = `Sign in to ${app.name}`;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [client]);

  const primary = brand?.appearance.variables?.colorPrimary;
  const primaryText = brand?.appearance.variables?.colorPrimaryText;
  return (
    <>
      <div className="hosted-brand">
        {brand?.logo ? (
          <img className="hosted-logo" src={brand.logo} alt={name || "Logo"} />
        ) : (
          name && (
            <span aria-hidden className="hosted-monogram" style={primary ? { background: primary, color: primaryText ?? "#fff" } : undefined}>
              {name.charAt(0).toUpperCase()}
            </span>
          )
        )}
        {name && <p className="hosted-title">{name}</p>}
      </div>
      {authorizing ? (
        <div className="hosted-stage">
          <OAuthConsent signIn={<SignInOrUp />} />
        </div>
      ) : (
        <AccountPages />
      )}
      <p className="hosted-footer">
        <svg viewBox="0 0 32 32" aria-hidden>
          <rect width="32" height="32" rx="8" fill="currentColor" opacity=".9" />
          <path d="M21.6 18.9A6.6 6.6 0 1 1 22.6 15M22.6 15v7.4M22.6 19.6h-2.8" fill="none" stroke="var(--canvas)" strokeWidth="3" strokeLinecap="round" />
        </svg>
        Secured by Og-Auth
      </p>
    </>
  );
}

function AccountPages() {
  return (
    <>
      <SignedOut>
        <div className="hosted-stage">
          <SignInOrUp />
        </div>
      </SignedOut>
      <SignedIn>
        <div className="hosted-stage hosted-wide">
          <div className="hosted-row">
            <UserButton />
          </div>
          <UserProfile />
        </div>
      </SignedIn>
    </>
  );
}
