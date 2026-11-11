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

  return (
    <>
      {brand?.logo && <img className="hosted-logo" src={brand.logo} alt={name || "Logo"} />}
      {name && <p className="hosted-title">{name}</p>}
      {authorizing ? (
        <OAuthConsent signIn={<SignInOrUp />} />
      ) : (
        <AccountPages />
      )}
    </>
  );
}

function AccountPages() {
  return (
    <>
      <SignedOut>
        <SignInOrUp />
      </SignedOut>
      <SignedIn>
          <div className="hosted-wide">
            <div className="hosted-row">
              <span>Your account</span>
              <UserButton />
            </div>
            <UserProfile />
          </div>
        </SignedIn>
    </>
  );
}
