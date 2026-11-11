import type { OgAuthError, Schemas } from "@og-auth/js";
import { useEffect, useState } from "react";

import { useOgAuthContext, useSession, useStrings } from "../context";
import { rootProps, type Appearance } from "../styles";
import { MfaSetup } from "./MfaSetup";
import { ErrorAlert } from "./parts";
import { SignIn } from "./SignIn";

export interface OAuthConsentProps {
  appearance?: Appearance;
  /** Where to send the browser; defaults to `window.location.assign`. */
  navigate?: (url: string) => void;
  /** Rendered when there is no third-party sign-in request in progress. */
  children?: React.ReactNode;
  /** Shown instead of the default `<SignIn>` when someone must sign in first, e.g. to offer sign-up. */
  signIn?: React.ReactNode;
}

/**
 * The portal side of "Sign in with <your product>" (OIDC provider). Put it
 * on the page set as the project's portal app. When a third-party app sends
 * someone here, it signs them in (with every method <SignIn> supports),
 * asks for consent, and sends them back. Consent already given is not asked
 * again. Without a request in progress it renders its children.
 */
export function OAuthConsent({ appearance, navigate, children, signIn }: OAuthConsentProps) {
  const { client, pendingAction, appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const { isLoaded, isSignedIn, signOut } = useSession();
  // Kept here once seen: <SignIn> may clear the pending action (e.g. on
  // "Forgot password"), and the request must survive that.
  const [adoptedReq, setAdopted] = useState<{ id: string; silent: boolean } | null>(null);
  const adopted = adoptedReq?.id ?? null;
  const silentAdopted = adoptedReq?.silent ?? false;
  // Read straight from the pending action too, so the first render already
  // shows the sign-in for the request instead of the children (which would
  // remount the form as soon as the request is adopted).
  const requestId = adopted ?? (pendingAction?.type === "authorize" ? pendingAction.requestId : null);
  // prompt=none: answer from the existing session without showing anything.
  const silent = silentAdopted || (pendingAction?.type === "authorize" && pendingAction.silent === true);
  const [request, setRequest] = useState<Schemas["AuthorizationRequest"] | null>(null);
  const [error, setError] = useState<OgAuthError | null>(null);
  const [busy, setBusy] = useState(false);
  // Bumped after the user sets up two-step verification here, to ask again.
  const [attempt, setAttempt] = useState(0);
  const go = navigate ?? ((url: string) => window.location.assign(url));

  useEffect(() => {
    // Adopting a request handed over by the provider's URL handling.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (pendingAction?.type === "authorize") setAdopted({ id: pendingAction.requestId, silent: pendingAction.silent === true });
  }, [pendingAction]);

  useEffect(() => {
    if (!requestId || !silent || !isLoaded) return;
    // Signed in: approve, and the server turns anything that would need the
    // user (consent, a fresh sign-in, two-step) into an error for the app.
    // Signed out: login_required.
    const answer = isSignedIn ? client.decideAuthorization(requestId, true) : client.failSilentAuthorization(requestId);
    answer.then(go, (err: unknown) => setError(err as OgAuthError));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once per request
  }, [client, requestId, silent, isLoaded]);

  const decide = async (approve: boolean) => {
    if (!requestId) return;
    setBusy(true);
    setError(null);
    try {
      go(await client.decideAuthorization(requestId, approve));
    } catch (err) {
      setError(err as OgAuthError);
      setBusy(false);
    }
  };

  useEffect(() => {
    if (!requestId || !isSignedIn || silent) return;
    let cancelled = false;
    client
      .getAuthorizationRequest(requestId)
      .then((req) => {
        if (cancelled) return;
        if (!req.consent_required && !req.reauthentication_required && !req.mfa_required) {
          // Already granted: straight back to the app.
          void client.decideAuthorization(requestId, true).then(go, (err: unknown) => setError(err as OgAuthError));
          return;
        }
        setRequest(req);
      })
      .catch((err: unknown) => !cancelled && setError(err as OgAuthError));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- go is stable enough; re-running on it would re-approve
  }, [client, requestId, isSignedIn, silent, attempt]);

  if (!requestId) return <>{children}</>;
  if (!isLoaded) return null;
  if (silent) return error ? <div {...rootProps(inherited, appearance)}><ErrorAlert error={error} /></div> : null;
  if (!isSignedIn) return <>{signIn ?? <SignIn {...(appearance ? { appearance } : {})} />}</>;

  const scopeText: Record<string, string> = {
    openid: t.scopeOpenid,
    email: t.scopeEmail,
    profile: t.scopeProfile,
    offline_access: t.scopeOffline,
  };
  return (
    <div {...rootProps(inherited, appearance)}>
      <div className="ogauth-card">
        {error ? (
          <ErrorAlert error={error} />
        ) : !request ? (
          <p className="ogauth-hint">{t.consentLoading}</p>
        ) : request.mfa_required ? (
          <div className="ogauth-stack">
            <h2 className="ogauth-title">{t.mfaTitle}</h2>
            <p className="ogauth-hint">{t.consentMfaRequired(request.client_name)}</p>
            {/* Set up here; the session then counts as two-step verified. */}
            <MfaSetup onDone={() => setAttempt((n) => n + 1)} />
            <button type="button" className="ogauth-button ogauth-button-secondary" disabled={busy} onClick={() => void decide(false)}>
              {t.deny}
            </button>
          </div>
        ) : request.reauthentication_required ? (
          <div className="ogauth-stack">
            <h2 className="ogauth-title">{t.confirmItsYou}</h2>
            <p className="ogauth-hint">{t.consentReauth(request.client_name)}</p>
            <button type="button" className="ogauth-button" onClick={() => void signOut()}>
              {t.signInAgain}
            </button>
          </div>
        ) : (
          <div className="ogauth-stack">
            <h2 className="ogauth-title">{t.consentTitle(request.client_name)}</h2>
            <p className="ogauth-hint">{t.consentIntro(request.client_name)}</p>
            <ul aria-label={t.consentPermissions}>
              {request.scopes.map((s) => (
                <li key={s}>{scopeText[s] ?? s}</li>
              ))}
            </ul>
            <div className="ogauth-row">
              <button type="button" className="ogauth-button ogauth-button-secondary" disabled={busy} onClick={() => void decide(false)}>
                {t.deny}
              </button>
              <button type="button" className="ogauth-button" disabled={busy} onClick={() => void decide(true)}>
                {t.allow}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
