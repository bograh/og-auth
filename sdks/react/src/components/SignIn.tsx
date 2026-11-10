import { OgAuthError, type Provider } from "@og-auth/js";
import { useEffect, useState, type FormEvent } from "react";

import { useOgAuthContext, useSignIn } from "../context";
import { rootProps, type Appearance } from "../styles";
import { ErrorAlert, Field, Notice, providerLabels, SubmitButton } from "./parts";

export interface SignInProps {
  /** Called once the user is signed in. */
  onSignedIn?: () => void;
  /** Link to your sign-up page; shown as "Create an account". */
  signUpUrl?: string;
  /** Where social providers send the user back. Must be registered on the app. Defaults to the current page. */
  redirectUri?: string;
  appearance?: Appearance;
}

type View = "password" | "forgot" | "forgotSent" | "resetDone";

/**
 * A complete sign-in form: email and password, two-step verification,
 * social providers, "forgot password", and the reset form that opens from
 * the emailed link.
 */
export function SignIn({ onSignedIn, signUpUrl, redirectUri, appearance }: SignInProps) {
  const { client, pendingAction, clearPendingAction, appearance: inherited } = useOgAuthContext();
  const signIn = useSignIn();
  const [view, setView] = useState<View>("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [providers, setProviders] = useState<Provider[]>([]);
  const [busy, setBusy] = useState(false);
  const [flowError, setFlowError] = useState<OgAuthError | null>(null);
  const [resent, setResent] = useState(false);

  useEffect(() => {
    let cancelled = false;
    client
      .getApp()
      .then((app) => !cancelled && setProviders(app.providers))
      .catch(() => undefined); // social buttons are optional; the form still works
    return () => {
      cancelled = true;
    };
  }, [client]);

  const resetToken = pendingAction?.type === "reset_password" ? pendingAction.token : null;
  const linkMessage = pendingAction?.type === "error" ? pendingAction.message : null;
  const verified = pendingAction?.type === "email_verified";
  const error = flowError ?? signIn.error;
  const needsVerification = signIn.error?.code === "email_not_verified";

  /** Runs a non-sign-in request with the shared busy/error state. */
  async function run(fn: () => Promise<void>): Promise<boolean> {
    setBusy(true);
    setFlowError(null);
    try {
      await fn();
      return true;
    } catch (err) {
      setFlowError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function submitPassword(e: FormEvent) {
    e.preventDefault();
    setFlowError(null);
    if (await signIn.signIn(email, password)) {
      setPassword("");
      onSignedIn?.();
    }
  }

  async function submitCode(e: FormEvent) {
    e.preventDefault();
    if (await signIn.verifyMfa(code, useRecovery ? "recovery_code" : "totp")) {
      setCode("");
      onSignedIn?.();
    }
  }

  const root = rootProps(inherited, appearance);

  // --- reset form, opened from the emailed link ---
  if (resetToken) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">Choose a new password</h2>
          <p className="ogauth-subtitle">You’ll be signed out on all your devices.</p>
          <ErrorAlert error={error} />
          <form
            className="ogauth-form"
            onSubmit={(e) => {
              e.preventDefault();
              void run(() => client.resetPassword(resetToken, newPassword)).then((ok) => {
                if (ok) {
                  setNewPassword("");
                  clearPendingAction();
                  setView("resetDone");
                }
              });
            }}
          >
            <Field
              label="New password"
              type="password"
              autoComplete="new-password"
              required
              minLength={10}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              hint="At least 10 characters."
              error={error?.fields["new_password"]}
            />
            <SubmitButton loading={busy}>Change password</SubmitButton>
          </form>
          {error?.code === "invalid_token" && (
            <p className="ogauth-footer">
              <button
                type="button"
                className="ogauth-link"
                onClick={() => {
                  clearPendingAction();
                  setFlowError(null);
                  setView("forgot");
                }}
              >
                Request a new link
              </button>
            </p>
          )}
        </div>
      </div>
    );
  }

  // --- two-step verification ---
  if (signIn.mfaRequired) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">Two-step verification</h2>
          <p className="ogauth-subtitle">
            {useRecovery ? "Enter one of your recovery codes." : "Enter the 6-digit code from your authenticator app."}
          </p>
          <ErrorAlert error={error} />
          <form className="ogauth-form" onSubmit={(e) => void submitCode(e)}>
            <Field
              label={useRecovery ? "Recovery code" : "Code"}
              inputMode={useRecovery ? "text" : "numeric"}
              autoComplete="one-time-code"
              autoFocus
              required
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            <SubmitButton loading={signIn.isLoading}>Verify</SubmitButton>
          </form>
          <p className="ogauth-footer ogauth-row">
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                setUseRecovery(!useRecovery);
                setCode("");
              }}
            >
              {useRecovery ? "Use authenticator app" : "Use a recovery code"}
            </button>
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                signIn.reset();
                setCode("");
              }}
            >
              Back to sign in
            </button>
          </p>
        </div>
      </div>
    );
  }

  // --- forgot password ---
  if (view === "forgot" || view === "forgotSent") {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">Reset your password</h2>
          {view === "forgotSent" ? (
            <Notice>If an account exists for {email}, a reset link is on its way. The link expires in 1 hour.</Notice>
          ) : (
            <>
              <p className="ogauth-subtitle">We’ll email you a link to choose a new one.</p>
              <ErrorAlert error={error} />
              <form
                className="ogauth-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(() => client.forgotPassword(email)).then((ok) => ok && setView("forgotSent"));
                }}
              >
                <Field
                  label="Email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  error={error?.fields["email"]}
                />
                <SubmitButton loading={busy}>Send reset link</SubmitButton>
              </form>
            </>
          )}
          <p className="ogauth-footer">
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                setFlowError(null);
                setView("password");
              }}
            >
              Back to sign in
            </button>
          </p>
        </div>
      </div>
    );
  }

  // --- email and password ---
  return (
    <div {...root}>
      <div className="ogauth-card">
        <h2 className="ogauth-title">Sign in</h2>
        {view === "resetDone" && <Notice>Password changed. Sign in with your new password.</Notice>}
        {verified && <Notice>Email confirmed. You can sign in now.</Notice>}
        {linkMessage && !error && (
          <p role="alert" className="ogauth-alert ogauth-alert-error">
            {linkMessage}
          </p>
        )}
        <ErrorAlert error={error} />
        {needsVerification && (
          <p className="ogauth-footer" style={{ margin: "0 0 14px" }}>
            {resent ? (
              <span role="status">Confirmation email sent. Check your inbox.</span>
            ) : (
              <button
                type="button"
                className="ogauth-link"
                onClick={() => void run(() => client.resendVerification(email)).then((ok) => ok && setResent(true))}
              >
                Resend confirmation email
              </button>
            )}
          </p>
        )}
        <form className="ogauth-form" onSubmit={(e) => void submitPassword(e)}>
          <Field
            label="Email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
          <Field
            label="Password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <SubmitButton loading={signIn.isLoading}>Sign in</SubmitButton>
        </form>
        <p className="ogauth-footer">
          <button
            type="button"
            className="ogauth-link"
            onClick={() => {
              clearPendingAction();
              setFlowError(null);
              setView("forgot");
            }}
          >
            Forgot password?
          </button>
        </p>
        {providers.length > 0 && (
          <>
            <div className="ogauth-divider">or</div>
            <div className="ogauth-stack">
              {providers.map((p) => (
                <button key={p} type="button" className="ogauth-button ogauth-button-secondary" onClick={() => signIn.signInWith(p, redirectUri)}>
                  Continue with {providerLabels[p] ?? p}
                </button>
              ))}
            </div>
          </>
        )}
        {signUpUrl && (
          <p className="ogauth-footer">
            New here?{" "}
            <a className="ogauth-link" href={signUpUrl}>
              Create an account
            </a>
          </p>
        )}
      </div>
    </div>
  );
}
