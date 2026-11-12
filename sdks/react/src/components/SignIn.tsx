import { OgAuthError, passkeysSupported, type Provider } from "@og-auth/js";
import { useEffect, useState, type FormEvent } from "react";

import { useOgAuthContext, useSignIn, useStrings } from "../context";
import { rootProps, type Appearance } from "../styles";
import { MfaEnrollment } from "./MfaSetup";
import { ErrorAlert, Field, Notice, providerLabels, SubmitButton } from "./parts";

export interface SignInProps {
  /** Called once the user is signed in. */
  onSignedIn?: () => void;
  /** Link to your sign-up page; shown as "Create an account". */
  signUpUrl?: string;
  /** Where social providers send the user back. Must be registered on the app. Defaults to the current page. */
  redirectUri?: string;
  /** Offer "email me a sign-in link". Default true. */
  magicLink?: boolean;
  /** Offer passkey sign-in when the browser supports it. Default true. */
  passkeys?: boolean;
  /** Offer "Use single sign-on" for work emails (SAML). Default false. */
  sso?: boolean;
  /**
   * Offer one-time sign-in codes: "email" (a code to the address typed in,
   * which also signs up a new address), "phone" (by SMS, to a verified
   * number) or "both". Off by default.
   */
  codes?: "email" | "phone" | "both";
  appearance?: Appearance;
}

type View = "password" | "forgot" | "forgotSent" | "resetDone" | "magicSent" | "phone" | "code";
type CodeTo = { email: string } | { phone: string };

/**
 * A complete sign-in form: password, magic link, passkeys, two-step
 * verification (code, recovery code or passkey), social providers, "forgot
 * password", and the reset form that opens from the emailed link.
 */
export function SignIn({ onSignedIn, signUpUrl, redirectUri, magicLink = true, passkeys = true, sso = false, codes, appearance }: SignInProps) {
  const { client, pendingAction, clearPendingAction, appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const signIn = useSignIn();
  const [view, setView] = useState<View>("password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [providers, setProviders] = useState<{ key: Provider; label: string }[]>([]);
  const [busy, setBusy] = useState(false);
  const [flowError, setFlowError] = useState<OgAuthError | null>(null);
  const [resent, setResent] = useState(false);
  const [canPasskey] = useState(() => passkeys && passkeysSupported());
  const [phone, setPhone] = useState("");
  const [codeTo, setCodeTo] = useState<CodeTo | null>(null);
  const [codeToken, setCodeToken] = useState("");
  const [signInCode, setSignInCode] = useState("");
  const [codeResent, setCodeResent] = useState(false);
  const emailCodes = codes === "email" || codes === "both";
  const phoneCodes = codes === "phone" || codes === "both";

  useEffect(() => {
    let cancelled = false;
    client
      .getApp()
      .then((app) => {
        if (cancelled) return;
        // Built-in providers by type, then generic OIDC ones by slug and name.
        setProviders([
          ...app.providers.filter((p) => p !== "oidc").map((p) => ({ key: p, label: providerLabels[p] ?? p })),
          ...(app.oidc_providers ?? []).map((p) => ({ key: p.slug, label: p.name })),
        ]);
      })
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

  /** Runs a request with the shared busy/error state. */
  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    setBusy(true);
    setFlowError(null);
    try {
      return await fn();
    } catch (err) {
      setFlowError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
      return undefined;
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

  /** Sends a sign-in code and opens the form to type it in. */
  function sendCode(to: CodeTo, again = false) {
    void run(() => client.requestSignInCode(to)).then((token) => {
      if (!token) return;
      setCodeTo(to);
      setCodeToken(token);
      setSignInCode("");
      setCodeResent(again);
      setView("code");
    });
  }

  function submitSignInCode(e: FormEvent) {
    e.preventDefault();
    void run(() => client.verifySignInCode(codeToken, signInCode.trim())).then((res) => {
      if (!res) return;
      setSignInCode("");
      if (res.status === "signedIn") onSignedIn?.();
      else if (res.status === "mfaRequired") signIn.continueWithMfa(res.mfaToken);
      else if (res.status === "mfaEnrollmentRequired") signIn.continueWithEnrollment(res.mfaToken);
    });
  }

  const root = rootProps(inherited, appearance);

  // --- reset form, opened from the emailed link ---
  if (resetToken) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.newPasswordTitle}</h2>
          <p className="ogauth-subtitle">{t.newPasswordPrompt}</p>
          <ErrorAlert error={error} />
          <form
            className="ogauth-form"
            onSubmit={(e) => {
              e.preventDefault();
              void run(async () => {
                await client.resetPassword(resetToken, newPassword);
                return true;
              }).then((ok) => {
                if (ok) {
                  setNewPassword("");
                  clearPendingAction();
                  setView("resetDone");
                }
              });
            }}
          >
            <Field
              label={t.newPassword}
              type="password"
              autoComplete="new-password"
              required
              minLength={10}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              hint={t.passwordHint}
              error={error?.fields["new_password"]}
            />
            <SubmitButton loading={busy}>{t.changePassword}</SubmitButton>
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
                {t.requestNewLink}
              </button>
            </p>
          )}
        </div>
      </div>
    );
  }

  // --- required two-step verification set-up (MFA policy) ---
  if (signIn.enrollmentToken) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.mfaEnrollTitle}</h2>
          <MfaEnrollment
            mfaToken={signIn.enrollmentToken}
            onDone={() => {
              signIn.reset();
              onSignedIn?.();
            }}
          />
          <p className="ogauth-footer">
            <button type="button" className="ogauth-link" onClick={() => signIn.reset()}>
              {t.backToSignIn}
            </button>
          </p>
        </div>
      </div>
    );
  }

  // --- two-step verification ---
  if (signIn.mfaRequired) {
    const mfaToken = pendingAction?.type === "mfa" ? pendingAction.mfaToken : undefined;
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.mfaTitle}</h2>
          <p className="ogauth-subtitle">{useRecovery ? t.mfaRecoveryPrompt : t.mfaCodePrompt}</p>
          <ErrorAlert error={error} />
          <form className="ogauth-form" onSubmit={(e) => void submitCode(e)}>
            <Field
              label={useRecovery ? t.recoveryCode : t.code}
              inputMode={useRecovery ? "text" : "numeric"}
              autoComplete="one-time-code"
              autoFocus
              required
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
            <SubmitButton loading={signIn.isLoading}>{t.verify}</SubmitButton>
          </form>
          {canPasskey && (
            <div className="ogauth-stack" style={{ marginTop: 12 }}>
              <button
                type="button"
                className="ogauth-button ogauth-button-secondary"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await signIn.verifyWithPasskey(mfaToken);
                    return true;
                  }).then((ok) => ok && onSignedIn?.())
                }
              >
                {t.usePasskey}
              </button>
            </div>
          )}
          <p className="ogauth-footer ogauth-row">
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                setUseRecovery(!useRecovery);
                setCode("");
              }}
            >
              {useRecovery ? t.useAuthenticator : t.useRecoveryCode}
            </button>
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                signIn.reset();
                setCode("");
              }}
            >
              {t.backToSignIn}
            </button>
          </p>
        </div>
      </div>
    );
  }

  // --- sign-in codes ---
  if (view === "phone" || (view === "code" && codeTo)) {
    const back = (
      <p className="ogauth-footer">
        <button
          type="button"
          className="ogauth-link"
          onClick={() => {
            setFlowError(null);
            setView("password");
          }}
        >
          {t.backToSignIn}
        </button>
      </p>
    );
    if (view === "phone") {
      return (
        <div {...root}>
          <div className="ogauth-card">
            <h2 className="ogauth-title">{t.signInTitle}</h2>
            <ErrorAlert error={error} />
            <form
              className="ogauth-form"
              onSubmit={(e) => {
                e.preventDefault();
                sendCode({ phone: phone.trim() });
              }}
            >
              <Field label={t.phone} type="tel" autoComplete="tel" required autoFocus value={phone} onChange={(e) => setPhone(e.target.value)} hint={t.phoneHint} error={error?.fields["phone"]} />
              <SubmitButton loading={busy}>{t.sendCode}</SubmitButton>
            </form>
            {back}
          </div>
        </div>
      );
    }
    const to = codeTo && "email" in codeTo ? codeTo.email : (codeTo?.phone ?? "");
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.codeTitle}</h2>
          <p className="ogauth-subtitle">{t.codeSent(to)}</p>
          {codeResent && !error && <Notice>{t.newCodeSent}</Notice>}
          <ErrorAlert error={error} />
          <form className="ogauth-form" onSubmit={submitSignInCode}>
            <Field
              label={t.code}
              inputMode="numeric"
              autoComplete="one-time-code"
              autoFocus
              required
              value={signInCode}
              onChange={(e) => setSignInCode(e.target.value)}
            />
            <SubmitButton loading={busy}>{t.signIn}</SubmitButton>
          </form>
          <p className="ogauth-footer ogauth-row">
            <button type="button" className="ogauth-link" disabled={busy} onClick={() => codeTo && sendCode(codeTo, true)}>
              {t.sendNewCode}
            </button>
          </p>
          {back}
        </div>
      </div>
    );
  }

  // --- forgot password ---
  if (view === "forgot" || view === "forgotSent") {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.resetTitle}</h2>
          {view === "forgotSent" ? (
            <Notice>{t.resetSent(email)}</Notice>
          ) : (
            <>
              <p className="ogauth-subtitle">{t.resetPrompt}</p>
              <ErrorAlert error={error} />
              <form
                className="ogauth-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(async () => {
                    await client.forgotPassword(email);
                    return true;
                  }).then((ok) => ok && setView("forgotSent"));
                }}
              >
                <Field label={t.email} type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} error={error?.fields["email"]} />
                <SubmitButton loading={busy}>{t.sendResetLink}</SubmitButton>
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
              {t.backToSignIn}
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
        <h2 className="ogauth-title">{t.signInTitle}</h2>
        {view === "resetDone" && <Notice>{t.passwordChangedSignIn}</Notice>}
        {view === "magicSent" && <Notice>{t.magicLinkSent(email)}</Notice>}
        {verified && <Notice>{t.emailConfirmed}</Notice>}
        {linkMessage && !error && (
          <p role="alert" className="ogauth-alert ogauth-alert-error">
            {linkMessage}
          </p>
        )}
        <ErrorAlert error={error} />
        {needsVerification && (
          <p className="ogauth-footer" style={{ margin: "0 0 14px" }}>
            {resent ? (
              <span role="status">{t.confirmationSent}</span>
            ) : (
              <button
                type="button"
                className="ogauth-link"
                onClick={() =>
                  void run(async () => {
                    await client.resendVerification(email);
                    return true;
                  }).then((ok) => ok && setResent(true))
                }
              >
                {t.resendConfirmation}
              </button>
            )}
          </p>
        )}
        <form className="ogauth-form" onSubmit={(e) => void submitPassword(e)}>
          <Field label={t.email} type="email" autoComplete="email webauthn" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <Field label={t.password} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          <SubmitButton loading={signIn.isLoading}>{t.signIn}</SubmitButton>
        </form>
        <p className="ogauth-footer ogauth-row">
          <button
            type="button"
            className="ogauth-link"
            onClick={() => {
              clearPendingAction();
              setFlowError(null);
              setView("forgot");
            }}
          >
            {t.forgotPassword}
          </button>
          {magicLink && (
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                if (!email) {
                  setFlowError(new OgAuthError(0, "email_required", "Enter your email address first."));
                  return;
                }
                void run(async () => {
                  await client.requestMagicLink(email);
                  return true;
                }).then((ok) => ok && setView("magicSent"));
              }}
            >
              {t.emailMeALink}
            </button>
          )}
          {emailCodes && (
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                if (!email) {
                  setFlowError(new OgAuthError(0, "email_required", "Enter your email address first."));
                  return;
                }
                sendCode({ email });
              }}
            >
              {t.emailMeACode}
            </button>
          )}
          {phoneCodes && (
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                setFlowError(null);
                setView("phone");
              }}
            >
              {t.textMeACode}
            </button>
          )}
          {sso && (
            <button
              type="button"
              className="ogauth-link"
              onClick={() => {
                if (!email) {
                  setFlowError(new OgAuthError(0, "email_required", "Enter your work email address first."));
                  return;
                }
                void run(async () => {
                  await client.signInWithSSO(email, redirectUri);
                  return true;
                });
              }}
            >
              {t.useSSO}
            </button>
          )}
        </p>
        {(providers.length > 0 || canPasskey) && (
          <>
            <div className="ogauth-divider">{t.orDivider}</div>
            <div className="ogauth-stack">
              {canPasskey && (
                <button
                  type="button"
                  className="ogauth-button ogauth-button-secondary"
                  disabled={busy}
                  onClick={() =>
                    void run(() => client.signInWithPasskey()).then((res) => {
                      if (res?.status === "signedIn") onSignedIn?.();
                      else if (res?.status === "mfaRequired") signIn.continueWithMfa(res.mfaToken);
                      else if (res?.status === "mfaEnrollmentRequired") signIn.continueWithEnrollment(res.mfaToken);
                    })
                  }
                >
                  {t.signInWithPasskey}
                </button>
              )}
              {providers.map((p) => (
                <button key={p.key} type="button" className="ogauth-button ogauth-button-secondary" onClick={() => signIn.signInWith(p.key, redirectUri)}>
                  {t.continueWith(p.label)}
                </button>
              ))}
            </div>
          </>
        )}
        {signUpUrl && (
          <p className="ogauth-footer">
            {t.newHere}{" "}
            <a className="ogauth-link" href={signUpUrl}>
              {t.createAccount}
            </a>
          </p>
        )}
      </div>
    </div>
  );
}
