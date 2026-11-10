import { useState, type FormEvent } from "react";

import { useOgAuthContext, useSignUp, useStrings } from "../context";
import { rootProps, type Appearance } from "../styles";
import { ErrorAlert, Field, Notice, SubmitButton } from "./parts";

export interface SignUpProps {
  /** Link to your sign-in page; shown as "Sign in". */
  signInUrl?: string;
  appearance?: Appearance;
}

/**
 * A sign-up form. After submitting, the user is asked to confirm their
 * email; the link in that email opens your app, where the SDK completes
 * the confirmation.
 */
export function SignUp({ signInUrl, appearance }: SignUpProps) {
  const { appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const { signUp, pendingEmail, resendVerification, isLoading, error } = useSignUp();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [resent, setResent] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await signUp({ email, password, ...(name ? { displayName: name } : {}) })) setPassword("");
  }

  const root = rootProps(inherited, appearance);
  if (pendingEmail) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.checkEmailTitle}</h2>
          <p className="ogauth-subtitle">{t.checkEmailBody(pendingEmail)}</p>
          <ErrorAlert error={error} />
          {resent ? (
            <Notice>{t.sentAgain}</Notice>
          ) : (
            <button
              type="button"
              className="ogauth-button ogauth-button-secondary"
              disabled={isLoading}
              onClick={() => void resendVerification().then((ok) => ok && setResent(true))}
            >
              {t.resendEmail}
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div {...root}>
      <div className="ogauth-card">
        <h2 className="ogauth-title">{t.signUpTitle}</h2>
        <ErrorAlert error={error} />
        <form className="ogauth-form" onSubmit={(e) => void submit(e)}>
          <Field label={t.name} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} error={error?.fields["display_name"]} />
          <Field
            label={t.email}
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            error={error?.fields["email"]}
          />
          <Field
            label={t.password}
            type="password"
            autoComplete="new-password"
            required
            minLength={10}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            hint={t.passwordHint}
            error={error?.fields["password"]}
          />
          <SubmitButton loading={isLoading}>{t.createAccountButton}</SubmitButton>
        </form>
        {signInUrl && (
          <p className="ogauth-footer">
            {t.haveAccount}{" "}
            <a className="ogauth-link" href={signInUrl}>
              {t.signIn}
            </a>
          </p>
        )}
      </div>
    </div>
  );
}
