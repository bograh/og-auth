import { useState, type FormEvent } from "react";

import { useOgAuthContext, useSignUp } from "../context";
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
          <h2 className="ogauth-title">Check your email</h2>
          <p className="ogauth-subtitle">
            We sent a confirmation link to {pendingEmail}. Open it to finish creating your account. The link expires in 24 hours.
          </p>
          <ErrorAlert error={error} />
          {resent ? (
            <Notice>Sent again. It can take a minute to arrive.</Notice>
          ) : (
            <button
              type="button"
              className="ogauth-button ogauth-button-secondary"
              disabled={isLoading}
              onClick={() => void resendVerification().then((ok) => ok && setResent(true))}
            >
              Resend email
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div {...root}>
      <div className="ogauth-card">
        <h2 className="ogauth-title">Create your account</h2>
        <ErrorAlert error={error} />
        <form className="ogauth-form" onSubmit={(e) => void submit(e)}>
          <Field label="Name (optional)" autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} error={error?.fields["display_name"]} />
          <Field
            label="Email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            error={error?.fields["email"]}
          />
          <Field
            label="Password"
            type="password"
            autoComplete="new-password"
            required
            minLength={10}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            hint="At least 10 characters."
            error={error?.fields["password"]}
          />
          <SubmitButton loading={isLoading}>Create account</SubmitButton>
        </form>
        {signInUrl && (
          <p className="ogauth-footer">
            Already have an account?{" "}
            <a className="ogauth-link" href={signInUrl}>
              Sign in
            </a>
          </p>
        )}
      </div>
    </div>
  );
}
