import { OgAuthError, passkeysSupported, type TotpEnrollment } from "@og-auth/js";
import { useState, type FormEvent } from "react";

import { useOgAuth, useStrings } from "../context";
import { ErrorAlert, Field, SubmitButton } from "./parts";

/** Recovery codes, shown once. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const t = useStrings();
  return (
    <div className="ogauth-stack">
      <h3 className="ogauth-title" style={{ fontSize: 16 }}>
        {t.recoveryCodesTitle}
      </h3>
      <p className="ogauth-hint">{t.recoveryCodesBody}</p>
      <ul style={{ fontFamily: "ui-monospace, monospace", columns: 2, margin: 0, paddingLeft: 18 }}>
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <button type="button" className="ogauth-button" onClick={onDone}>
        {t.done}
      </button>
    </div>
  );
}

/**
 * Sets up an authenticator app during sign-in, when an MFA policy requires
 * one (`useSignIn().enrollmentToken`). Shows the setup key, confirms a code,
 * shows the recovery codes, then signs in.
 */
export function MfaEnrollment({ mfaToken, onDone }: { mfaToken: string; onDone?: () => void }) {
  const client = useOgAuth();
  const t = useStrings();
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [code, setCode] = useState("");
  const [done, setDone] = useState<{ recoveryCodes: string[]; finish: () => Promise<unknown> } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<OgAuthError | null>(null);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    const finish = () =>
      void run(async () => {
        await done.finish();
        onDone?.();
      });
    return (
      <>
        <ErrorAlert error={error} />
        <RecoveryCodes codes={done.recoveryCodes} onDone={finish} />
      </>
    );
  }
  if (!enrollment) {
    return (
      <div className="ogauth-stack">
        <p className="ogauth-hint">{t.mfaEnrollPrompt}</p>
        <ErrorAlert error={error} />
        <button type="button" className="ogauth-button" disabled={busy} onClick={() => void run(async () => setEnrollment(await client.beginMfaEnrollment(mfaToken)))}>
          {t.addAuthenticator}
        </button>
        {passkeysSupported() && (
          <button type="button" className="ogauth-button ogauth-button-secondary" disabled={busy}
            onClick={() => void run(async () => setDone(await client.enrollPasskeyForSignIn(mfaToken)))}>
            {t.addPasskeyInstead}
          </button>
        )}
      </div>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => setDone(await client.completeMfaEnrollment(mfaToken, enrollment.factor_id, code.trim())));
  };
  return (
    <form className="ogauth-form" onSubmit={submit}>
      <p className="ogauth-hint">{t.scanPrompt}</p>
      <Field label={t.setupKey} readOnly value={enrollment.secret} />
      <Field label={t.code} inputMode="numeric" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} error={error?.message} />
      <SubmitButton loading={busy}>{t.enable}</SubmitButton>
    </form>
  );
}

/**
 * Turns on an authenticator app: shows the setup key (render
 * `enrollment.otpauth_uri` as a QR code with your own library if you
 * like), confirms a code, then shows recovery codes the first time.
 */
export function MfaSetup({ onDone }: { onDone?: () => void }) {
  const client = useOgAuth();
  const t = useStrings();
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<OgAuthError | null>(null);

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
    } finally {
      setBusy(false);
    }
  }

  if (codes) return <RecoveryCodes codes={codes} onDone={() => onDone?.()} />;
  if (!enrollment) {
    return (
      <div className="ogauth-stack">
        <ErrorAlert error={error} />
        <button type="button" className="ogauth-button" disabled={busy} onClick={() => void run(async () => setEnrollment(await client.enrollTotp()))}>
          {t.addAuthenticator}
        </button>
      </div>
    );
  }
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const recovery = await client.confirmTotp(enrollment.factor_id, code.trim());
      if (recovery) setCodes(recovery);
      else onDone?.();
    });
  };
  return (
    <form className="ogauth-form" onSubmit={submit}>
      <p className="ogauth-hint">{t.scanPrompt}</p>
      <Field label={t.setupKey} readOnly value={enrollment.secret} />
      <Field label={t.code} inputMode="numeric" autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} error={error?.message} />
      <SubmitButton loading={busy}>{t.enable}</SubmitButton>
    </form>
  );
}
