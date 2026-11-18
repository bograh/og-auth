import { MfaSetup, OgAuthError, useOgAuth, useOrganization } from "@og-auth/react";
import { useEffect, useId, useState, type FormEvent } from "react";

import { ApiError, describe, useApi, type Task } from "../api";
import { Notice, PanelHeader, SdkNote } from "../ui";

interface ExportResult {
  exported_at: string | number;
  org_id: string;
  tasks: Task[];
}

/**
 * Where the step-up flow is. The API answers the export with one 403 code
 * per missing requirement, and each maps to a step here:
 *   mfa_required              → set up an authenticator if needed, then confirm with a code
 *   reauthentication_required → confirm with a password or a code
 */
type Step = { kind: "idle" } | { kind: "setup" } | { kind: "confirm"; needsMfa: boolean };

export function ExportPanel() {
  const api = useApi();
  const client = useOgAuth();
  const { orgId } = useOrganization();
  const [step, setStep] = useState<Step>({ kind: "idle" });
  const [result, setResult] = useState<ExportResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function exportTasks() {
    setBusy(true);
    setError("");
    try {
      setResult(await api<ExportResult>("/api/tasks/export", { method: "POST" }));
      setStep({ kind: "idle" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "mfa_required") {
        // Step up with an authenticator code. Without one yet, set one up
        // first: <MfaSetup> enrolls it, then the code proves this session.
        const factors = await client.listMfaFactors().catch(() => []);
        setStep(factors.some((f) => f.type === "totp" && f.verified) ? { kind: "confirm", needsMfa: true } : { kind: "setup" });
      } else if (err instanceof ApiError && err.code === "reauthentication_required") {
        setStep({ kind: "confirm", needsMfa: false });
      } else {
        setStep({ kind: "idle" });
        setError(describe(err));
      }
    } finally {
      setBusy(false);
    }
  }

  // Confirming the new authenticator proves a second factor, so Og-Auth marks
  // this session as two-step verified. A fresh token carries "mfa" in amr:
  // retry with it, and ask for a code only if the API still wants one.
  async function afterSetup() {
    setStep({ kind: "idle" });
    await client.refresh().catch(() => null);
    await exportTasks();
  }

  return (
    <section className="panel">
      <PanelHeader title="Export">
        Download every task in the organization. A sensitive action, so the API asks for more than a valid session: the{" "}
        <code>tasks:export</code> permission, two-step verification, and a sign-in within the last 5 minutes.
      </PanelHeader>

      {!orgId ? (
        <p className="empty-inline">Choose an organization first: exports are per organization.</p>
      ) : step.kind === "setup" ? (
        <div className="card stepup">
          <h3>Set up two-step verification</h3>
          <p className="muted">Exports need a second factor. Add an authenticator app, then confirm with a code from it.</p>
          {/* <MfaSetup> doesn't wrap itself in .ogauth-root, so give it one for the theme. */}
          <div className="ogauth-root">
            <MfaSetup onDone={() => void afterSetup()} />
          </div>
          <button type="button" className="button button-ghost" onClick={() => setStep({ kind: "idle" })}>
            Cancel
          </button>
        </div>
      ) : step.kind === "confirm" ? (
        <ConfirmIdentity needsMfa={step.needsMfa} onConfirmed={() => void exportTasks()} onCancel={() => setStep({ kind: "idle" })} />
      ) : (
        <div className="export-actions">
          <button type="button" className="button button-primary" disabled={busy} onClick={() => void exportTasks()}>
            {busy ? "Exporting…" : "Export tasks"}
          </button>
        </div>
      )}

      <Notice>{error}</Notice>

      {result && step.kind === "idle" ? <ExportPreview result={result} /> : null}

      <SdkNote>
        The API uses <code>requirePermission</code>, <code>requireMFA</code> and <code>requireRecentAuth(300)</code>. Here,{" "}
        <code>&lt;MfaSetup&gt;</code> enrolls an authenticator (which also marks this session as verified, so a refreshed token carries{" "}
        <code>mfa</code>) and <code>useOgAuth().reauthenticate()</code> renews the session's{" "}
        <code>auth_time</code> (and, with a code, adds <code>mfa</code> to <code>amr</code>), then the export is retried.
      </SdkNote>
    </section>
  );
}

/** "Confirm it's you": calls client.reauthenticate with a password or an authenticator code. */
function ConfirmIdentity({ needsMfa, onConfirmed, onCancel }: { needsMfa: boolean; onConfirmed: () => void; onCancel: () => void }) {
  const client = useOgAuth();
  const [method, setMethod] = useState<"password" | "totp" | "recovery">(needsMfa ? "totp" : "password");
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fieldId = useId();

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const v = value.trim();
      await client.reauthenticate(method === "password" ? { password: value } : method === "totp" ? { totp: v } : { recoveryCode: v });
      onConfirmed();
    } catch (err) {
      setError(err instanceof OgAuthError ? err.message : "Something went wrong. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const methods = needsMfa
    ? ([
        ["totp", "Authenticator code"],
        ["recovery", "Recovery code"],
      ] as const)
    : ([
        ["password", "Password"],
        ["totp", "Authenticator code"],
      ] as const);

  return (
    <form className="card stepup" onSubmit={(e) => void submit(e)}>
      <h3>Confirm it's you</h3>
      <p className="muted">
        {needsMfa ? "Enter a code from your authenticator app to verify this session with a second factor." : "You signed in a while ago. Confirm it's you to continue."}
      </p>
      <fieldset className="segmented">
        <legend className="visually-hidden">Confirm with</legend>
        {methods.map(([m, label]) => (
          <label key={m} className={method === m ? "segment selected" : "segment"}>
            <input type="radio" name="method" value={m} checked={method === m} onChange={() => {
                setMethod(m);
                setValue("");
              }}
            />
            {label}
          </label>
        ))}
      </fieldset>
      <div className="field">
        <label htmlFor={fieldId}>{method === "password" ? "Password" : method === "totp" ? "6-digit code" : "Recovery code"}</label>
        {method === "password" ? (
          <input id={fieldId} className="input" type="password" autoComplete="current-password" required value={value} onChange={(e) => setValue(e.target.value)} aria-invalid={error ? true : undefined} />
        ) : (
          <input
            id={fieldId}
            className="input mono"
            inputMode={method === "totp" ? "numeric" : "text"}
            autoComplete="one-time-code"
            required
            value={value}
            onChange={(e) => setValue(e.target.value)}
            aria-invalid={error ? true : undefined}
          />
        )}
      </div>
      <Notice>{error}</Notice>
      <div className="row">
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? "Checking…" : "Confirm and export"}
        </button>
        <button type="button" className="button button-ghost" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function ExportPreview({ result }: { result: ExportResult }) {
  const json = JSON.stringify(result, null, 2);
  const [href, setHref] = useState("");
  useEffect(() => {
    const url = URL.createObjectURL(new Blob([json], { type: "application/json" }));
    setHref(url);
    return () => URL.revokeObjectURL(url);
  }, [json]);
  return (
    <div className="card">
      <div className="row spread">
        <h3>
          Exported {result.tasks.length} {result.tasks.length === 1 ? "task" : "tasks"}
        </h3>
        {href ? (
          <a className="button button-secondary button-small" href={href} download={`tasks-${result.org_id}.json`}>
            Download JSON
          </a>
        ) : null}
      </div>
      <pre className="code-block" tabIndex={0} aria-label="Exported JSON">
        {json}
      </pre>
    </div>
  );
}
