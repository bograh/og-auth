import type { OgAuthError } from "@og-auth/js";
import { useId, type InputHTMLAttributes, type ReactNode } from "react";

interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: string | undefined;
  error?: string | undefined;
}

/** A labelled input whose hint and error are announced by screen readers. */
export function Field({ label, hint, error, ...input }: FieldProps) {
  const id = useId();
  const describedBy = [hint ? `${id}-hint` : "", error ? `${id}-error` : ""].filter(Boolean).join(" ");
  return (
    <div className="ogauth-field">
      <label className="ogauth-label" htmlFor={id}>
        {label}
      </label>
      <input id={id} className="ogauth-input" aria-invalid={error ? true : undefined} aria-describedby={describedBy || undefined} {...input} />
      {hint && !error && (
        <span id={`${id}-hint`} className="ogauth-hint">
          {hint}
        </span>
      )}
      {error && (
        <span id={`${id}-error`} className="ogauth-field-error">
          {error}
        </span>
      )}
    </div>
  );
}

/** Shows a form-level error. Field errors are shown next to their fields instead. */
export function ErrorAlert({ error }: { error: OgAuthError | null }) {
  if (!error || Object.keys(error.fields).length > 0) return null;
  return (
    <p role="alert" className="ogauth-alert ogauth-alert-error">
      {error.message}
    </p>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="ogauth-alert ogauth-alert-success">
      {children}
    </p>
  );
}

export function SubmitButton({ loading, children }: { loading: boolean; children: ReactNode }) {
  return (
    <button type="submit" className="ogauth-button" disabled={loading}>
      {loading ? "Please wait…" : children}
    </button>
  );
}

export const providerLabels: Record<string, string> = { google: "Google", github: "GitHub", microsoft: "Microsoft", apple: "Apple" };
