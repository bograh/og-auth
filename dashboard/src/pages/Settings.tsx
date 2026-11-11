import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage } from "../api";
import { Button, Card, ConfirmButton, Copyable, ErrorNote, PageHeader, TextField } from "../ui";
import { useCan } from "../scopes";

type Effective = {
  email_from: string;
  password_min_length: number;
  access_ttl: number;
  refresh_ttl: number;
  session_absolute_ttl: number;
  session_idle_ttl: number;
  new_device_alerts: boolean;
  auto_link_verified_email: boolean;
  webauthn_rp_id: string;
  max_sessions: number | null;
  session_limit_policy: "evict_oldest" | "deny";
};
type Overrides = Partial<Effective>;
interface View {
  overrides: Overrides;
  effective: Effective;
  defaults: Effective;
}

const numeric = ["password_min_length", "access_ttl", "refresh_ttl", "session_absolute_ttl", "session_idle_ttl", "max_sessions"] as const;
const text = ["email_from", "webauthn_rp_id"] as const;
const flags = ["new_device_alerts", "auto_link_verified_email"] as const;

const labels: Record<keyof Effective, string> = {
  email_from: "Sender address",
  password_min_length: "Minimum password length",
  access_ttl: "Access token lifetime (seconds)",
  refresh_ttl: "Refresh token lifetime (seconds)",
  session_absolute_ttl: "Session lifetime (seconds)",
  session_idle_ttl: "Idle timeout (seconds)",
  new_device_alerts: "Email users about sign-ins from new devices",
  auto_link_verified_email: "Link social sign-ins to accounts with the same verified email",
  webauthn_rp_id: "Passkey domain (relying-party ID)",
  max_sessions: "Sessions per user across all apps",
  session_limit_policy: "At the session limit",
};

/**
 * The current project's settings (GAP-021): a blank field uses the
 * deployment's value, shown as the placeholder.
 */
export function SettingsPage() {
  const api = adminApi(useOgAuth());
  const view = useQuery({ queryKey: ["project-settings"], queryFn: () => api<View>("/project-settings") });
  if (!view.data) return <ErrorNote>{view.isError ? errorMessage(view.error) : null}</ErrorNote>;
  return (
    <>
      <SettingsForm key={JSON.stringify(view.data.overrides)} view={view.data} />
      <IssuerCard />
    </>
  );
}

interface Issuer {
  own_issuer: boolean;
  custom_domain?: string | null;
  issuer: string;
  discovery_url: string;
  jwks_url: string;
}

/** The project's token issuer: the deployment's, or its own (GAP-022). */
function IssuerCard() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const issuer = useQuery({ queryKey: ["project-issuer"], queryFn: () => api<Issuer>("/project-issuer") });
  const set = (own: boolean, domain: string | null) =>
    api<Issuer>("/project-issuer", { method: "PUT", body: { own_issuer: own, custom_domain: domain } }).then((v) => qc.setQueryData(["project-issuer"], v));
  const v = issuer.data;
  if (!v) return null;
  return <IssuerDetails v={v} canWrite={can("apps:write")} set={set} />;
}

function IssuerDetails({ v, canWrite, set }: { v: Issuer; canWrite: boolean; set: (own: boolean, domain: string | null) => Promise<unknown> }) {
  const [domain, setDomain] = useState(v.custom_domain ?? "");
  const [error, setError] = useState("");
  return (
    <div className="mt-6">
      <Card title="Token issuer">
        <div className="flex max-w-xl flex-col gap-3 text-sm">
          <p className="text-slate-600">
            {v.own_issuer
              ? "This project issues tokens under its own issuer, signed with its own keys."
              : "This project shares the deployment's issuer and signing keys; tokens are kept apart by app."}
          </p>
          <div>
            <p className="mb-1 font-medium">Issuer</p>
            <Copyable value={v.issuer} label="issuer" />
          </div>
          <div>
            <p className="mb-1 font-medium">JWKS</p>
            <Copyable value={v.jwks_url} label="JWKS URL" />
          </div>
          {canWrite && v.own_issuer && (
            <form className="flex items-end gap-2" onSubmit={(e) => { e.preventDefault(); setError(""); set(true, domain.trim() || null).catch((err: unknown) => setError(errorMessage(err))); }}>
              <TextField className="flex-1" label="Custom domain" hint="Point its DNS at this server and terminate TLS for it first." placeholder="auth.acme.com" value={domain} onChange={(e) => setDomain(e.target.value)} />
              <Button type="submit">Save domain</Button>
            </form>
          )}
          <ErrorNote>{error}</ErrorNote>
          {canWrite && (
            <div>
              <ConfirmButton
                variant="secondary"
                label={v.own_issuer ? "Use the shared issuer" : "Use an issuer of its own"}
                title={v.own_issuer ? "Go back to the shared issuer?" : "Give this project its own issuer?"}
                body="New tokens will carry the new issuer. Tokens already issued keep working until they expire. Point your APIs' SDKs at the new issuer first, or they will refuse the new tokens."
                confirmLabel="Change issuer"
                onConfirm={() => set(!v.own_issuer, null)}
              />
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

function SettingsForm({ view }: { view: View }) {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const [form, setForm] = useState<Record<string, string>>(() => {
    const next: Record<string, string> = {};
    for (const k of [...numeric, ...text, ...flags, "session_limit_policy"] as const) next[k] = view.overrides[k] === undefined ? "" : String(view.overrides[k]);
    return next;
  });
  const save = useMutation({
    mutationFn: () => {
      const body: Overrides = {};
      for (const k of numeric) if (form[k]) body[k] = Number(form[k]);
      for (const k of text) if (form[k]) body[k] = form[k];
      for (const k of flags) if (form[k]) body[k] = form[k] === "true";
      if (form.session_limit_policy) body.session_limit_policy = form.session_limit_policy as Effective["session_limit_policy"];
      return api<View>("/project-settings", { method: "PUT", body });
    },
    onSuccess: (v) => qc.setQueryData(["project-settings"], v),
  });
  const d = view.defaults;
  const readOnly = !can("apps:write");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <>
      <PageHeader title="Project settings" description="Overrides for this project. Leave a field blank to use the deployment's value." />
      <Card>
        <form className="flex max-w-xl flex-col gap-4" onSubmit={submit}>
          {[...text, ...numeric].map((k) => (
            <TextField
              key={k}
              label={labels[k]}
              type={numeric.includes(k as (typeof numeric)[number]) ? "number" : "text"}
              placeholder={d[k] === null ? "No limit" : String(d[k])}
              value={form[k] ?? ""}
              disabled={readOnly}
              onChange={(e) => setForm({ ...form, [k]: e.target.value })}
              error={save.error && "fields" in save.error ? (save.error as { fields: Record<string, string> }).fields[k] : undefined}
            />
          ))}
          {flags.map((k) => (
            <div key={k} className="flex flex-col gap-1 text-sm">
              <label htmlFor={`setting-${k}`} className="font-medium text-slate-800">{labels[k]}</label>
              <select id={`setting-${k}`} disabled={readOnly} value={form[k] ?? ""} onChange={(e) => setForm({ ...form, [k]: e.target.value })}
                className="rounded-md border border-slate-300 bg-white px-3 py-2">
                <option value="">Deployment default ({d[k] ? "on" : "off"})</option>
                <option value="true">On</option>
                <option value="false">Off</option>
              </select>
            </div>
          ))}
          <div className="flex flex-col gap-1 text-sm">
            <label htmlFor="setting-session_limit_policy" className="font-medium text-slate-800">{labels.session_limit_policy}</label>
            <select id="setting-session_limit_policy" disabled={readOnly} value={form.session_limit_policy ?? ""} onChange={(e) => setForm({ ...form, session_limit_policy: e.target.value })}
              className="rounded-md border border-slate-300 bg-white px-3 py-2">
              <option value="">Deployment default (end the oldest session)</option>
              <option value="evict_oldest">End the oldest session</option>
              <option value="deny">Refuse the new sign-in</option>
            </select>
          </div>
          <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
          {save.isSuccess && <p role="status" className="text-sm text-green-700">Saved.</p>}
          {!readOnly && (
            <div>
              <Button type="submit" variant="primary" disabled={save.isPending}>Save settings</Button>
            </div>
          )}
        </form>
      </Card>
    </>
  );
}
