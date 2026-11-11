import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage } from "../api";
import { Button, Card, ErrorNote, PageHeader, TextField } from "../ui";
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
};
type Overrides = Partial<Effective>;
interface View {
  overrides: Overrides;
  effective: Effective;
  defaults: Effective;
}

const numeric = ["password_min_length", "access_ttl", "refresh_ttl", "session_absolute_ttl", "session_idle_ttl"] as const;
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
};

/**
 * The current project's settings (GAP-021): a blank field uses the
 * deployment's value, shown as the placeholder.
 */
export function SettingsPage() {
  const api = adminApi(useOgAuth());
  const view = useQuery({ queryKey: ["project-settings"], queryFn: () => api<View>("/project-settings") });
  if (!view.data) return <ErrorNote>{view.isError ? errorMessage(view.error) : null}</ErrorNote>;
  return <SettingsForm key={JSON.stringify(view.data.overrides)} view={view.data} />;
}

function SettingsForm({ view }: { view: View }) {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const [form, setForm] = useState<Record<string, string>>(() => {
    const next: Record<string, string> = {};
    for (const k of [...numeric, ...text, ...flags]) next[k] = view.overrides[k] === undefined ? "" : String(view.overrides[k]);
    return next;
  });
  const save = useMutation({
    mutationFn: () => {
      const body: Overrides = {};
      for (const k of numeric) if (form[k]) body[k] = Number(form[k]);
      for (const k of text) if (form[k]) body[k] = form[k];
      for (const k of flags) if (form[k]) body[k] = form[k] === "true";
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
              placeholder={String(d[k])}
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
