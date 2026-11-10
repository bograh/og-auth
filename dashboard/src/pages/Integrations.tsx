import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate } from "../api";
import { useCan } from "../scopes";
import { Badge, Button, Card, ConfirmButton, Copyable, Dialog, Empty, ErrorNote, PageHeader, TextField } from "../ui";

interface Hook {
  kind: "pre_sign_up" | "pre_token";
  url: string;
  timeout_ms: number;
  fail_open: boolean;
  enabled: boolean;
}

interface Sink {
  id: string;
  name: string;
  kind: "http" | "s3";
  config: Record<string, string>;
  enabled: boolean;
  cursor?: string | null;
  last_success_at?: string | null;
  last_error?: string | null;
}

const hookInfo: Record<Hook["kind"], { title: string; body: string }> = {
  pre_sign_up: { title: "Before sign-up", body: "Allow or refuse each new self-service account, and set its public metadata." },
  pre_token: { title: "Before each token", body: "Add custom claims to every access token, at sign-in and refresh." },
};

function SecretDialog({ secret, onClose, title, note }: { secret: string | null; onClose: () => void; title: string; note: string }) {
  return (
    <Dialog title={title} open={secret !== null} onClose={onClose}>
      <p className="mb-3 text-sm text-slate-600">{note}</p>
      {secret && <Copyable value={secret} label="signing secret" />}
      <div className="mt-5 flex justify-end">
        <Button variant="primary" onClick={onClose}>Done</Button>
      </div>
    </Dialog>
  );
}

function HookCard({ kind, hook }: { kind: Hook["kind"]; hook: Hook | undefined }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const can = useCan();
  const [url, setUrl] = useState(hook?.url ?? "");
  const [timeout, setTimeoutMs] = useState(String(hook?.timeout_ms ?? 2000));
  const [failOpen, setFailOpen] = useState(hook?.fail_open ?? false);
  const [secret, setSecret] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: () =>
      api<{ hook: Hook; secret?: string }>(`/hooks/${kind}`, { method: "PUT", body: { url, timeout_ms: Number(timeout), fail_open: failOpen, enabled: true } }),
    onSuccess: (r) => {
      if (r.secret) setSecret(r.secret);
      void qc.invalidateQueries({ queryKey: ["hooks"] });
    },
  });
  const info = hookInfo[kind];
  return (
    <Card
      title={info.title}
      actions={
        <div className="flex items-center gap-2">
          <Badge tone={hook?.enabled ? "green" : "slate"}>{hook ? (hook.enabled ? "On" : "Off") : "Not set"}</Badge>
          {hook && can("webhooks:write") && (
            <ConfirmButton label="Remove" title={`Remove the ${kind} hook?`} body="Sign-ups and tokens then go ahead without asking your server."
              confirmLabel="Remove" onConfirm={() => api(`/hooks/${kind}`, { method: "DELETE" }).then(() => qc.invalidateQueries({ queryKey: ["hooks"] }))} />
          )}
        </div>
      }
    >
      <p className="mb-3 text-sm text-slate-600">{info.body}</p>
      {can("webhooks:write") ? (
        <form className="flex flex-col gap-3" onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }}>
          <TextField label="URL" type="url" required value={url} onChange={(e) => setUrl(e.target.value)} />
          <TextField label="Timeout (ms)" type="number" min={100} max={5000} value={timeout} onChange={(e) => setTimeoutMs(e.target.value)} />
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={failOpen} onChange={(e) => setFailOpen(e.target.checked)} />
            If the hook fails, carry on without it (otherwise refuse)
          </label>
          <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
          <div><Button type="submit" variant="primary" disabled={save.isPending}>Save</Button></div>
        </form>
      ) : (
        hook && <p className="text-sm break-all">{hook.url}</p>
      )}
      <SecretDialog secret={secret} onClose={() => setSecret(null)} title="Hook signing secret"
        note="Verify each request’s Og-Auth-Signature with it, as for webhooks. It won’t be shown again." />
    </Card>
  );
}

function NewSinkDialog({ onClose }: { onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const [kind, setKind] = useState<"http" | "s3">("http");
  const [f, setF] = useState<Record<string, string>>({ name: "", url: "", endpoint: "", region: "", bucket: "", prefix: "", access_key_id: "", secret_access_key: "" });
  const [secret, setSecret] = useState<string | null>(null);
  const set = (k: string) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });
  const create = useMutation({
    mutationFn: () => api<{ sink: Sink; secret?: string }>("/audit-sinks", { body: { ...f, kind } }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: ["audit-sinks"] });
      if (r.secret) setSecret(r.secret);
      else onClose();
    },
  });
  if (secret) {
    return <SecretDialog secret={secret} onClose={onClose} title="Sink signing secret" note="Batches are signed like webhooks. It won’t be shown again." />;
  }
  return (
    <Dialog title="Stream the audit log" open onClose={onClose}>
      <form className="flex flex-col gap-3" onSubmit={(e: FormEvent) => { e.preventDefault(); create.mutate(); }}>
        <TextField label="Name" required value={f["name"] ?? ""} onChange={set("name")} />
        <fieldset className="flex gap-4 text-sm">
          <legend className="mb-1 font-medium text-slate-800">Destination</legend>
          <label className="flex items-center gap-2"><input type="radio" checked={kind === "http"} onChange={() => setKind("http")} /> HTTP (JSON lines)</label>
          <label className="flex items-center gap-2"><input type="radio" checked={kind === "s3"} onChange={() => setKind("s3")} /> S3-compatible storage</label>
        </fieldset>
        {kind === "http" ? (
          <TextField label="URL" type="url" required value={f["url"] ?? ""} onChange={set("url")} />
        ) : (
          <>
            <TextField label="Endpoint" type="url" required value={f["endpoint"] ?? ""} onChange={set("endpoint")} hint="e.g. https://s3.eu-west-1.amazonaws.com" />
            <TextField label="Region" value={f["region"] ?? ""} onChange={set("region")} />
            <TextField label="Bucket" required value={f["bucket"] ?? ""} onChange={set("bucket")} />
            <TextField label="Prefix" value={f["prefix"] ?? ""} onChange={set("prefix")} />
            <TextField label="Access key ID" required value={f["access_key_id"] ?? ""} onChange={set("access_key_id")} />
            <TextField label="Secret access key" type="password" required value={f["secret_access_key"] ?? ""} onChange={set("secret_access_key")} />
          </>
        )}
        <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={create.isPending}>Create</Button>
        </div>
      </form>
    </Dialog>
  );
}

export function IntegrationsPage() {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const can = useCan();
  const hooks = useQuery({ queryKey: ["hooks"], queryFn: () => api<{ data: Hook[] }>("/hooks"), enabled: can("webhooks:read") });
  const sinks = useQuery({ queryKey: ["audit-sinks"], queryFn: () => api<{ data: Sink[] }>("/audit-sinks"), enabled: can("audit:stream") });
  const [creating, setCreating] = useState(false);
  const byKind = (k: Hook["kind"]) => hooks.data?.data.find((h) => h.kind === k);
  return (
    <>
      <PageHeader title="Integrations" description="Hooks into sign-up and token issuance, and streaming the audit log to your SIEM." />
      <div className="flex flex-col gap-6">
        {can("webhooks:read") && (
          <section className="flex flex-col gap-4">
            <h2 className="text-base font-semibold">Hooks</h2>
            <ErrorNote>{hooks.isError && errorMessage(hooks.error)}</ErrorNote>
            {hooks.data && (["pre_sign_up", "pre_token"] as const).map((k) => <HookCard key={`${k}-${byKind(k)?.url ?? ""}`} kind={k} hook={byKind(k)} />)}
          </section>
        )}
        {can("audit:stream") && (
          <section className="flex flex-col gap-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-semibold">Audit log streaming</h2>
              <Button variant="primary" onClick={() => setCreating(true)}>New destination</Button>
            </div>
            <ErrorNote>{sinks.isError && errorMessage(sinks.error)}</ErrorNote>
            {sinks.data?.data.length === 0 && <Empty>Nothing is streamed yet.</Empty>}
            {sinks.data?.data.map((s) => (
              <Card
                key={s.id}
                title={s.name}
                actions={
                  <div className="flex items-center gap-2">
                    <Badge tone={s.last_error ? "red" : s.enabled ? "green" : "slate"}>{s.last_error ? "Failing" : s.enabled ? "On" : "Paused"}</Badge>
                    <Button onClick={() => void api(`/audit-sinks/${s.id}`, { method: "PATCH", body: { enabled: !s.enabled } }).then(() => qc.invalidateQueries({ queryKey: ["audit-sinks"] }))}>
                      {s.enabled ? "Pause" : "Resume"}
                    </Button>
                    <ConfirmButton label="Delete" title={`Delete ${s.name}?`} body="Events stop flowing to this destination." confirmLabel="Delete"
                      onConfirm={() => api(`/audit-sinks/${s.id}`, { method: "DELETE" }).then(() => qc.invalidateQueries({ queryKey: ["audit-sinks"] }))} />
                  </div>
                }
              >
                <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[10rem_1fr]">
                  <dt className="text-slate-500">Destination</dt>
                  <dd className="break-all">{s.kind === "http" ? s.config["url"] : `s3://${s.config["bucket"]}/${s.config["prefix"] ?? ""}`}</dd>
                  <dt className="text-slate-500">Delivered up to</dt>
                  <dd>{s.cursor ? formatDate(s.cursor) : "Nothing yet"}</dd>
                  {s.last_error && (<><dt className="text-slate-500">Last error</dt><dd className="text-red-700">{s.last_error}</dd></>)}
                </dl>
              </Card>
            ))}
          </section>
        )}
      </div>
      {creating && <NewSinkDialog onClose={() => setCreating(false)} />}
    </>
  );
}
