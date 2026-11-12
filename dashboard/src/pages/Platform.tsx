import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { adminApi, errorMessage, formatDate } from "../api";
import { href, navigate } from "../router";
import { useCan, useMe } from "../scopes";
import { Badge, Button, Card, cell, ConfirmButton, Copyable, Dialog, Empty, ErrorNote, PageHeader, Table, TextArea, TextField } from "../ui";

interface Webhook {
  id: string;
  url: string;
  description: string;
  event_types: string[];
  enabled: boolean;
  created_at: string;
}
interface Delivery {
  id: string;
  event_type?: string;
  status: string;
  attempts: number;
  last_status_code?: number | null;
  last_error?: string | null;
  created_at: string;
}

const deliveryTone: Record<string, "green" | "amber" | "red" | "slate"> = { succeeded: "green", pending: "slate", failed: "amber", dead: "red" };

export function WebhooksPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const hooks = useQuery({ queryKey: ["webhooks"], queryFn: () => api<{ data: Webhook[]; event_types: string[] }>("/webhooks") });
  const [creating, setCreating] = useState(false);
  const [url, setUrl] = useState("");
  const [description, setDescription] = useState("");
  const [types, setTypes] = useState<string[]>([]);
  const [secret, setSecret] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api<{ secret: string }>("/webhooks", { body: { url, description, event_types: types } }),
    onSuccess: (res) => {
      setSecret(res.secret);
      void qc.invalidateQueries({ queryKey: ["webhooks"] });
    },
  });
  return (
    <>
      <PageHeader
        title="Webhooks"
        description="Og-Auth calls these URLs when users, sessions or organizations change. Failed deliveries are retried for 24 hours."
        actions={can("webhooks:write") && <Button variant="primary" onClick={() => { setCreating(true); setSecret(null); }}>Add endpoint</Button>}
      />
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {!hooks.data ? (
          <Empty>Loading…</Empty>
        ) : hooks.data.data.length === 0 ? (
          <Empty>No endpoints yet.</Empty>
        ) : (
          <Table label="Webhook endpoints" head={["URL", "Events", "Status"]}>
            {hooks.data.data.map((h) => (
              <tr key={h.id}>
                <td className={cell}>
                  <a href={href("webhooks", h.id)} className="font-mono text-xs underline-offset-2 hover:underline">{h.url}</a>
                  {h.description && <span className="block text-xs text-subtle">{h.description}</span>}
                </td>
                <td className={`${cell} text-xs`}>{h.event_types.length ? h.event_types.join(", ") : "All events"}</td>
                <td className={cell}>{h.enabled ? <Badge tone="green">Enabled</Badge> : <Badge>Paused</Badge>}</td>
              </tr>
            ))}
          </Table>
        )}
      </section>
      <Dialog title={secret ? "Copy the signing secret" : "Add webhook endpoint"} open={creating} onClose={() => setCreating(false)}>
        {secret ? (
          <>
            <p className="mb-3 text-sm text-muted">Use it to verify the Og-Auth-Signature header. It is shown only once.</p>
            <Copyable value={secret} label="signing secret" />
            <div className="mt-5 flex justify-end"><Button variant="primary" onClick={() => setCreating(false)}>Done</Button></div>
          </>
        ) : (
          <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <TextField label="URL" type="url" required placeholder="https://api.example.com/webhooks/og-auth" value={url} onChange={(e) => setUrl(e.target.value)} />
            <TextField label="Description" value={description} onChange={(e) => setDescription(e.target.value)} />
            <fieldset className="text-sm">
              <legend className="mb-1 font-medium">Events</legend>
              <p className="mb-2 text-subtle">Leave all unticked to receive every event.</p>
              <div className="grid grid-cols-2 gap-1.5">
                {hooks.data?.event_types.map((t) => (
                  <label key={t} className="flex items-center gap-2 font-mono text-xs">
                    <input type="checkbox" checked={types.includes(t)} onChange={(e) => setTypes(e.target.checked ? [...types, t] : types.filter((x) => x !== t))} />
                    {t}
                  </label>
                ))}
              </div>
            </fieldset>
            <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
            <div className="flex justify-end gap-2">
              <Button onClick={() => setCreating(false)}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={create.isPending}>Add endpoint</Button>
            </div>
          </form>
        )}
      </Dialog>
    </>
  );
}

export function WebhookDetailPage({ id }: { id: string }) {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const hook = useQuery({ queryKey: ["webhook", id], queryFn: () => api<Webhook>(`/webhooks/${id}`) });
  const deliveries = useQuery({ queryKey: ["webhook", id, "deliveries"], queryFn: () => api<{ data: Delivery[] }>(`/webhooks/${id}/deliveries?limit=50`), refetchInterval: 5000 });
  const [secret, setSecret] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ["webhook", id] });
  if (hook.isError) return <ErrorNote>{errorMessage(hook.error)}</ErrorNote>;
  if (!hook.data) return <Empty>Loading…</Empty>;
  const h = hook.data;
  return (
    <>
      <p className="mb-3 text-sm"><a href={href("webhooks")} className="text-muted hover:underline">← Webhooks</a></p>
      <PageHeader
        title={h.url}
        description={h.description}
        actions={
          can("webhooks:write") && (
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => void api(`/webhooks/${id}/test`, { method: "POST" }).then(refresh)}>Send test event</Button>
              <Button onClick={() => void api(`/webhooks/${id}`, { method: "PATCH", body: { enabled: !h.enabled } }).then(refresh)}>{h.enabled ? "Pause" : "Resume"}</Button>
              <ConfirmButton variant="secondary" label="Rotate secret" title="Rotate the signing secret?" body="The old secret stops working at once. Update your receiver with the new one." confirmLabel="Rotate"
                onConfirm={() => api<{ secret: string }>(`/webhooks/${id}`, { method: "PATCH", body: { rotate_secret: true } }).then((r) => setSecret(r.secret))} />
              <ConfirmButton label="Delete" title="Delete this endpoint?" body="Its delivery history is deleted too." confirmLabel="Delete endpoint"
                onConfirm={() => api(`/webhooks/${id}`, { method: "DELETE" }).then(() => navigate("webhooks"))} />
            </div>
          )
        }
      />
      {secret && (
        <div className="mb-5"><Card title="New signing secret (shown once)"><Copyable value={secret} label="signing secret" /></Card></div>
      )}
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        <h2 className="border-b border-line px-5 py-3 text-sm font-semibold">Recent deliveries</h2>
        {!deliveries.data ? (
          <Empty>Loading…</Empty>
        ) : deliveries.data.data.length === 0 ? (
          <Empty>Nothing delivered yet. Send a test event to try it.</Empty>
        ) : (
          <Table label="Deliveries" head={["Event", "Status", "Attempts", "Last result", "Created", ""]}>
            {deliveries.data.data.map((d) => (
              <tr key={d.id}>
                <td className={`${cell} font-mono text-xs`}>{d.event_type}</td>
                <td className={cell}><Badge tone={deliveryTone[d.status] ?? "slate"}>{d.status}</Badge></td>
                <td className={cell}>{d.attempts}</td>
                <td className={`${cell} text-xs text-muted`}>{d.last_status_code ? `HTTP ${d.last_status_code}` : ""} {d.last_error ?? ""}</td>
                <td className={`${cell} whitespace-nowrap text-muted`}>{formatDate(d.created_at)}</td>
                <td className={`${cell} text-right`}>
                  {can("webhooks:write") && <Button onClick={() => void api(`/webhooks/deliveries/${d.id}/replay`, { method: "POST" }).then(refresh)}>Replay</Button>}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </section>
    </>
  );
}

interface Template {
  kind: string;
  default_subject: string;
  default_text: string;
  subject?: string | null;
  text?: string | null;
  html?: string | null;
  updated_at?: string | null;
}

export function TemplatesPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["templates"], queryFn: () => api<{ data: Template[]; variables: string[] }>("/email-templates") });
  const [kind, setKind] = useState<string | null>(null);
  const [subject, setSubject] = useState("");
  const [text, setText] = useState("");
  const [html, setHtml] = useState("");
  const current = list.data?.data.find((t) => t.kind === kind);
  const open = (t: Template) => {
    setKind(t.kind);
    setSubject(t.subject ?? "");
    setText(t.text ?? "");
    setHtml(t.html ?? "");
  };
  const body = { subject: subject || null, text: text || null, html: html || null };
  const preview = useMutation({ mutationFn: () => api<{ subject: string; text: string; html?: string }>(`/email-templates/${kind}/preview`, { body }) });
  const save = useMutation({
    mutationFn: () => api(`/email-templates/${kind}`, { method: "PUT", body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["templates"] }),
  });
  return (
    <>
      <PageHeader title="Email templates" description={`Override the built-in emails. Available fields: ${list.data?.variables.join(" ") ?? ""}`} />
      <div className="grid gap-5 lg:grid-cols-[14rem_1fr]">
        <nav aria-label="Templates" className="flex flex-col gap-1">
          {list.data?.data.map((t) => (
            <button key={t.kind} type="button" onClick={() => open(t)}
              className={`rounded-md px-3 py-2 text-left text-sm ${kind === t.kind ? "bg-accent-soft text-accent font-medium" : "hover:bg-surface-3"}`}>
              {t.kind.replace(/_/g, " ")}
              {t.updated_at && <span className="ml-2 text-xs opacity-70">edited</span>}
            </button>
          ))}
        </nav>
        {current ? (
          <div className="flex flex-col gap-4">
            <TextField label="Subject" placeholder={current.default_subject} value={subject} onChange={(e) => setSubject(e.target.value)} />
            <TextArea label="Plain-text body" hint="Leave empty to keep the built-in text." value={text} onChange={setText} rows={6} />
            <TextArea label="HTML body" hint="Optional. Leave empty to use the built-in layout. Values are HTML-escaped." value={html} onChange={setHtml} rows={6} />
            <p className="text-xs text-subtle">Built-in text: {current.default_text}</p>
            <ErrorNote>{(preview.isError && errorMessage(preview.error)) || (save.isError && errorMessage(save.error))}</ErrorNote>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => preview.mutate()}>Preview</Button>
              {can("templates:write") && <Button variant="primary" disabled={save.isPending} onClick={() => save.mutate()}>Save</Button>}
              {can("templates:write") && current.updated_at && (
                <ConfirmButton variant="secondary" label="Revert to built-in" title="Revert this email?" body="The built-in template is used again." confirmLabel="Revert"
                  onConfirm={() => api(`/email-templates/${current.kind}`, { method: "DELETE" }).then(() => { setSubject(""); setText(""); setHtml(""); return qc.invalidateQueries({ queryKey: ["templates"] }); })} />
              )}
            </div>
            {save.isSuccess && <p role="status" className="text-sm text-success">Saved.</p>}
            {preview.data && (
              <Card title={`Preview: ${preview.data.subject}`}>
                {preview.data.html ? (
                  // sandbox="" blocks scripts, forms and navigation in the preview.
                  <iframe title="Email preview" sandbox="" srcDoc={preview.data.html} className="h-80 w-full rounded border border-line bg-surface" />
                ) : (
                  <pre className="whitespace-pre-wrap text-sm">{preview.data.text}</pre>
                )}
              </Card>
            )}
          </div>
        ) : (
          <Empty>Choose a template to edit.</Empty>
        )}
      </div>
    </>
  );
}

interface Operator {
  user_id: string;
  email: string;
  display_name?: string | null;
  role: string;
  /** Null: every project. */
  projects?: string[] | null;
}

interface ProjectSummary {
  id: string;
  slug: string;
  name: string;
}

/** Limits an operator to some projects, or lifts the limit. */
function OperatorProjectsDialog({ op, projects, onClose }: { op: Operator; projects: ProjectSummary[]; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const [limited, setLimited] = useState(op.projects != null);
  const [chosen, setChosen] = useState<string[]>(op.projects ?? []);
  const save = useMutation({
    mutationFn: () => api(`/operators/${op.user_id}/projects`, { method: "PUT", body: { projects: limited ? chosen : null } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["operators"] });
      onClose();
    },
  });
  return (
    <Dialog title={`Projects for ${op.email}`} open onClose={onClose}>
      <div className="flex flex-col gap-3 text-sm">
        <label className="flex items-center gap-2">
          <input type="radio" checked={!limited} onChange={() => setLimited(false)} /> Every project
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" checked={limited} onChange={() => setLimited(true)} /> Only these projects
        </label>
        {limited && (
          <fieldset className="ml-6 flex flex-col gap-1">
            <legend className="sr-only">Projects</legend>
            {projects.map((p) => (
              <label key={p.id} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={chosen.includes(p.id)}
                  onChange={(e) => setChosen(e.target.checked ? [...chosen, p.id] : chosen.filter((x) => x !== p.id))}
                />
                {p.name} <span className="text-subtle">({p.slug})</span>
              </label>
            ))}
          </fieldset>
        )}
        <p className="text-subtle">A limited operator keeps their role in those projects, but can’t manage projects, operators or signing keys.</p>
        <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={save.isPending || (limited && chosen.length === 0)} onClick={() => save.mutate()}>
            Save
          </Button>
        </div>
      </div>
    </Dialog>
  );
}

export function OperatorsPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const ops = useQuery({ queryKey: ["operators"], queryFn: () => api<{ data: Operator[] }>("/operators") });
  const projects = useQuery({ queryKey: ["projects"], queryFn: () => api<{ data: ProjectSummary[] }>("/projects") });
  const [error, setError] = useState("");
  const [editing, setEditing] = useState<Operator | null>(null);
  const projectNames = (ids: string[]) => ids.map((id) => projects.data?.data.find((p) => p.id === id)?.name ?? "deleted project").join(", ") || "None";
  const setRole = (id: string, role: string | null) =>
    api(`/operators/${id}`, { method: "PUT", body: { role } })
      .then(() => qc.invalidateQueries({ queryKey: ["operators"] }))
      .catch((err: unknown) => setError(errorMessage(err)));
  return (
    <>
      <PageHeader title="Operators" description="Who can use this dashboard. Owners manage operators; admins everything else; support can look up users and take account actions; viewers can only look. To add an operator, open the user and choose a role." />
      <ErrorNote>{error}</ErrorNote>
      <section className="mt-3 rounded-lg border border-line bg-surface">
        {!ops.data ? (
          <Empty>Loading…</Empty>
        ) : (
          <Table label="Operators" head={["Operator", "Role", "Projects", ""]}>
            {ops.data.data.map((o) => (
              <tr key={o.user_id}>
                <td className={cell}><a className="hover:underline" href={href("users", o.user_id)}>{o.email}</a></td>
                <td className={cell}>
                  <select aria-label={`Role for ${o.email}`} disabled={!can("operators:write")} value={o.role} onChange={(e) => void setRole(o.user_id, e.target.value)}
                    className="rounded-md border border-line-strong bg-surface px-2 py-1 text-sm">
                    {["owner", "admin", "support", "viewer"].map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </td>
                <td className={cell}>
                  {o.projects == null ? <span className="text-subtle">All</span> : <Badge tone="amber">{projectNames(o.projects)}</Badge>}
                  {can("operators:write") && o.role !== "owner" && (
                    <button type="button" className="ml-2 text-sm text-muted underline" onClick={() => setEditing(o)} aria-label={`Change projects for ${o.email}`}>
                      Change
                    </button>
                  )}
                </td>
                <td className={`${cell} text-right`}>
                  {can("operators:write") && (
                    <ConfirmButton label="Remove access" title={`Remove ${o.email}'s dashboard access?`} body="They keep their user account." confirmLabel="Remove access" onConfirm={() => setRole(o.user_id, null)} />
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </section>
      {editing && <OperatorProjectsDialog op={editing} projects={projects.data?.data ?? []} onClose={() => setEditing(null)} />}
    </>
  );
}

interface SigningKey {
  kid: string;
  alg: string;
  status: string;
  created_at: string;
  activated_at?: string | null;
}

export function SecurityPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const keys = useQuery({ queryKey: ["signing-keys"], queryFn: () => api<{ data: SigningKey[] }>("/signing-keys") });
  const [confirmText, setConfirmText] = useState("");
  const [killed, setKilled] = useState<number | null>(null);
  const [everyProject, setEveryProject] = useState(false);
  const me = useMe();
  const projectName = me?.project?.name ?? "this project";
  const isOwner = me?.role === "owner";
  const refresh = () => qc.invalidateQueries({ queryKey: ["signing-keys"] });
  return (
    <>
      <PageHeader title="Security" description="Token signing keys and the emergency kill switch." />
      <div className="flex flex-col gap-5">
        <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
          <div className="flex items-center justify-between border-b border-line px-5 py-3">
            <h2 className="text-sm font-semibold">Signing keys</h2>
            {can("signing_keys:rotate") && <Button onClick={() => void api("/signing-keys/rotate", { method: "POST" }).then(refresh)}>Rotate now</Button>}
          </div>
          {!keys.data ? (
            <Empty>Loading…</Empty>
          ) : (
            <Table label="Signing keys" head={["Key ID", "Algorithm", "State", "Created", ""]}>
              {keys.data.data.map((k) => (
                <tr key={k.kid}>
                  <td className={`${cell} font-mono text-xs`}>{k.kid}</td>
                  <td className={cell}>{k.alg}</td>
                  <td className={cell}><Badge tone={k.status === "active" ? "green" : k.status === "revoked" ? "red" : "slate"}>{k.status}</Badge></td>
                  <td className={`${cell} text-muted`}>{formatDate(k.created_at)}</td>
                  <td className={`${cell} text-right`}>
                    {can("signing_keys:rotate") && k.status !== "revoked" && (
                      <ConfirmButton label="Revoke" title="Revoke this key?" body="Every token it signed stops working, signing everyone in with it out. Use only if the key may be compromised." confirmLabel="Revoke key"
                        onConfirm={() => api(`/signing-keys/${k.kid}/revoke`, { method: "POST" }).then(refresh)} />
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </section>
        {can("sessions:write") && (
          <Card title="Emergency: sign everyone out">
            <p className="mb-3 text-sm text-muted">
              Revokes every session for every user and app in {everyProject ? "every project" : projectName}, and tells strict-mode SDKs to
              reject the existing tokens. They all have to sign in again (operators too, when that includes the default project). API keys keep
              working.
            </p>
            {isOwner && (
              <label className="mb-3 flex items-center gap-2 text-sm">
                <input type="checkbox" checked={everyProject} onChange={(e) => setEveryProject(e.target.checked)} />
                Every project at once
              </label>
            )}
            {killed !== null ? (
              <p role="status" className="text-sm font-medium text-danger">{killed} sessions revoked.</p>
            ) : (
              <div className="flex flex-wrap items-end gap-3">
                <TextField label='Type "SIGN EVERYONE OUT" to confirm' value={confirmText} onChange={(e) => setConfirmText(e.target.value)} />
                <Button variant="danger" disabled={confirmText !== "SIGN EVERYONE OUT"} onClick={() => void api<{ revoked: number }>("/sessions/revoke", { body: everyProject ? { instance: true } : { all: true } }).then((r) => setKilled(r.revoked))}>
                  Sign everyone out
                </Button>
              </div>
            )}
          </Card>
        )}
      </div>
    </>
  );
}

interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_type: string;
  actor_id?: string | null;
  action: string;
  target_type?: string | null;
  target_id?: string | null;
  ip?: string | null;
  result: string;
}

function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // spreadsheet formula injection
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** The audit log with filters and CSV export (DASH-6). */
export function AuditPage() {
  const api = adminApi(useOgAuth());
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [target, setTarget] = useState("");
  const [result, setResult] = useState("");
  const params = new URLSearchParams({ limit: "200" });
  if (action) params.set("action", action);
  if (actor) params.set("actor_id", actor);
  if (target) params.set("target_id", target);
  if (result) params.set("result", result);
  const events = useQuery({ queryKey: ["audit", params.toString()], queryFn: () => api<{ data: AuditEvent[] }>(`/audit-events?${params.toString()}`), refetchInterval: 30_000 });
  const exportCsv = () => {
    const rows = events.data?.data ?? [];
    const head = ["occurred_at", "action", "result", "actor_type", "actor_id", "target_type", "target_id", "ip"];
    const csv = [head.join(","), ...rows.map((e) => head.map((h) => csvCell(e[h as keyof AuditEvent])).join(","))].join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    Object.assign(document.createElement("a"), { href: url, download: "audit-log.csv" }).click();
    URL.revokeObjectURL(url);
  };
  return (
    <>
      <PageHeader title="Audit log" description="Security events: sign-ins, revocations and admin changes. The log is append-only." actions={<Button onClick={exportCsv}>Export CSV</Button>} />
      <div className="mb-4 grid gap-3 sm:grid-cols-4">
        <TextField label="Action" placeholder="e.g. session.revoked" value={action} onChange={(e) => setAction(e.target.value)} />
        <TextField label="Actor ID" value={actor} onChange={(e) => setActor(e.target.value)} />
        <TextField label="Target ID" value={target} onChange={(e) => setTarget(e.target.value)} />
        <div className="flex flex-col gap-1 text-sm">
          <label htmlFor="audit-result" className="font-medium">Result</label>
          <select id="audit-result" value={result} onChange={(e) => setResult(e.target.value)} className="rounded-md border border-line-strong bg-surface px-3 py-2">
            <option value="">Any</option>
            <option value="success">Success</option>
            <option value="failure">Failure</option>
            <option value="denied">Denied</option>
          </select>
        </div>
      </div>
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {events.isError ? (
          <div className="p-5"><ErrorNote>{errorMessage(events.error)}</ErrorNote></div>
        ) : !events.data ? (
          <Empty>Loading events…</Empty>
        ) : events.data.data.length === 0 ? (
          <Empty>No matching events.</Empty>
        ) : (
          <Table label="Audit events" head={["When", "Event", "Result", "Actor", "Target", "IP address"]}>
            {events.data.data.map((e) => (
              <tr key={e.id}>
                <td className={`${cell} whitespace-nowrap text-muted`}>{formatDate(e.occurred_at)}</td>
                <td className={`${cell} font-mono text-xs`}>{e.action}</td>
                <td className={cell}><Badge tone={e.result === "success" ? "green" : e.result === "failure" ? "red" : "amber"}>{e.result}</Badge></td>
                <td className={`${cell} text-xs`}>{e.actor_type}{e.actor_id && <span className="block font-mono text-subtle">{e.actor_id}</span>}</td>
                <td className={`${cell} text-xs`}>{e.target_type}{e.target_id && <span className="block font-mono text-subtle">{e.target_id}</span>}</td>
                <td className={`${cell} font-mono text-xs`}>{e.ip ?? "—"}</td>
              </tr>
            ))}
          </Table>
        )}
      </section>
    </>
  );
}
