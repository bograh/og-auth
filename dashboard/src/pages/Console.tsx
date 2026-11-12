import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useDeferredValue, useState, type FormEvent, type ReactNode } from "react";

import { adminApi, errorMessage, formatDate } from "../api";
import { href, navigate } from "../router";
import { useMe } from "../scopes";
import { Badge, Button, Card, cell, Dialog, Empty, ErrorNote, PageHeader, Table, TextField } from "../ui";
import { roleLabels, type WorkspaceRole } from "../workspace";

// The platform console (hosted mode): the deployment's own operators look
// across every customer workspace. The server decides who may; the
// sidebar shows it to unrestricted owners and admins only.

type PlanName = "free" | "pro" | "enterprise";

interface WorkspaceSummary {
  id: string;
  slug: string;
  name: string;
  plan: PlanName;
  created_at: string;
  suspended_at?: string | null;
  members: number;
  projects: number;
}

interface Overview {
  workspaces: number;
  suspended: number;
  by_plan: Record<PlanName, number>;
  new_workspaces: { day: string; count: number }[];
  accounts: number;
  monthly_active_users: number;
  top_workspaces: { id: string; slug: string; name: string; plan: PlanName; suspended_at?: string | null; monthly_active_users: number }[];
}

interface Environment {
  id: string;
  slug: string;
  users: number;
}

interface WorkspaceDetail {
  workspace: { id: string; slug: string; name: string; plan: PlanName; created_at: string; suspended_at?: string | null; suspended_reason?: string | null };
  plan: { name: string; projects: number; members: number; monthly_active_users: number; development_users: number };
  usage: { projects: number; members: number; monthly_active_users: number };
  members: { user_id: string; email: string; display_name?: string | null; role: WorkspaceRole; joined_at: string }[];
  invites: { id: string; email: string; role: "admin" | "member"; created_at: string; expires_at: string }[];
  projects: { id: string; name: string; created_at: string; production: Environment; development?: Environment; monthly_active_users: number }[];
}

interface Account {
  id: string;
  email: string;
  display_name?: string | null;
  status: string;
  email_verified: boolean;
  created_at: string;
  operator_role?: string | null;
  operator_restricted?: boolean;
  workspaces: { id: string; slug: string; name: string; plan: PlanName; role: WorkspaceRole; suspended_at?: string | null }[];
}

const plans: { value: PlanName; label: string }[] = [
  { value: "free", label: "Free" },
  { value: "pro", label: "Pro" },
  { value: "enterprise", label: "Enterprise" },
];
const planLabel = (p: string) => plans.find((x) => x.value === p)?.label ?? p;
const fmt = (n: number) => n.toLocaleString();
const dayLabel = (iso: string) => new Date(iso + "T00:00:00Z").toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });

export function SuspendedBadge({ at }: { at?: string | null | undefined }) {
  if (!at) return null;
  return (
    <Badge tone="red">
      <span aria-hidden className="size-1.5 rounded-full bg-current" />
      Suspended
    </Badge>
  );
}

function Stat({ label, value, hint }: { label: string; value: string; hint?: string | undefined }) {
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <p className="text-sm text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-fg tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-subtle">{hint}</p>}
    </div>
  );
}

function Loading({ query, children }: { query: { isError: boolean; error: unknown; data?: unknown }; children: () => ReactNode }) {
  if (query.isError) return <ErrorNote>{errorMessage(query.error)}</ErrorNote>;
  if (query.data === undefined) return <Empty>Loading…</Empty>;
  return <>{children()}</>;
}

// --- overview --------------------------------------------------------------

/** New workspaces per day, drawn like the Analytics charts: one series, one hue. */
function NewWorkspacesChart({ days }: { days: Overview["new_workspaces"] }) {
  const [hover, setHover] = useState<number | null>(null);
  const width = 1100;
  const height = 120;
  const top = 16;
  const max = Math.max(1, ...days.map((d) => d.count));
  const slot = width / Math.max(1, days.length);
  const bar = Math.max(2, slot - 2);
  const total = days.reduce((n, d) => n + d.count, 0);
  const active = hover === null ? undefined : days[hover];
  const title = "New workspaces";
  return (
    <section className="rounded-lg border border-line bg-surface p-4">
      <div className="mb-2 flex items-baseline justify-between">
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        <p className="text-sm text-muted tabular-nums" aria-live="polite">
          {active ? `${dayLabel(active.day)}: ${fmt(active.count)}` : `${fmt(total)} in ${days.length} days`}
        </p>
      </div>
      <svg viewBox={`0 0 ${width} ${height + 20}`} className="w-full" role="img" aria-label={`${title}, ${fmt(total)} over ${days.length} days`}>
        <line x1={0} x2={width} y1={top} y2={top} stroke="var(--line)" strokeDasharray="2 4" />
        <text x={width} y={top - 4} textAnchor="end" fontSize="11" fill="var(--subtle)">{fmt(max)}</text>
        <line x1={0} x2={width} y1={top + height - 8} y2={top + height - 8} stroke="var(--line-strong)" />
        {days.map((d, i) => {
          const h = d.count === 0 ? 0 : Math.max(2, (d.count / max) * (height - 16));
          const x = i * slot + (slot - bar) / 2;
          const y = top + height - 8 - h;
          const r = Math.min(4, bar / 2, h);
          return (
            <g
              key={d.day}
              tabIndex={0}
              role="img"
              aria-label={`${dayLabel(d.day)}: ${fmt(d.count)}`}
              onMouseEnter={() => setHover(i)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(i)}
              onBlur={() => setHover(null)}
              className="outline-none"
            >
              <rect x={i * slot} y={top} width={slot} height={height} fill="transparent" />
              {h > 0 && (
                <path
                  d={`M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + bar - r} Q${x + bar},${y} ${x + bar},${y + r} V${y + h} Z`}
                  fill="var(--accent)"
                  opacity={hover === null || hover === i ? 1 : 0.45}
                />
              )}
            </g>
          );
        })}
        <text x={0} y={height + 18} fontSize="11" fill="var(--subtle)">{dayLabel(days[0]?.day ?? "")}</text>
        <text x={width} y={height + 18} fontSize="11" fill="var(--subtle)" textAnchor="end">{dayLabel(days.at(-1)?.day ?? "")}</text>
      </svg>
    </section>
  );
}

// Plans are ordered (free < pro < enterprise), so one hue in three strengths.
const planShade: Record<PlanName, string> = {
  free: "color-mix(in oklab, var(--accent) 30%, transparent)",
  pro: "color-mix(in oklab, var(--accent) 65%, transparent)",
  enterprise: "var(--accent)",
};

function PlanMix({ byPlan, total }: { byPlan: Overview["by_plan"]; total: number }) {
  return (
    <section className="rounded-lg border border-line bg-surface p-4">
      <h2 className="mb-3 text-sm font-semibold text-fg">Plan mix</h2>
      <div className="flex h-2.5 overflow-hidden rounded-full bg-surface-3" role="img" aria-label={plans.map((p) => `${p.label}: ${fmt(byPlan[p.value])}`).join(", ")}>
        {total > 0 &&
          plans.map((p) => (
            <div key={p.value} style={{ width: `${(byPlan[p.value] / total) * 100}%`, background: planShade[p.value] }} className="h-full first:rounded-l-full last:rounded-r-full" />
          ))}
      </div>
      <ul className="mt-3 flex flex-col gap-1.5 text-[13px]">
        {plans.map((p) => (
          <li key={p.value} className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2 text-muted">
              <span aria-hidden className="size-2.5 rounded-sm" style={{ background: planShade[p.value] }} />
              {p.label}
            </span>
            <span className="tabular-nums">
              <span className="font-semibold text-fg">{fmt(byPlan[p.value])}</span>
              <span className="text-subtle"> · {total > 0 ? Math.round((byPlan[p.value] / total) * 100) : 0}%</span>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The business at a glance. */
export function PlatformOverviewPage() {
  const api = adminApi(useOgAuth());
  const q = useQuery({ queryKey: ["platform-overview"], queryFn: () => api<Overview>("/platform/overview") });
  return (
    <>
      <PageHeader title="Platform" description="Every customer on this deployment: workspaces, plans and how much their apps are used." />
      <Loading query={q}>
        {() => {
          const o = q.data as Overview;
          const recent = o.new_workspaces.reduce((n, d) => n + d.count, 0);
          return (
            <div className="flex flex-col gap-4">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Stat label="Workspaces" value={fmt(o.workspaces)} hint={o.suspended > 0 ? `${fmt(o.suspended)} suspended` : "None suspended"} />
                <Stat label="New in 30 days" value={fmt(recent)} />
                <Stat label="Dashboard accounts" value={fmt(o.accounts)} hint="Developers and operators" />
                <Stat label="Monthly active users" value={fmt(o.monthly_active_users)} hint="This month, in production" />
              </div>
              <NewWorkspacesChart days={o.new_workspaces} />
              <div className="grid gap-4 lg:grid-cols-[1fr_2fr]">
                <PlanMix byPlan={o.by_plan} total={o.workspaces} />
                <section className="overflow-hidden rounded-lg border border-line bg-surface">
                  <h2 className="px-4 pt-4 pb-3 text-sm font-semibold text-fg">Most active workspaces this month</h2>
                  {o.top_workspaces.length === 0 ? (
                    <Empty>No sign-ins in production apps this month yet.</Empty>
                  ) : (
                    <Table label="Most active workspaces" head={["Workspace", "Plan", "Monthly active users"]}>
                      {o.top_workspaces.map((w) => (
                        <tr key={w.id}>
                          <td className={cell}>
                            <a className="font-medium text-accent underline-offset-2 hover:underline" href={href("workspaces", w.id)}>
                              {w.name}
                            </a>{" "}
                            <SuspendedBadge at={w.suspended_at} />
                          </td>
                          <td className={cell}>{planLabel(w.plan)}</td>
                          <td className={`${cell} tabular-nums`}>{fmt(w.monthly_active_users)}</td>
                        </tr>
                      ))}
                    </Table>
                  )}
                </section>
              </div>
            </div>
          );
        }}
      </Loading>
    </>
  );
}

// --- workspaces ------------------------------------------------------------

function SearchField({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="relative flex min-w-0 flex-1 items-center sm:max-w-sm">
      <span className="sr-only">{label}</span>
      <Search aria-hidden className="pointer-events-none absolute left-3 size-4 text-subtle" />
      <input
        type="search"
        value={value}
        maxLength={200}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className="h-9 w-full rounded-lg border border-line-strong bg-surface pr-3 pl-9 text-[13.5px] text-fg shadow-card placeholder:text-subtle focus-visible:border-accent focus-visible:ring-3 focus-visible:ring-accent-soft focus-visible:outline-none"
      />
    </label>
  );
}

function useSetPlan(onDone?: () => void) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { id: string; plan: string }) => api(`/workspaces/${v.id}`, { method: "PATCH", body: { plan: v.plan } }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["workspaces"] });
      void qc.invalidateQueries({ queryKey: ["platform-workspace"] });
      void qc.invalidateQueries({ queryKey: ["platform-overview"] });
      onDone?.();
    },
  });
}

/** Every workspace, searchable, with its plan. */
export function ConsoleWorkspacesPage() {
  const api = adminApi(useOgAuth());
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState<"" | "true" | "false">("");
  const q = useDeferredValue(search.trim());
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (status) params.set("suspended", status);
  const qs = params.toString();
  const list = useQuery({ queryKey: ["workspaces", q, status], queryFn: () => api<{ data: WorkspaceSummary[] }>(`/workspaces${qs ? `?${qs}` : ""}`) });
  const setPlan = useSetPlan();
  return (
    <>
      <PageHeader
        title="Workspaces"
        description="Customers who signed up on this deployment. Each workspace owns its projects; its plan sets how many projects, members and monthly active users it gets."
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SearchField label="Search workspaces" value={search} onChange={setSearch} placeholder="Name, slug or a member’s email" />
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>
          <option value="">All workspaces</option>
          <option value="false">Active</option>
          <option value="true">Suspended</option>
        </select>
      </div>
      <ErrorNote>{setPlan.isError && errorMessage(setPlan.error)}</ErrorNote>
      <section className="mt-4 overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {list.isError ? (
          <div className="p-5">
            <ErrorNote>{errorMessage(list.error)}</ErrorNote>
          </div>
        ) : !list.data ? (
          <Empty>Loading…</Empty>
        ) : list.data.data.length === 0 ? (
          <Empty>{q || status ? "No workspaces match." : "No workspaces yet. With hosted mode on (saas.enabled), people create them when they sign up."}</Empty>
        ) : (
          <Table label="Workspaces" head={["Workspace", "Plan", "Projects", "Members", "Created"]}>
            {list.data.data.map((w) => (
              <tr key={w.id}>
                <td className={cell}>
                  <span className="flex items-center gap-2">
                    <a className="font-medium text-fg underline-offset-2 hover:text-accent hover:underline" href={href("workspaces", w.id)}>
                      {w.name}
                    </a>
                    <SuspendedBadge at={w.suspended_at} />
                  </span>
                  <span className="block font-mono text-xs text-subtle">{w.slug}</span>
                </td>
                <td className={cell}>
                  <select aria-label={`Plan of ${w.name}`} value={w.plan} onChange={(e) => setPlan.mutate({ id: w.id, plan: e.target.value })}>
                    {plans.map((p) => (
                      <option key={p.value} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                  </select>
                </td>
                <td className={`${cell} tabular-nums`}>{w.projects}</td>
                <td className={`${cell} tabular-nums`}>{w.members}</td>
                <td className={`${cell} text-muted`}>{formatDate(w.created_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </section>
    </>
  );
}

/** How much of a plan allowance is used; 0 means no limit. */
function Meter({ label, used, limit, hint }: { label: string; used: number; limit: number; hint?: string }) {
  const share = limit > 0 ? Math.min(1, used / limit) : 0;
  const tone = share >= 1 ? "bg-danger" : share >= 0.8 ? "bg-warn" : "bg-accent";
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] text-muted">{label}</span>
        <span className="text-[13px] tabular-nums">
          <span className="font-semibold text-fg">{fmt(used)}</span>
          <span className="text-subtle"> / {limit > 0 ? fmt(limit) : "unlimited"}</span>
        </span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-surface-3" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={limit || used} aria-valuenow={used}>
        <div className={`h-full rounded-full transition-[width] duration-700 ${tone}`} style={{ width: `${limit > 0 ? share * 100 : 0}%` }} />
      </div>
      {hint && <span className="text-xs text-subtle">{hint}</span>}
    </div>
  );
}

/** One workspace: who's in it, what it runs, what it uses, and the actions. */
export function ConsoleWorkspacePage({ id }: { id: string }) {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const me = useMe();
  const q = useQuery({ queryKey: ["platform-workspace", id], queryFn: () => api<WorkspaceDetail>(`/workspaces/${id}`) });
  const [suspending, setSuspending] = useState(false);
  const [reason, setReason] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [confirm, setConfirm] = useState("");
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["platform-workspace", id] });
    void qc.invalidateQueries({ queryKey: ["workspaces"] });
    void qc.invalidateQueries({ queryKey: ["platform-overview"] });
  };
  const setPlan = useSetPlan();
  const suspend = useMutation({
    mutationFn: () => api(`/workspaces/${id}/suspend`, { body: { reason } }),
    onSuccess: () => {
      setSuspending(false);
      setReason("");
      refresh();
    },
  });
  const unsuspend = useMutation({ mutationFn: () => api(`/workspaces/${id}/unsuspend`, { method: "POST" }), onSuccess: refresh });
  const remove = useMutation({
    mutationFn: (slug: string) => api(`/workspaces/${id}?confirm=${encodeURIComponent(slug)}`, { method: "DELETE" }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["workspaces"] });
      void qc.invalidateQueries({ queryKey: ["platform-overview"] });
      navigate("workspaces");
    },
  });

  if (!q.data) {
    return (
      <>
        <p className="mb-4 text-[13px]">
          <a className="text-accent underline-offset-2 hover:underline" href={href("workspaces")}>
            ← Workspaces
          </a>
        </p>
        <Loading query={q}>{() => null}</Loading>
      </>
    );
  }
  const d = q.data;
  const ws = d.workspace;
  const suspended = !!ws.suspended_at;
  return (
    <>
      <p className="mb-4 text-[13px]">
        <a className="text-accent underline-offset-2 hover:underline" href={href("workspaces")}>
          ← Workspaces
        </a>
      </p>
      <PageHeader
        title={ws.name}
        description={`${ws.slug} · created ${formatDate(ws.created_at)}`}
        actions={
          <>
            <select aria-label="Plan" value={ws.plan} disabled={setPlan.isPending} onChange={(e) => setPlan.mutate({ id: ws.id, plan: e.target.value })}>
              {plans.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
            {suspended ? (
              <Button onClick={() => unsuspend.mutate()} disabled={unsuspend.isPending}>
                {unsuspend.isPending ? "Lifting…" : "Lift suspension"}
              </Button>
            ) : (
              <Button variant="danger" onClick={() => setSuspending(true)}>
                Suspend
              </Button>
            )}
            {me?.role === "owner" && (
              <Button variant="danger" onClick={() => setDeleting(true)}>
                Delete
              </Button>
            )}
          </>
        }
      />
      <div className="flex flex-col gap-4">
        <ErrorNote>{(setPlan.isError && errorMessage(setPlan.error)) || (unsuspend.isError && errorMessage(unsuspend.error))}</ErrorNote>
        {suspended && (
          <div role="status" className="rounded-lg border border-danger-line bg-danger-soft px-4 py-3 text-[13px] text-danger">
            <p className="flex items-center gap-2 font-medium">
              <SuspendedBadge at={ws.suspended_at} /> since {formatDate(ws.suspended_at)}
            </p>
            {ws.suspended_reason && <p className="mt-1 text-fg-2">Reason: {ws.suspended_reason}</p>}
            <p className="mt-1 text-muted">Members can’t use the dashboard, and the workspace’s apps can’t sign anyone in.</p>
          </div>
        )}
        <Card title={`Usage · ${planLabel(ws.plan)} plan`}>
          <div className="grid gap-6 sm:grid-cols-3">
            <Meter label="Projects" used={d.usage.projects} limit={d.plan.projects} />
            <Meter label="Members" used={d.usage.members} limit={d.plan.members} hint="Open invitations included" />
            <Meter label="Monthly active users" used={d.usage.monthly_active_users} limit={d.plan.monthly_active_users} hint="This month, in production" />
          </div>
        </Card>
        <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
          <h2 className="border-b border-line px-5 py-3 text-[13px] font-semibold">Projects</h2>
          {d.projects.length === 0 ? (
            <Empty>No projects.</Empty>
          ) : (
            <Table label="Projects" head={["Project", "Production", "Development", "Monthly active users"]}>
              {d.projects.map((p) => (
                <tr key={p.id}>
                  <td className={cell}>
                    <span className="block font-medium">{p.name}</span>
                    <span className="block text-xs text-subtle">Created {formatDate(p.created_at)}</span>
                  </td>
                  <td className={cell}>
                    <span className="block font-mono text-xs">{p.production.slug}</span>
                    <span className="block text-xs text-muted tabular-nums">{fmt(p.production.users)} users</span>
                  </td>
                  <td className={cell}>
                    {p.development ? (
                      <>
                        <span className="block font-mono text-xs">{p.development.slug}</span>
                        <span className="block text-xs text-muted tabular-nums">
                          {fmt(p.development.users)}
                          {d.plan.development_users > 0 ? ` of ${fmt(d.plan.development_users)}` : ""} users
                        </span>
                      </>
                    ) : (
                      <span className="text-subtle">—</span>
                    )}
                  </td>
                  <td className={`${cell} tabular-nums`}>{fmt(p.monthly_active_users)}</td>
                </tr>
              ))}
            </Table>
          )}
        </section>
        <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
          <h2 className="border-b border-line px-5 py-3 text-[13px] font-semibold">Members</h2>
          <Table label="Members" head={["Member", "Role", "Joined"]}>
            {d.members.map((m) => (
              <tr key={m.user_id}>
                <td className={cell}>
                  <span className="block font-medium">{m.display_name ?? m.email}</span>
                  {m.display_name && <span className="block text-xs text-subtle">{m.email}</span>}
                </td>
                <td className={cell}>
                  <Badge tone={m.role === "owner" ? "accent" : "slate"}>{roleLabels[m.role]}</Badge>
                </td>
                <td className={`${cell} text-muted`}>{formatDate(m.joined_at)}</td>
              </tr>
            ))}
            {d.invites.map((inv) => (
              <tr key={inv.id}>
                <td className={cell}>
                  <span className="block font-medium">{inv.email}</span>
                  <span className="block text-xs text-subtle">Invited, until {formatDate(inv.expires_at)}</span>
                </td>
                <td className={cell}>
                  <Badge tone="amber">{roleLabels[inv.role]} · invited</Badge>
                </td>
                <td className={`${cell} text-muted`}>—</td>
              </tr>
            ))}
          </Table>
        </section>
      </div>

      <Dialog title={`Suspend ${ws.name}`} open={suspending} onClose={() => setSuspending(false)}>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            suspend.mutate();
          }}
        >
          <p className="text-[13.5px] leading-relaxed text-muted">
            Its members lose the dashboard and its apps stop signing people in, signing them up and refreshing sessions. Nothing is deleted: lifting the
            suspension restores everything. Access tokens already issued keep working until they expire in apps that verify them locally.
          </p>
          <TextField label="Reason" hint="Shown to operators only." required maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
          <ErrorNote>{suspend.isError && errorMessage(suspend.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setSuspending(false)}>Cancel</Button>
            <Button type="submit" variant="danger" disabled={suspend.isPending || !reason.trim()}>
              {suspend.isPending ? "Suspending…" : "Suspend workspace"}
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog title={`Delete ${ws.name}`} open={deleting} onClose={() => setDeleting(false)}>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            remove.mutate(confirm);
          }}
        >
          <p className="text-[13.5px] leading-relaxed text-muted">
            This signs everyone out of the workspace’s apps and deletes its {d.projects.length === 1 ? "project" : `${d.projects.length} projects`}, both environments,
            with their users, apps and keys. Members keep their dashboard accounts. It can’t be undone.
          </p>
          <TextField label={`Type ${ws.slug} to confirm`} autoComplete="off" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          <ErrorNote>{remove.isError && errorMessage(remove.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setDeleting(false)}>Cancel</Button>
            <Button type="submit" variant="danger" disabled={remove.isPending || confirm !== ws.slug}>
              {remove.isPending ? "Deleting…" : "Delete workspace"}
            </Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}

// --- accounts --------------------------------------------------------------

const operatorLabel: Record<string, string> = { owner: "Owner", admin: "Admin", support: "Support", viewer: "Viewer" };

/** Dashboard accounts (developers and operators), by email. */
export function AccountsPage() {
  const api = adminApi(useOgAuth());
  const [search, setSearch] = useState("");
  const q = useDeferredValue(search.trim());
  const list = useQuery({
    queryKey: ["platform-accounts", q],
    queryFn: () => api<{ data: Account[] }>(`/platform/accounts${q ? `?q=${encodeURIComponent(q)}` : ""}`),
  });
  return (
    <>
      <PageHeader title="Accounts" description="People who sign in to this dashboard: your customers’ developers and your own operators. Search by the start of an email address." />
      <div className="mb-4">
        <SearchField label="Search accounts" value={search} onChange={setSearch} placeholder="Email starts with…" />
      </div>
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {list.isError ? (
          <div className="p-5">
            <ErrorNote>{errorMessage(list.error)}</ErrorNote>
          </div>
        ) : !list.data ? (
          <Empty>Loading…</Empty>
        ) : list.data.data.length === 0 ? (
          <Empty>{q ? "No accounts match." : "No accounts yet."}</Empty>
        ) : (
          <Table label="Accounts" head={["Account", "Workspaces", "Created"]}>
            {list.data.data.map((a) => (
              <tr key={a.id}>
                <td className={cell}>
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{a.email}</span>
                    {a.operator_role && (
                      <Badge tone="accent">
                        Operator · {operatorLabel[a.operator_role] ?? a.operator_role}
                        {a.operator_restricted ? " (limited)" : ""}
                      </Badge>
                    )}
                    {a.status !== "active" && <Badge tone="amber">{a.status.charAt(0).toUpperCase() + a.status.slice(1)}</Badge>}
                    {!a.email_verified && <Badge tone="amber">Unconfirmed</Badge>}
                  </span>
                  {a.display_name && <span className="block text-xs text-subtle">{a.display_name}</span>}
                </td>
                <td className={cell}>
                  {a.workspaces.length === 0 ? (
                    <span className="text-subtle">None</span>
                  ) : (
                    <ul className="flex flex-col gap-1">
                      {a.workspaces.map((w) => (
                        <li key={w.id} className="flex flex-wrap items-center gap-1.5">
                          <a className="text-accent underline-offset-2 hover:underline" href={href("workspaces", w.id)}>
                            {w.name}
                          </a>
                          <span className="text-xs text-muted">
                            {roleLabels[w.role]} · {planLabel(w.plan)}
                          </span>
                          <SuspendedBadge at={w.suspended_at} />
                        </li>
                      ))}
                    </ul>
                  )}
                </td>
                <td className={`${cell} text-muted`}>{formatDate(a.created_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </section>
    </>
  );
}
