import { useOgAuth, useUser } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate } from "../api";
import { setProject } from "../project";
import { navigate } from "../router";
import { useMe } from "../scopes";
import { Badge, Button, Card, cell, ConfirmButton, Dialog, Empty, ErrorNote, PageHeader, Table, TextField } from "../ui";
import { roleLabels, type Workspace, type WorkspaceRole } from "../workspace";

interface Usage {
  workspace: Workspace;
  role: WorkspaceRole;
  plan: { name: string; projects: number; members: number; monthly_active_users: number; development_users: number };
  usage: { projects: number; members: number; monthly_active_users: number };
  billing?: Billing;
}
/** The workspace's Stripe subscription (BillingStatus in the API). */
interface Billing {
  enabled: boolean;
  status: string | null;
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  can_upgrade: boolean;
  can_manage: boolean;
}
interface Member {
  user_id: string;
  email: string;
  display_name?: string | null;
  role: WorkspaceRole;
  joined_at: string;
}
interface Invite {
  id: string;
  email: string;
  role: "admin" | "member";
  created_at: string;
  expires_at: string;
}

const planLabel: Record<string, string> = { free: "Free", pro: "Pro", enterprise: "Enterprise" };
const fmt = new Intl.NumberFormat();

/** How much of a plan allowance is used; 0 means no limit. */
function Meter({ label, used, limit, hint }: { label: string; used: number; limit: number; hint?: string }) {
  const share = limit > 0 ? Math.min(1, used / limit) : 0;
  const tone = share >= 1 ? "bg-danger" : share >= 0.8 ? "bg-warn" : "bg-accent";
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13px] text-muted">{label}</span>
        <span className="text-[13px] tabular-nums">
          <span className="font-semibold text-fg">{fmt.format(used)}</span>
          <span className="text-subtle"> / {limit > 0 ? fmt.format(limit) : "unlimited"}</span>
        </span>
      </div>
      <div
        className="h-1.5 overflow-hidden rounded-full bg-surface-3"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={limit || used}
        aria-valuenow={used}
      >
        <div className={`h-full rounded-full transition-[width] duration-700 ${tone}`} style={{ width: `${limit > 0 ? share * 100 : 0}%` }} />
      </div>
      {hint && <span className="text-xs text-subtle">{hint}</span>}
    </div>
  );
}

const statusLabel: Record<string, string> = {
  active: "Active",
  trialing: "Trial",
  past_due: "Payment overdue",
  canceled: "Cancelled",
  unpaid: "Unpaid",
  incomplete: "Awaiting payment",
  incomplete_expired: "Expired",
  paused: "Paused",
};
const longDate = new Intl.DateTimeFormat(undefined, { dateStyle: "long" });

/** Stripe sends people back to #/workspace?billing=success after Checkout. */
function returnedFromCheckout(): boolean {
  const query = window.location.hash.split("?")[1] ?? "";
  return new URLSearchParams(query).get("billing") === "success";
}

/**
 * The subscription part of "Plan and usage": upgrading, managing billing
 * in Stripe, and what state the subscription is in. Only owners pay.
 */
function BillingPanel({ plan, billing, onRefresh }: { plan: string; billing: Billing; onRefresh: () => void }) {
  const api = adminApi(useOgAuth());
  // The webhook that changes the plan may land a moment after Stripe sends
  // the owner back, so look again a few times.
  const [returned] = useState(returnedFromCheckout);
  const [polls, setPolls] = useState(0);
  const waiting = returned && plan === "free" && polls < 6;
  useEffect(() => {
    if (returned) window.history.replaceState(null, "", window.location.pathname + window.location.search + "#/workspace");
  }, [returned]);
  useEffect(() => {
    if (!waiting) return;
    const timer = window.setTimeout(() => {
      onRefresh();
      setPolls((n) => n + 1);
    }, 2000);
    return () => window.clearTimeout(timer);
  }, [waiting, polls, onRefresh]);

  const go = (path: string) => api<{ url: string }>(path, { method: "POST" }).then((r) => window.location.assign(r.url));
  const upgrade = useMutation({ mutationFn: () => go("/workspace/billing/checkout") });
  const manage = useMutation({ mutationFn: () => go("/workspace/billing/portal") });
  const failed = upgrade.error ?? manage.error;

  const end = billing.current_period_end ? longDate.format(new Date(billing.current_period_end)) : null;
  const paid = plan === "pro" && billing.status;
  let summary: string;
  if (plan === "enterprise") summary = "Your Enterprise plan is managed by the deployment’s operators.";
  else if (paid && billing.cancel_at_period_end && end) summary = `Pro ends on ${end}. After that, the workspace moves to the free plan; nothing is deleted.`;
  else if (paid && end) summary = `Pro renews on ${end}.`;
  else if (paid) summary = "You’re on Pro.";
  else summary = "Upgrade to Pro for more projects, members and monthly active users.";

  return (
    <div className="mt-6 flex flex-col gap-3 border-t border-line pt-5">
      {returned && (
        <p role="status" className="rounded-lg border border-success-line bg-success-soft px-3 py-2 text-[13px] text-success">
          {plan === "free"
            ? waiting
              ? "Payment received. Your plan switches to Pro in a moment…"
              : "Payment received. Your plan will switch to Pro shortly; refresh the page in a minute."
            : "Payment received. Welcome to Pro."}
        </p>
      )}
      {billing.status === "past_due" && (
        <p role="alert" className="rounded-lg border border-warn-line bg-warn-soft px-3 py-2 text-[13px] text-warn">
          Your last payment didn’t go through. Stripe will try again; update your payment method in Manage billing to keep Pro.
        </p>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <span className="flex items-center gap-2 text-[13px] font-medium text-fg">
            Billing
            {billing.status && plan !== "enterprise" && (
              <Badge tone={billing.status === "active" || billing.status === "trialing" ? "green" : billing.status === "past_due" ? "amber" : "slate"}>
                {statusLabel[billing.status] ?? billing.status}
              </Badge>
            )}
          </span>
          <span className="text-[13px] text-muted">{summary}</span>
          {!billing.can_upgrade && !billing.can_manage && plan !== "enterprise" && (
            <span className="text-xs text-subtle">Only the workspace’s owners can change its plan.</span>
          )}
        </div>
        <div className="flex gap-2">
          {billing.can_manage && (
            <Button onClick={() => manage.mutate()} disabled={manage.isPending || upgrade.isPending}>
              {manage.isPending ? "Opening…" : "Manage billing"}
            </Button>
          )}
          {billing.can_upgrade && (
            <Button variant="primary" onClick={() => upgrade.mutate()} disabled={upgrade.isPending || manage.isPending}>
              {upgrade.isPending ? "Opening checkout…" : "Upgrade to Pro"}
            </Button>
          )}
        </div>
      </div>
      <ErrorNote>{failed && errorMessage(failed)}</ErrorNote>
    </div>
  );
}

/** The current workspace: its plan and usage, members and invitations. */
export function WorkspacePage() {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const me = useMe();
  const { user } = useUser();
  const usage = useQuery({ queryKey: ["workspace"], queryFn: () => api<Usage>("/workspace") });
  const members = useQuery({ queryKey: ["workspace", "members"], queryFn: () => api<{ data: Member[]; invites: Invite[] }>("/workspace/members") });
  const manager = me?.workspace?.role === "owner" || me?.workspace?.role === "admin";
  const isOwner = me?.workspace?.role === "owner";

  const [inviting, setInviting] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"admin" | "member">("member");
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState("");
  const refresh = () => void qc.invalidateQueries({ queryKey: ["workspace"] });
  const refetchUsage = usage.refetch;
  const refreshPlan = useCallback(() => void refetchUsage(), [refetchUsage]);

  const invite = useMutation({
    mutationFn: () => api("/workspace/invites", { body: { email, role } }),
    onSuccess: () => {
      setInviting(false);
      setEmail("");
      refresh();
    },
  });
  const rename = useMutation({
    mutationFn: () => api("/workspace", { method: "PATCH", body: { name } }),
    onSuccess: () => {
      setRenaming(false);
      refresh();
      void qc.invalidateQueries({ queryKey: ["admin-me"] });
    },
  });
  const setMemberRole = useMutation({
    mutationFn: (v: { id: string; role: WorkspaceRole }) => api(`/workspace/members/${v.id}`, { method: "PATCH", body: { role: v.role } }),
    onSuccess: refresh,
  });

  const u = usage.data;
  return (
    <>
      <PageHeader
        title={u?.workspace.name ?? "Workspace"}
        description="Your workspace's plan, what it uses, and who can work in it."
        actions={
          manager && (
            <>
              <Button
                onClick={() => {
                  setName(u?.workspace.name ?? "");
                  setRenaming(true);
                }}
              >
                Rename
              </Button>
              <Button variant="primary" onClick={() => setInviting(true)}>
                Invite people
              </Button>
            </>
          )
        }
      />
      <div className="flex flex-col gap-6">
        <Card
          title="Plan and usage"
          actions={u && <Badge tone={u.workspace.plan === "free" ? "slate" : "accent"}>{planLabel[u.workspace.plan] ?? u.workspace.plan}</Badge>}
        >
          {usage.isError ? (
            <ErrorNote>{errorMessage(usage.error)}</ErrorNote>
          ) : !u ? (
            <p className="text-[13px] text-subtle">Loading…</p>
          ) : (
            <div className="grid gap-6 sm:grid-cols-3">
              <Meter label="Projects" used={u.usage.projects} limit={u.plan.projects} hint="Each with production and development." />
              <Meter
                label="Members"
                used={u.usage.members + (members.data?.invites.length ?? 0)}
                limit={u.plan.members}
                hint="Counting open invitations, which hold a seat."
              />
              <Meter
                label="Monthly active users"
                used={u.usage.monthly_active_users}
                limit={u.plan.monthly_active_users}
                hint={`Production, this month. Development holds ${u.plan.development_users ? fmt.format(u.plan.development_users) : "unlimited"} users per project.`}
              />
            </div>
          )}
          {u?.billing?.enabled && <BillingPanel plan={u.workspace.plan} billing={u.billing} onRefresh={refreshPlan} />}
        </Card>

        <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
          <div className="flex min-h-12 items-center border-b border-line px-5 py-2.5">
            <h2 className="text-[13px] font-semibold tracking-tight text-fg">Members</h2>
          </div>
          {members.isError ? (
            <div className="p-5">
              <ErrorNote>{errorMessage(members.error)}</ErrorNote>
            </div>
          ) : !members.data ? (
            <Empty>Loading…</Empty>
          ) : (
            <Table label="Members" head={["Member", "Role", "Joined", ""]}>
              {members.data.data.map((m) => {
                const self = m.user_id === user?.id;
                // The last owner can't leave; the workspace needs one.
                const lastOwner = m.role === "owner" && members.data?.data.filter((x) => x.role === "owner").length === 1;
                // Only owners make or unmake owners.
                const editable = manager && !self && (isOwner || m.role !== "owner");
                return (
                  <tr key={m.user_id}>
                    <td className={cell}>
                      <span className="block font-medium">{m.display_name ?? m.email}</span>
                      {m.display_name && <span className="block text-xs text-subtle">{m.email}</span>}
                    </td>
                    <td className={cell}>
                      {editable ? (
                        <select
                          aria-label={`Role of ${m.email}`}
                          value={m.role}
                          onChange={(e) => setMemberRole.mutate({ id: m.user_id, role: e.target.value as WorkspaceRole })}
                        >
                          {(isOwner ? (["owner", "admin", "member"] as const) : (["admin", "member"] as const)).map((r) => (
                            <option key={r} value={r}>
                              {roleLabels[r]}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <Badge tone={m.role === "owner" ? "accent" : "slate"}>{roleLabels[m.role]}</Badge>
                      )}
                    </td>
                    <td className={`${cell} text-muted`}>{formatDate(m.joined_at)}</td>
                    <td className={`${cell} text-right`}>
                      {self ? (
                        !lastOwner && <ConfirmButton
                          label="Leave"
                          title="Leave this workspace?"
                          body="You'll lose access to its projects at once. Someone will have to invite you again."
                          confirmLabel="Leave workspace"
                          onConfirm={async () => {
                            await api(`/workspace/members/${m.user_id}`, { method: "DELETE" });
                            setProject("");
                            qc.clear();
                            navigate("users");
                          }}
                        />
                      ) : (
                        editable && (
                          <ConfirmButton
                            label="Remove"
                            title={`Remove ${m.email}?`}
                            body="They lose access to every project in this workspace at once."
                            confirmLabel="Remove"
                            onConfirm={() => api(`/workspace/members/${m.user_id}`, { method: "DELETE" }).then(refresh)}
                          />
                        )
                      )}
                    </td>
                  </tr>
                );
              })}
            </Table>
          )}
          <ErrorNote>{setMemberRole.isError && errorMessage(setMemberRole.error)}</ErrorNote>
        </section>

        {members.data && members.data.invites.length > 0 && (
          <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
            <div className="flex min-h-12 items-center border-b border-line px-5 py-2.5">
              <h2 className="text-[13px] font-semibold tracking-tight text-fg">Open invitations</h2>
            </div>
            <Table label="Open invitations" head={["Email", "Role", "Expires", ""]}>
              {members.data.invites.map((inv) => (
                <tr key={inv.id}>
                  <td className={cell}>{inv.email}</td>
                  <td className={cell}>
                    <Badge>{roleLabels[inv.role]}</Badge>
                  </td>
                  <td className={`${cell} text-muted`}>{formatDate(inv.expires_at)}</td>
                  <td className={`${cell} text-right`}>
                    {manager && (
                      <ConfirmButton
                        label="Withdraw"
                        title={`Withdraw the invitation to ${inv.email}?`}
                        body="The link in their email stops working."
                        confirmLabel="Withdraw"
                        onConfirm={() => api(`/workspace/invites/${inv.id}`, { method: "DELETE" }).then(refresh)}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          </section>
        )}
      </div>

      <Dialog title="Invite people" open={inviting} onClose={() => setInviting(false)}>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            invite.mutate();
          }}
        >
          <TextField label="Email" type="email" required autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
          <div className="flex flex-col gap-1.5">
            <span className="text-[13px] font-medium text-fg-2">Role</span>
            <div role="radiogroup" aria-label="Role" className="grid gap-2 sm:grid-cols-2">
              {(
                [
                  ["member", "Member", "Sees every project. Changes nothing."],
                  ["admin", "Admin", "Configures projects and invites people."],
                ] as const
              ).map(([value, label, help]) => (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={role === value}
                  onClick={() => setRole(value)}
                  className="rounded-lg border border-line-strong p-3 text-left transition-colors hover:bg-surface-2 aria-checked:border-accent aria-checked:bg-accent-soft"
                >
                  <span className="block text-[13px] font-medium">{label}</span>
                  <span className="block text-xs text-muted">{help}</span>
                </button>
              ))}
            </div>
          </div>
          <ErrorNote>{invite.isError && errorMessage(invite.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setInviting(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={invite.isPending}>
              {invite.isPending ? "Sending…" : "Send invitation"}
            </Button>
          </div>
        </form>
      </Dialog>

      <Dialog title="Rename workspace" open={renaming} onClose={() => setRenaming(false)}>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            rename.mutate();
          }}
        >
          <TextField label="Name" required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
          <ErrorNote>{rename.isError && errorMessage(rename.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setRenaming(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={rename.isPending}>
              Save
            </Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}

interface WorkspaceSummary extends Workspace {
  members: number;
  projects: number;
}

/** Every workspace on the deployment, for its operators: plans are set here. */
export function WorkspacesPage() {
  const api = adminApi(useOgAuth());
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ["workspaces"], queryFn: () => api<{ data: WorkspaceSummary[] }>("/workspaces") });
  const setPlan = useMutation({
    mutationFn: (v: { id: string; plan: string }) => api(`/workspaces/${v.id}`, { method: "PATCH", body: { plan: v.plan } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["workspaces"] }),
  });
  return (
    <>
      <PageHeader
        title="Workspaces"
        description="Customers who signed up on this deployment. Each workspace owns its projects; its plan sets how many projects, members and monthly active users it gets."
      />
      <ErrorNote>{setPlan.isError && errorMessage(setPlan.error)}</ErrorNote>
      <section className="mt-4 overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {list.isError ? (
          <div className="p-5">
            <ErrorNote>{errorMessage(list.error)}</ErrorNote>
          </div>
        ) : !list.data ? (
          <Empty>Loading…</Empty>
        ) : list.data.data.length === 0 ? (
          <Empty>No workspaces yet. With hosted mode on (saas.enabled), people create them when they sign up.</Empty>
        ) : (
          <Table label="Workspaces" head={["Workspace", "Plan", "Projects", "Members", "Created"]}>
            {list.data.data.map((w) => (
              <tr key={w.id}>
                <td className={cell}>
                  <span className="block font-medium">{w.name}</span>
                  <span className="block font-mono text-xs text-subtle">{w.slug}</span>
                </td>
                <td className={cell}>
                  <select aria-label={`Plan of ${w.name}`} value={w.plan} onChange={(e) => setPlan.mutate({ id: w.id, plan: e.target.value })}>
                    {Object.entries(planLabel).map(([value, label]) => (
                      <option key={value} value={value}>
                        {label}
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
