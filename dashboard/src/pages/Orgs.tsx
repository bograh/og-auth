import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate } from "../api";
import { href, navigate } from "../router";
import { useCan } from "../scopes";
import { useNameAndSlug } from "../slug";
import { Badge, Button, Card, cell, ConfirmButton, Dialog, Empty, ErrorNote, PageHeader, StatusBadge, Table, TextArea, TextField } from "../ui";

interface Org {
  id: string;
  name: string;
  slug: string;
  requires_mfa?: boolean;
  created_at: string;
}
interface Role {
  id: string;
  key: string;
  name: string;
  description: string;
  requires_mfa?: boolean;
  permissions: string[];
}
interface Member {
  user_id: string;
  email: string;
  display_name?: string | null;
  role: string;
  status: string;
}
interface Invitation {
  id: string;
  email: string;
  role: string;
  expires_at: string;
}

function useRoles() {
  const api = adminApi(useOgAuth());
  return useQuery({ queryKey: ["roles"], queryFn: () => api<{ data: Role[] }>("/roles") });
}

function RoleSelect({ value, onChange, id }: { value: string; onChange: (v: string) => void; id: string }) {
  const roles = useRoles();
  return (
    <select id={id} required value={value} onChange={(e) => onChange(e.target.value)} className="rounded-md border border-line-strong bg-surface px-3 py-2 text-sm">
      <option value="">Choose a role…</option>
      {roles.data?.data.map((r) => (
        <option key={r.id} value={r.key}>
          {r.name} ({r.key})
        </option>
      ))}
    </select>
  );
}

export function OrgsPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const [q, setQ] = useState("");
  const [creating, setCreating] = useState(false);
  const form = useNameAndSlug();
  const qc = useQueryClient();
  const orgs = useQuery({ queryKey: ["orgs", q], queryFn: () => api<{ data: Org[] }>(`/orgs?limit=100${q ? `&q=${encodeURIComponent(q)}` : ""}`) });
  const create = useMutation({
    mutationFn: () => api<Org>("/orgs", { body: form.body() }),
    onSuccess: (org) => {
      void qc.invalidateQueries({ queryKey: ["orgs"] });
      setCreating(false);
      form.reset();
      navigate("orgs", org.id);
    },
  });
  return (
    <>
      <PageHeader
        title="Organizations"
        description="Group users into tenants. Members get a role per organization, carried in their tokens as org_id, roles and perms."
        actions={can("orgs:write") && <Button variant="primary" onClick={() => setCreating(true)}>New organization</Button>}
      />
      <div className="mb-4 max-w-sm">
        <TextField label="Search" placeholder="Name or slug" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {orgs.isError ? (
          <div className="p-5"><ErrorNote>{errorMessage(orgs.error)}</ErrorNote></div>
        ) : !orgs.data ? (
          <Empty>Loading…</Empty>
        ) : orgs.data.data.length === 0 ? (
          <Empty>No organizations yet.</Empty>
        ) : (
          <Table label="Organizations" head={["Name", "Slug", "Created"]}>
            {orgs.data.data.map((o) => (
              <tr key={o.id}>
                <td className={cell}><a className="font-medium underline-offset-2 hover:underline" href={href("orgs", o.id)}>{o.name}</a></td>
                <td className={`${cell} font-mono text-xs`}>{o.slug}</td>
                <td className={`${cell} text-muted`}>{formatDate(o.created_at)}</td>
              </tr>
            ))}
          </Table>
        )}
      </section>
      <Dialog title="New organization" open={creating} onClose={() => setCreating(false)}>
        <form className="flex flex-col gap-4" onSubmit={(e: FormEvent) => { e.preventDefault(); create.mutate(); }}>
          <TextField label="Name" required value={form.name} onChange={(e) => form.setName(e.target.value)} />
          <TextField
            label="Slug"
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            placeholder="org"
            hint={form.edited ? "Lower-case letters, digits and hyphens. Leave it empty to have one made from the name." : "Made from the name. If it’s taken, a number is added (acme-2)."}
            value={form.slug}
            onChange={(e) => form.setSlug(e.target.value)}
          />
          <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setCreating(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={create.isPending}>Create</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}

export function OrgDetailPage({ id }: { id: string }) {
  const client = useOgAuth();
  const api = adminApi(client);
  const can = useCan();
  const qc = useQueryClient();
  const org = useQuery({ queryKey: ["org", id], queryFn: () => api<Org>(`/orgs/${id}`) });
  const members = useQuery({ queryKey: ["org", id, "members"], queryFn: () => api<{ data: Member[] }>(`/orgs/${id}/members`) });
  const invitations = useQuery({ queryKey: ["org", id, "invitations"], queryFn: () => api<{ data: Invitation[] }>(`/orgs/${id}/invitations`) });
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: { id: string; name: string; type: string }[] }>("/apps") });
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("");
  const [inviteApp, setInviteApp] = useState("");
  const invalidate = () => qc.invalidateQueries({ queryKey: ["org", id] });
  const invite = useMutation({
    mutationFn: () => api(`/orgs/${id}/invitations`, { body: { email: inviteEmail, role: inviteRole, app_id: inviteApp } }),
    onSuccess: () => {
      setInviteEmail("");
      void invalidate();
    },
  });
  if (org.isError) return <ErrorNote>{errorMessage(org.error)}</ErrorNote>;
  if (!org.data) return <Empty>Loading…</Empty>;
  return (
    <>
      <p className="mb-3 text-sm"><a href={href("orgs")} className="text-muted hover:underline">← Organizations</a></p>
      <PageHeader
        title={org.data.name}
        description={org.data.slug}
        actions={
          can("orgs:write") && (
            <ConfirmButton
              label="Delete organization"
              title={`Delete ${org.data.name}?`}
              body="Members lose access to it, and every session acting for it is signed out. Users themselves are not deleted."
              confirmLabel="Delete"
              onConfirm={() => api(`/orgs/${id}`, { method: "DELETE" }).then(() => navigate("orgs"))}
            />
          )
        }
      />
      <div className="flex flex-col gap-5">
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={org.data.requires_mfa ?? false}
            disabled={!can("orgs:write")}
            onChange={(e) => void api(`/orgs/${id}`, { method: "PATCH", body: { requires_mfa: e.target.checked } }).then(invalidate)}
          />
          <span>
            <span className="font-medium text-fg-2">Members must use two-step verification</span>
            <span className="block text-subtle">Members without it set it up at their next sign-in, in every app.</span>
          </span>
        </label>
        <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
          <h2 className="border-b border-line px-5 py-3 text-sm font-semibold">Members</h2>
          {!members.data ? (
            <Empty>Loading…</Empty>
          ) : members.data.data.length === 0 ? (
            <Empty>No members yet. Invite someone below.</Empty>
          ) : (
            <Table label="Members" head={["User", "Role", "Status", ""]}>
              {members.data.data.map((m) => (
                <tr key={m.user_id}>
                  <td className={cell}><a href={href("users", m.user_id)} className="hover:underline">{m.email}</a></td>
                  <td className={cell}><Badge>{m.role}</Badge></td>
                  <td className={cell}><StatusBadge status={m.status} /></td>
                  <td className={`${cell} text-right`}>
                    {can("orgs:write") && (
                      <ConfirmButton
                        label="Remove"
                        title={`Remove ${m.email}?`}
                        body="Their sessions acting for this organization are signed out."
                        confirmLabel="Remove member"
                        onConfirm={() => api(`/orgs/${id}/members/${m.user_id}`, { method: "DELETE" }).then(invalidate)}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </section>
        {can("orgs:write") && (
          <Card title="Invite by email">
            <form className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end" onSubmit={(e) => { e.preventDefault(); invite.mutate(); }}>
              <TextField label="Email" type="email" required value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} />
              <div className="flex flex-col gap-1 text-sm">
                <label htmlFor="invite-role" className="font-medium">Role</label>
                <RoleSelect id="invite-role" value={inviteRole} onChange={setInviteRole} />
              </div>
              <div className="flex flex-col gap-1 text-sm">
                <label htmlFor="invite-app" className="font-medium">Link opens</label>
                <select id="invite-app" required value={inviteApp} onChange={(e) => setInviteApp(e.target.value)} className="rounded-md border border-line-strong bg-surface px-3 py-2">
                  <option value="">Choose an app…</option>
                  {apps.data?.data.filter((a) => a.type !== "m2m").map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
              </div>
              <Button type="submit" variant="primary" disabled={invite.isPending}>Send invitation</Button>
            </form>
            <div className="mt-3"><ErrorNote>{invite.isError && errorMessage(invite.error)}</ErrorNote></div>
            {invitations.data && invitations.data.data.length > 0 && (
              <ul className="mt-4 flex flex-col gap-2 text-sm">
                {invitations.data.data.map((i) => (
                  <li key={i.id} className="flex items-center justify-between">
                    <span>{i.email} · <Badge>{i.role}</Badge> <span className="text-subtle">expires {formatDate(i.expires_at)}</span></span>
                    <Button onClick={() => void api(`/orgs/${id}/invitations/${i.id}`, { method: "DELETE" }).then(invalidate)}>Cancel</Button>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}
      </div>
    </>
  );
}

export function RolesPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const roles = useRoles();
  const [editing, setEditing] = useState<Role | "new" | null>(null);
  const [key, setKey] = useState("");
  const [name, setName] = useState("");
  const [perms, setPerms] = useState("");
  const [requireMfa, setRequireMfa] = useState(false);
  const open = (r: Role | "new") => {
    setEditing(r);
    setRequireMfa(r !== "new" && (r.requires_mfa ?? false));
    setKey(r === "new" ? "" : r.key);
    setName(r === "new" ? "" : r.name);
    setPerms(r === "new" ? "" : r.permissions.join("\n"));
  };
  const save = useMutation({
    mutationFn: () => {
      const permissions = perms.split(/\s+/).filter(Boolean);
      const body = { name, permissions, requires_mfa: requireMfa };
      return editing === "new" ? api("/roles", { body: { ...body, key } }) : api(`/roles/${(editing as Role).id}`, { method: "PATCH", body });
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["roles"] });
      setEditing(null);
    },
  });
  return (
    <>
      <PageHeader
        title="Roles and permissions"
        description="A role is a named set of permissions. Grant it globally on a user, or per organization. Tokens pick up changes at their next refresh."
        actions={can("roles:write") && <Button variant="primary" onClick={() => open("new")}>New role</Button>}
      />
      <section className="overflow-hidden rounded-xl border border-line bg-surface shadow-card">
        {!roles.data ? (
          <Empty>Loading…</Empty>
        ) : roles.data.data.length === 0 ? (
          <Empty>No roles yet.</Empty>
        ) : (
          <Table label="Roles" head={["Role", "Key", "Permissions", "Two-step", ""]}>
            {roles.data.data.map((r) => (
              <tr key={r.id}>
                <td className={`${cell} font-medium`}>{r.name}</td>
                <td className={`${cell} font-mono text-xs`}>{r.key}</td>
                <td className={`${cell} text-xs text-muted`}>{r.permissions.join(", ") || "—"}</td>
                <td className={cell}>{r.requires_mfa ? <Badge tone="amber">Required</Badge> : <span className="text-subtle">Optional</span>}</td>
                <td className={`${cell} text-right`}>
                  {can("roles:write") && (
                    <div className="flex justify-end gap-2">
                      <Button onClick={() => open(r)}>Edit</Button>
                      <ConfirmButton label="Delete" title={`Delete role ${r.key}?`} body="Apps checking for this role will stop seeing it." confirmLabel="Delete role"
                        onConfirm={() => api(`/roles/${r.id}`, { method: "DELETE" }).then(() => qc.invalidateQueries({ queryKey: ["roles"] }))} />
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        )}
      </section>
      <Dialog title={editing === "new" ? "New role" : `Edit ${key}`} open={editing !== null} onClose={() => setEditing(null)}>
        <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
          <TextField label="Key" required disabled={editing !== "new"} hint="What your apps check for, e.g. billing:admin. Can't be changed later." value={key} onChange={(e) => setKey(e.target.value)} />
          <TextField label="Name" required value={name} onChange={(e) => setName(e.target.value)} />
          <TextArea label="Permissions" hint="One per line, e.g. invoices:read" value={perms} onChange={setPerms} rows={5} />
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={requireMfa} onChange={(e) => setRequireMfa(e.target.checked)} />
            <span>
              <span className="font-medium text-fg-2">Holders must use two-step verification</span>
              <span className="block text-subtle">Global or in an organization. Sessions without it end at their next refresh.</span>
            </span>
          </label>
          <ErrorNote>{save.isError && errorMessage(save.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setEditing(null)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={save.isPending}>Save</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}
