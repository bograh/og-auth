import { useOgAuth } from "@og-auth/react";
import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate, timeAgo, type AdminUser, type Session } from "../api";
import { href, navigate } from "../router";
import { Badge, Button, Card, cell, ConfirmButton, Dialog, Empty, ErrorNote, PageHeader, StatusBadge, Table, TextField } from "../ui";
import { useCan } from "../scopes";
import { ImportUsersButton } from "./ImportUsers";
import { SupportSessionButton } from "./SupportSession";

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return debounced;
}

function NewUserDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [verified, setVerified] = useState(true);
  const create = useMutation({
    mutationFn: () =>
      api<AdminUser>("/users", {
        body: { email, email_verified: verified, ...(name ? { display_name: name } : {}), ...(password ? { password } : {}) },
      }),
    onSuccess: (user) => {
      void queryClient.invalidateQueries({ queryKey: ["users"] });
      onClose();
      navigate("users", user.id);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };
  return (
    <Dialog title="New user" open={open} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField label="Email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        <TextField label="Name (optional)" value={name} onChange={(e) => setName(e.target.value)} />
        <TextField
          label="Password (optional)"
          type="password"
          autoComplete="new-password"
          minLength={10}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          hint="At least 10 characters. Leave empty and the user can set one with “Forgot password”."
        />
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={verified} onChange={(e) => setVerified(e.target.checked)} />
          Mark the email as verified
        </label>
        <ErrorNote>{create.isError && errorMessage(create.error)}</ErrorNote>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={create.isPending}>
            {create.isPending ? "Creating…" : "Create user"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function UsersPage() {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [creating, setCreating] = useState(false);
  const search = useDebounced(query.trim(), 250);

  const users = useInfiniteQuery({
    queryKey: ["users", search, status],
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ limit: "25" });
      if (search) params.set("q", search);
      if (status) params.set("status", status);
      if (pageParam) params.set("cursor", pageParam);
      return api<{ data: AdminUser[]; next_cursor: string | null }>(`/users?${params.toString()}`);
    },
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    // Keep the current results on screen while a new search loads, rather
    // than flashing "Loading users…" on every keystroke.
    placeholderData: keepPreviousData,
  });
  const rows = users.data?.pages.flatMap((p) => p.data) ?? [];

  return (
    <>
      <PageHeader
        title="Users"
        description="Everyone who can sign in to your apps."
        actions={
          <div className="flex gap-2">
            {can("users:write") && <ImportUsersButton />}
            <Button variant="primary" onClick={() => setCreating(true)}>
              New user
            </Button>
          </div>
        }
      />
      <div className="mb-4 flex flex-wrap gap-3">
        <TextField label="Search" placeholder="Email or user ID" className="min-w-64 flex-1" value={query} onChange={(e) => setQuery(e.target.value)} />
        <div className="flex flex-col gap-1 text-sm">
          <label htmlFor="status-filter" className="font-medium text-slate-800">
            Status
          </label>
          <select
            id="status-filter"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-md border border-slate-300 bg-white px-3 py-2"
          >
            <option value="">All except deleted</option>
            {["active", "unverified", "locked", "disabled", "deleted"].map((s) => (
              <option key={s} value={s}>
                {s.charAt(0).toUpperCase() + s.slice(1)}
              </option>
            ))}
          </select>
        </div>
      </div>
      <section className="rounded-lg border border-slate-200 bg-white">
        {users.isError ? (
          <div className="p-5">
            <ErrorNote>{errorMessage(users.error)}</ErrorNote>
          </div>
        ) : users.isPending ? (
          <Empty>Loading users…</Empty>
        ) : rows.length === 0 ? (
          <Empty>{search || status ? "No users match your search." : "No users yet. They’ll appear here when people sign up."}</Empty>
        ) : (
          <Table label="Users" head={["Email", "Name", "Status", "Two-step", "Created"]}>
            {rows.map((u) => (
              <tr key={u.id} className="hover:bg-slate-50">
                <td className={cell}>
                  <a href={href("users", u.id)} className="font-medium text-slate-900 underline-offset-2 hover:underline">
                    {u.email}
                  </a>
                </td>
                <td className={cell}>{u.display_name ?? "—"}</td>
                <td className={cell}>
                  <StatusBadge status={u.status} />
                </td>
                <td className={cell}>{u.mfa_enabled ? <Badge tone="green">On</Badge> : <span className="text-slate-500">Off</span>}</td>
                <td className={`${cell} whitespace-nowrap text-slate-600`}>{formatDate(u.created_at)}</td>
              </tr>
            ))}
          </Table>
        )}
        {users.hasNextPage && (
          <div className="border-t border-slate-200 p-3 text-center">
            <Button onClick={() => void users.fetchNextPage()} disabled={users.isFetchingNextPage}>
              {users.isFetchingNextPage ? "Loading…" : "Load more"}
            </Button>
          </div>
        )}
      </section>
      <NewUserDialog open={creating} onClose={() => setCreating(false)} />
    </>
  );
}

function ForceResetButton({ userId, email, onDone }: { userId: string; email: string; onDone: () => Promise<unknown> }) {
  const api = adminApi(useOgAuth());
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: { id: string; name: string; type: string }[] }>("/apps") });
  const [open, setOpen] = useState(false);
  const [appId, setAppId] = useState("");
  const reset = useMutation({
    mutationFn: () => api(`/users/${userId}/force-reset`, { body: { app_id: appId } }),
    onSuccess: () => {
      setOpen(false);
      void onDone();
    },
  });
  return (
    <>
      <Button onClick={() => setOpen(true)}>Force password reset</Button>
      <Dialog title={`Force a password reset for ${email}?`} open={open} onClose={() => setOpen(false)}>
        <form className="flex flex-col gap-4" onSubmit={(e) => { e.preventDefault(); reset.mutate(); }}>
          <p className="text-sm text-slate-600">Their password stops working, they're signed out everywhere, and they get an email with a reset link valid for 24 hours.</p>
          <div className="flex flex-col gap-1 text-sm">
            <label htmlFor="reset-app" className="font-medium">The link opens</label>
            <select id="reset-app" required value={appId} onChange={(e) => setAppId(e.target.value)} className="rounded-md border border-slate-300 bg-white px-3 py-2">
              <option value="">Choose an app…</option>
              {apps.data?.data.filter((a) => a.type !== "m2m").map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
            </select>
          </div>
          <ErrorNote>{reset.isError && errorMessage(reset.error)}</ErrorNote>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="danger" disabled={reset.isPending}>Force reset</Button>
          </div>
        </form>
      </Dialog>
    </>
  );
}

function AccessCard({ userId, adminRole }: { userId: string; adminRole?: string | null | undefined }) {
  const api = adminApi(useOgAuth());
  const can = useCan();
  const qc = useQueryClient();
  const roles = useQuery({ queryKey: ["user", userId, "roles"], queryFn: () => api<{ data: { key: string; name: string }[] }>(`/users/${userId}/roles`) });
  const allRoles = useQuery({ queryKey: ["roles"], queryFn: () => api<{ data: { key: string; name: string }[] }>("/roles"), enabled: can("roles:write") });
  const [grant, setGrant] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["user", userId] });
  return (
    <Card title="Access">
      <div className="flex flex-col gap-3 text-sm">
        <div>
          <p className="mb-1 font-medium">Global roles</p>
          {roles.data?.data.length ? (
            <ul className="flex flex-wrap gap-2">
              {roles.data.data.map((r) => (
                <li key={r.key}>
                  <Badge>{r.key}</Badge>
                  {can("roles:write") && (
                    <button type="button" className="ml-1 text-xs text-red-700 hover:underline" aria-label={`Remove role ${r.key}`}
                      onClick={() => void api(`/users/${userId}/roles/${encodeURIComponent(r.key)}`, { method: "DELETE" }).then(refresh)}>
                      remove
                    </button>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-slate-500">None. Roles within organizations are managed on the organization's page.</p>
          )}
          {can("roles:write") && (
            <form className="mt-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); void api(`/users/${userId}/roles`, { body: { role: grant } }).then(() => { setGrant(""); return refresh(); }); }}>
              <select aria-label="Role to grant" value={grant} onChange={(e) => setGrant(e.target.value)} className="rounded-md border border-slate-300 bg-white px-2 py-1">
                <option value="">Grant a role…</option>
                {allRoles.data?.data.map((r) => <option key={r.key} value={r.key}>{r.name}</option>)}
              </select>
              <Button type="submit" disabled={!grant}>Grant</Button>
            </form>
          )}
        </div>
        {can("operators:write") && (
          <div>
            <label htmlFor="operator-role" className="mb-1 block font-medium">Dashboard access</label>
            <select id="operator-role" value={adminRole ?? ""} onChange={(e) => void api(`/operators/${userId}`, { method: "PUT", body: { role: e.target.value || null } }).then(refresh)}
              className="rounded-md border border-slate-300 bg-white px-2 py-1">
              <option value="">None</option>
              {["viewer", "support", "admin", "owner"].map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
        )}
      </div>
    </Card>
  );
}

export function UserDetailPage({ id }: { id: string }) {
  const can = useCan();
  const api = adminApi(useOgAuth());
  const queryClient = useQueryClient();
  const user = useQuery({ queryKey: ["user", id], queryFn: () => api<AdminUser>(`/users/${id}`) });
  const sessions = useQuery({
    queryKey: ["user", id, "sessions"],
    queryFn: () => api<{ data: Session[] }>(`/users/${id}/sessions`),
    refetchInterval: 15_000,
  });
  const refresh = () =>
    Promise.all([queryClient.invalidateQueries({ queryKey: ["user", id] }), queryClient.invalidateQueries({ queryKey: ["users"] })]);

  if (user.isPending) return <Empty>Loading user…</Empty>;
  if (user.isError) {
    return (
      <>
        <PageHeader title="User" />
        <ErrorNote>{user.error instanceof Error && "status" in user.error && user.error.status === 404 ? "This user doesn’t exist." : errorMessage(user.error)}</ErrorNote>
      </>
    );
  }
  const u = user.data;
  const deleted = u.status === "deleted";
  const setStatus = (status: "active" | "disabled") => api(`/users/${id}/${status === "active" ? "enable" : "disable"}`, { method: "POST" }).then(refresh);

  return (
    <>
      <p className="mb-3 text-sm">
        <a href={href("users")} className="text-slate-600 underline-offset-2 hover:underline">
          ← Users
        </a>
      </p>
      <PageHeader
        title={u.email}
        description={u.display_name ?? undefined}
        actions={
          !deleted && (
            <div className="flex flex-wrap gap-2">
              {can("users:actions") && u.mfa_enabled && (
                <ConfirmButton
                  variant="secondary"
                  label="Reset two-step"
                  title={`Reset two-step verification for ${u.email}?`}
                  body="Removes their authenticator apps, passkeys and recovery codes, and signs them out everywhere. Use when they've lost their device and you've confirmed who they are."
                  confirmLabel="Reset two-step"
                  onConfirm={() => api(`/users/${id}/reset-mfa`, { method: "POST" }).then(refresh)}
                />
              )}
              {can("users:impersonate") && u.status === "active" && !u.admin_role && <SupportSessionButton userId={id} email={u.email} />}
              {can("users:actions") && <ForceResetButton userId={id} email={u.email} onDone={refresh} />}
              {!can("users:actions") ? null : u.status === "disabled" || u.status === "locked" ? (
                <Button onClick={() => void setStatus("active")}>Enable account</Button>
              ) : (
                <ConfirmButton
                  variant="secondary"
                  label="Disable account"
                  title={`Disable ${u.email}?`}
                  body="They’ll be signed out everywhere and won’t be able to sign in until you enable the account again."
                  confirmLabel="Disable account"
                  onConfirm={() => setStatus("disabled")}
                />
              )}
              {can("users:write") && <ConfirmButton
                label="Delete user"
                title={`Delete ${u.email}?`}
                body="They’ll be signed out everywhere and can no longer sign in. The email address becomes available for a new account."
                confirmLabel="Delete user"
                onConfirm={() => api(`/users/${id}`, { method: "DELETE" }).then(refresh)}
              />}
            </div>
          )
        }
      />
      <div className="grid gap-5 lg:grid-cols-2">
        <Card title="Profile">
          <dl className="grid grid-cols-[8rem_1fr] gap-y-2.5 text-sm">
            <dt className="text-slate-500">Status</dt>
            <dd>
              <StatusBadge status={u.status} />
            </dd>
            <dt className="text-slate-500">Email verified</dt>
            <dd>{u.email_verified ? "Yes" : "No"}</dd>
            <dt className="text-slate-500">Two-step</dt>
            <dd>{u.mfa_enabled ? "On" : "Off"}</dd>
            <dt className="text-slate-500">Created</dt>
            <dd>{formatDate(u.created_at)}</dd>
            <dt className="text-slate-500">User ID</dt>
            <dd className="font-mono text-xs break-all">{u.id}</dd>
            {u.admin_role && (
              <>
                <dt className="text-slate-500">Operator role</dt>
                <dd>{u.admin_role}</dd>
              </>
            )}
          </dl>
        </Card>
        <AccessCard userId={id} adminRole={u.admin_role} />
        <Card title="Sign-in methods">
          {u.identities?.length ? (
            <ul className="flex flex-col gap-2 text-sm">
              {u.identities.map((i) => (
                <li key={i.id} className="flex items-center justify-between">
                  <span className="font-medium capitalize">{i.provider}</span>
                  <span className="text-slate-500">Linked {formatDate(i.created_at)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500">No sign-in method yet. The user can set a password with “Forgot password”.</p>
          )}
        </Card>
      </div>
      <div className="mt-5">
        <section className="rounded-lg border border-slate-200 bg-white">
          <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-5 py-3">
            <h2 className="text-sm font-semibold text-slate-900">Active sessions</h2>
            {(sessions.data?.data.length ?? 0) > 0 && (
              <ConfirmButton
                label="Sign out everywhere"
                title={`Sign ${u.email} out everywhere?`}
                body="Every device is signed out. Apps using strict mode stop accepting their tokens within seconds."
                confirmLabel="Sign out everywhere"
                onConfirm={() => api(`/users/${id}/sessions`, { method: "DELETE" }).then(() => sessions.refetch())}
              />
            )}
          </div>
          {sessions.isError ? (
            <div className="p-5">
              <ErrorNote>{errorMessage(sessions.error)}</ErrorNote>
            </div>
          ) : sessions.isPending ? (
            <Empty>Loading sessions…</Empty>
          ) : sessions.data.data.length === 0 ? (
            <Empty>Not signed in on any device.</Empty>
          ) : (
            <Table label="Active sessions" head={["Device", "Location", "Last active", "Signed in", ""]}>
              {sessions.data.data.map((s) => (
                <tr key={s.id}>
                  <td className={cell}>
                    <span className="font-medium">{s.device_label ?? "Unknown device"}</span>
                    {s.amr.includes("mfa") && <span className="ml-2 text-xs text-slate-500">two-step</span>}
                  </td>
                  <td className={cell}>
                    {s.location ?? "—"}
                    {s.ip && <span className="block font-mono text-xs text-slate-500">{s.ip}</span>}
                  </td>
                  <td className={`${cell} whitespace-nowrap`}>{timeAgo(s.last_active_at)}</td>
                  <td className={`${cell} whitespace-nowrap text-slate-600`}>{formatDate(s.created_at)}</td>
                  <td className={`${cell} text-right`}>
                    <ConfirmButton
                      label="Revoke"
                      title="Revoke this session?"
                      body={`${s.device_label ?? "This device"} will be signed out.`}
                      confirmLabel="Revoke session"
                      onConfirm={() => api(`/sessions/${s.id}`, { method: "DELETE" }).then(() => sessions.refetch())}
                    />
                  </td>
                </tr>
              ))}
            </Table>
          )}
        </section>
      </div>
    </>
  );
}
