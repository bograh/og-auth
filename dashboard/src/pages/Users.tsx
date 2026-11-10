import { useOgAuth } from "@og-auth/react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";

import { adminApi, errorMessage, formatDate, timeAgo, type AdminUser, type Session } from "../api";
import { href, navigate } from "../router";
import { Badge, Button, Card, cell, ConfirmButton, Dialog, Empty, ErrorNote, PageHeader, StatusBadge, Table, TextField } from "../ui";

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
  });
  const rows = users.data?.pages.flatMap((p) => p.data) ?? [];

  return (
    <>
      <PageHeader
        title="Users"
        description="Everyone who can sign in to your apps."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            New user
          </Button>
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

export function UserDetailPage({ id }: { id: string }) {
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
  const setStatus = (status: "active" | "disabled") => api(`/users/${id}`, { method: "PATCH", body: { status } }).then(refresh);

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
              {u.status === "disabled" || u.status === "locked" ? (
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
              <ConfirmButton
                label="Delete user"
                title={`Delete ${u.email}?`}
                body="They’ll be signed out everywhere and can no longer sign in. The email address becomes available for a new account."
                confirmLabel="Delete user"
                onConfirm={() => api(`/users/${id}`, { method: "DELETE" }).then(refresh)}
              />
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
            <Table label="Active sessions" head={["Device", "IP address", "Last active", "Signed in", ""]}>
              {sessions.data.data.map((s) => (
                <tr key={s.id}>
                  <td className={cell}>
                    <span className="font-medium">{s.device_label ?? "Unknown device"}</span>
                    {s.amr.includes("mfa") && <span className="ml-2 text-xs text-slate-500">two-step</span>}
                  </td>
                  <td className={`${cell} font-mono text-xs`}>{s.ip ?? "—"}</td>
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
