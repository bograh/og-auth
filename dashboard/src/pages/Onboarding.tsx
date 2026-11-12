import { useOgAuth } from "@og-auth/react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";

import { errorMessage } from "../api";
import { setProject } from "../project";
import { navigate } from "../router";
import { Button, TextField } from "../ui";
import { accountApi, type MyWorkspace } from "../workspace";

/** First run in hosted mode: a signed-in account with no workspace makes one. */
export function CreateWorkspace({ panel, onSignOut }: { panel: (title: string, body: ReactNode) => ReactNode; onSignOut: () => void }) {
  const api = accountApi(useOgAuth());
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => api<MyWorkspace>("/me/workspaces", { body: { name } }),
    onSuccess: () => {
      // Land in the new workspace's first project (the server's default for
      // this account), not wherever this browser was last.
      setProject("");
      void qc.invalidateQueries({ queryKey: ["access"] });
    },
  });
  return panel(
    "Create your workspace",
    <>
      <p>
        A workspace holds your projects and your team. It starts on the free plan with one project of the same name, in a production and a
        development environment.
      </p>
      <form
        className="flex flex-col gap-4"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <TextField
          label="Workspace name"
          placeholder="Acme Inc."
          required
          maxLength={100}
          value={name}
          onChange={(e) => setName(e.target.value)}
          error={create.error ? errorMessage(create.error) : undefined}
        />
        <Button type="submit" variant="primary" disabled={create.isPending}>
          {create.isPending ? "Creating…" : "Create workspace"}
        </Button>
      </form>
      <button type="button" onClick={onSignOut} className="self-start text-[13px] text-muted underline-offset-2 hover:text-fg hover:underline">
        Sign out
      </button>
    </>,
  );
}

/**
 * Accepts a workspace invitation (#/invite/<token>) for the signed-in
 * account, then opens the workspace.
 */
export function useAcceptInvite(token: string | undefined, enabled: boolean) {
  const api = accountApi(useOgAuth());
  const qc = useQueryClient();
  const accept = useQuery({
    queryKey: ["accept-invite", token],
    enabled: enabled && !!token,
    retry: false,
    staleTime: Infinity,
    queryFn: () => api<MyWorkspace>("/me/workspace-invites/accept", { body: { token } }),
  });
  useEffect(() => {
    if (!accept.isSuccess) return;
    setProject("");
    qc.removeQueries({ queryKey: ["admin-me"] });
    void qc.invalidateQueries({ queryKey: ["access"] });
    navigate("users");
  }, [accept.isSuccess, qc]);
  return accept;
}
