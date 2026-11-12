import { OgAuthError } from "@og-auth/js";
import { useOgAuth } from "@og-auth/react";
import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";

import { adminApi, type Project } from "./api";
import { setProject, useProject } from "./project";
import type { MyWorkspace } from "./workspace";

export interface Me {
  actor_type: string;
  actor_id: string;
  role?: string | null;
  scopes: string[];
  project?: Project;
  can_manage_projects?: boolean;
  /** For workspace members (hosted mode): the current project's workspace. */
  workspace?: MyWorkspace;
}

const ScopeContext = createContext<Me | null>(null);

/** Loads what the operator may do (DASH-11), so the UI can hide the rest. */
export function ScopeProvider({ children }: { children: ReactNode }) {
  const api = adminApi(useOgAuth());
  const project = useProject();
  const me = useQuery({
    queryKey: ["admin-me", project],
    staleTime: 60_000,
    queryFn: async () => {
      try {
        return await api<Me>("/me");
      } catch (err) {
        // A project remembered from another account, or deleted since: go
        // back to where this account lands by default. So does a project in
        // a suspended workspace: members land in an active one if they have
        // one.
        if (project && err instanceof OgAuthError && (err.code === "project_forbidden" || err.code === "project_not_found" || err.code === "workspace_suspended")) {
          setProject("");
        }
        throw err;
      }
    },
  });
  if (!me.data) return null;
  return <ScopeContext.Provider value={me.data}>{children}</ScopeContext.Provider>;
}

/** Whether the operator holds scope. The server enforces it either way. */
export function useCan(): (scope: string) => boolean {
  const me = useContext(ScopeContext);
  return (scope) => me?.scopes.includes(scope) ?? false;
}

export function useOperatorRole(): string | null {
  return useContext(ScopeContext)?.role ?? null;
}

/** The caller as /v1/admin/me describes them, in the current project. */
export function useMe(): Me | null {
  return useContext(ScopeContext);
}
