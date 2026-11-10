import { useOgAuth } from "@og-auth/react";
import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";

import { adminApi, type Project } from "./api";
import { useProject } from "./project";

export interface Me {
  actor_type: string;
  actor_id: string;
  role?: string | null;
  scopes: string[];
  project?: Project;
  can_manage_projects?: boolean;
}

const ScopeContext = createContext<Me | null>(null);

/** Loads what the operator may do (DASH-11), so the UI can hide the rest. */
export function ScopeProvider({ children }: { children: ReactNode }) {
  const api = adminApi(useOgAuth());
  const project = useProject();
  const me = useQuery({ queryKey: ["admin-me", project], queryFn: () => api<Me>("/me"), staleTime: 60_000 });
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
