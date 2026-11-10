import { useOgAuth } from "@og-auth/react";
import { useQuery } from "@tanstack/react-query";
import { createContext, useContext, type ReactNode } from "react";

import { adminApi } from "./api";

interface Me {
  actor_type: string;
  actor_id: string;
  role?: string | null;
  scopes: string[];
}

const ScopeContext = createContext<Me | null>(null);

/** Loads what the operator may do (DASH-11), so the UI can hide the rest. */
export function ScopeProvider({ children }: { children: ReactNode }) {
  const api = adminApi(useOgAuth());
  const me = useQuery({ queryKey: ["admin-me"], queryFn: () => api<Me>("/me"), staleTime: 60_000 });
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
