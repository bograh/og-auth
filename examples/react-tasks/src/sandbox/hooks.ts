import { useSyncExternalStore } from "react";

import type { Sandbox } from "./sandbox";

/** Re-renders when anything in the sandbox changes. */
export function useSandbox(sandbox: Sandbox): number {
  return useSyncExternalStore(sandbox.changes.subscribe, sandbox.changes.getVersion);
}
