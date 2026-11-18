import { useEffect, useState, type ReactNode } from "react";

/**
 * A message region that screen readers announce when its text changes.
 * Rendered even when empty, because a live region added together with its
 * text is often not announced.
 */
export function Notice({ tone = "error", children }: { tone?: "error" | "info" | "success"; children?: ReactNode }) {
  return (
    <div className="notice-slot" role={tone === "error" ? "alert" : "status"} aria-live={tone === "error" ? "assertive" : "polite"}>
      {children ? <p className={`notice notice-${tone}`}>{children}</p> : null}
    </div>
  );
}

/** The current time, updated every `ms` milliseconds. */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(id);
  }, [ms]);
  return now;
}

/** A panel's heading and one-line explanation. */
export function PanelHeader({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="panel-header">
      <div>
        <h2>{title}</h2>
        {children ? <p className="lede">{children}</p> : null}
      </div>
      {actions ? <div className="panel-actions">{actions}</div> : null}
    </header>
  );
}

/** Names the SDK feature a section demonstrates, for readers of the demo. */
export function SdkNote({ children }: { children: ReactNode }) {
  return (
    <p className="sdk-note">
      <span className="sdk-tag">SDK</span> {children}
    </p>
  );
}
