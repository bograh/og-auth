import { Check, Copy, X } from "lucide-react";
import { useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";

const buttonStyles = {
  primary: "bg-accent text-accent-fg border-transparent hover:bg-accent-hover shadow-[inset_0_1px_0_oklch(1_0_0/0.18)]",
  secondary: "bg-surface text-fg border-line-strong hover:bg-surface-2 shadow-card",
  danger: "bg-surface text-danger border-danger-line hover:bg-danger-soft",
  ghost: "bg-transparent text-muted border-transparent hover:bg-surface-3 hover:text-fg",
};

export function Button({
  variant = "secondary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof buttonStyles }) {
  return (
    <button
      type="button"
      {...props}
      className={`inline-flex h-8 items-center justify-center gap-1.5 rounded-lg border px-3 text-[13px] font-medium whitespace-nowrap transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent active:translate-y-px disabled:pointer-events-none disabled:opacity-50 ${buttonStyles[variant]} ${className}`}
    />
  );
}

const fieldBox =
  "rounded-lg border border-line-strong bg-surface px-3 text-fg shadow-card transition-[border-color,box-shadow] duration-150 placeholder:text-subtle hover:border-subtle/60 focus-visible:border-accent focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-accent-soft aria-invalid:border-danger aria-invalid:ring-danger-soft";

export function TextField({
  label,
  hint,
  error,
  className = "",
  ...input
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string; error?: string | undefined }) {
  const id = useId();
  return (
    <div className={`flex flex-col gap-1.5 ${className}`}>
      <label htmlFor={id} className="text-[13px] font-medium text-fg-2">
        {label}
      </label>
      <input
        id={id}
        {...input}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-e` : hint ? `${id}-h` : undefined}
        className={`h-9 ${fieldBox}`}
      />
      {error ? (
        <span id={`${id}-e`} className="text-[13px] text-danger">
          {error}
        </span>
      ) : hint ? (
        <span id={`${id}-h`} className="text-[13px] text-subtle">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

export function TextArea({ label, hint, value, onChange, rows = 3 }: { label: string; hint?: string; value: string; onChange: (v: string) => void; rows?: number }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-[13px] font-medium text-fg-2">
        {label}
      </label>
      <textarea
        id={id}
        rows={rows}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-describedby={hint ? `${id}-h` : undefined}
        className={`py-2 font-mono text-xs leading-relaxed ${fieldBox}`}
      />
      {hint && (
        <span id={`${id}-h`} className="text-[13px] text-subtle">
          {hint}
        </span>
      )}
    </div>
  );
}

const badgeStyles: Record<string, string> = {
  green: "bg-success-soft text-success ring-success-line",
  amber: "bg-warn-soft text-warn ring-warn-line",
  red: "bg-danger-soft text-danger ring-danger-line",
  slate: "bg-surface-3 text-muted ring-line",
  accent: "bg-accent-soft text-accent ring-accent/30",
};

export function Badge({ tone = "slate", children }: { tone?: keyof typeof badgeStyles; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded-md px-1.5 py-px text-xs font-medium ring-1 ring-inset ${badgeStyles[tone]}`}>{children}</span>
  );
}

const statusTone: Record<string, keyof typeof badgeStyles> = {
  active: "green",
  success: "green",
  unverified: "amber",
  locked: "red",
  disabled: "red",
  failure: "red",
  denied: "amber",
  deleted: "slate",
};

/** A status with a coloured dot, the way it reads in a dense table. */
export function StatusBadge({ status }: { status: string }) {
  return (
    <Badge tone={statusTone[status] ?? "slate"}>
      <span aria-hidden className="size-1.5 rounded-full bg-current" />
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </Badge>
  );
}

export function Card({ title, actions, children }: { title?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-surface shadow-card">
      {(title || actions) && (
        <div className="flex min-h-12 items-center justify-between gap-3 border-b border-line px-5 py-2.5">
          {title && <h2 className="text-[13px] font-semibold tracking-tight text-fg">{title}</h2>}
          {actions}
        </div>
      )}
      <div className="p-5">{children}</div>
    </section>
  );
}

export function PageHeader({ title, description, actions }: { title: string; description?: string | undefined; actions?: ReactNode }) {
  return (
    <div className="mb-7 flex flex-wrap items-end justify-between gap-4 border-b border-line pb-6">
      <div className="max-w-2xl">
        <h1 className="text-[22px] leading-tight font-semibold tracking-[-0.015em] text-fg">{title}</h1>
        {description && <p className="mt-1.5 text-[13.5px] leading-relaxed text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  if (!children) return null;
  return (
    <p role="alert" className="animate-fade rounded-lg border border-danger-line bg-danger-soft px-3 py-2 text-[13px] text-danger">
      {children}
    </p>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="px-5 py-14 text-center text-[13px] text-subtle">{children}</p>;
}

/** A table that scrolls sideways on narrow screens instead of breaking the layout. */
export function Table({ head, children, label }: { head: string[]; children: ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[560px] text-left text-[13px]" aria-label={label}>
        <thead className="border-b border-line bg-surface-2/60 text-[11.5px] tracking-wide text-subtle uppercase">
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="px-5 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line-soft [&>tr]:transition-colors [&>tr:hover]:bg-surface-2/70">{children}</tbody>
      </table>
    </div>
  );
}

export const cell = "px-5 py-2.5 align-middle";

/** A modal built on the native <dialog>: focus trapping and Escape come for free. */
export function Dialog({ title, open, onClose, children }: { title: string; open: boolean; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    if (!open && el.open) el.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={onClose}
      className="m-auto w-[min(32rem,calc(100vw-2rem))] rounded-2xl border-0 bg-surface p-0 text-fg shadow-pop backdrop:bg-[oklch(0.15_0.01_60/0.45)] backdrop:backdrop-blur-[2px] open:animate-rise"
    >
      {open && (
        <div className="p-6">
          <div className="mb-5 flex items-start justify-between gap-4">
            <h2 id={titleId} className="text-[15px] font-semibold tracking-tight text-fg">
              {title}
            </h2>
            <button type="button" aria-label="Close" onClick={onClose} className="-m-1 rounded-md p-1 text-subtle hover:bg-surface-3 hover:text-fg">
              <X className="size-4" />
            </button>
          </div>
          {children}
        </div>
      )}
    </dialog>
  );
}

/** A destructive action that asks first, naming what will happen. */
export function ConfirmButton({
  label,
  title,
  body,
  confirmLabel,
  onConfirm,
  variant = "danger",
}: {
  label: string;
  title: string;
  body: string;
  confirmLabel: string;
  onConfirm: () => Promise<unknown>;
  variant?: "danger" | "secondary";
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  return (
    <>
      <Button variant={variant} onClick={() => setOpen(true)}>
        {label}
      </Button>
      <Dialog title={title} open={open} onClose={() => setOpen(false)}>
        <p className="text-[13.5px] leading-relaxed text-muted">{body}</p>
        <div className="mt-3">
          <ErrorNote>{error}</ErrorNote>
        </div>
        <div className="mt-6 flex justify-end gap-2">
          <Button onClick={() => setOpen(false)}>Cancel</Button>
          <Button
            variant="danger"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              setError("");
              onConfirm()
                .then(() => setOpen(false))
                .catch((err: unknown) => setError(err instanceof Error ? err.message : "Something went wrong. Try again."))
                .finally(() => setBusy(false));
            }}
          >
            {busy ? "Working…" : confirmLabel}
          </Button>
        </div>
      </Dialog>
    </>
  );
}

/** Shows a value with a copy button; used for IDs and one-time secrets. */
export function Copyable({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-stretch overflow-hidden rounded-lg border border-line bg-surface-2">
      <code className="min-w-0 flex-1 overflow-x-auto px-3 py-2 font-mono text-xs whitespace-nowrap text-fg-2">{value}</code>
      <button
        type="button"
        aria-label={`Copy ${label}`}
        onClick={() => {
          void navigator.clipboard.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          });
        }}
        className="flex items-center gap-1.5 border-l border-line px-3 text-xs font-medium text-muted transition-colors hover:bg-surface-3 hover:text-fg"
      >
        {copied ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}
