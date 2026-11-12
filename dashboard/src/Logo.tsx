/** The Og-Auth mark: an open ring whose tail is also a key's bit. */
export function LogoMark({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="8" fill="var(--accent)" />
      <path d="M21.6 18.9A6.6 6.6 0 1 1 22.6 15" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
      <path d="M22.6 15v7.4M22.6 19.6h-2.8" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function Logo({ tone = "fg" }: { tone?: "fg" | "side" }) {
  return (
    <span className="inline-flex items-center gap-2.5">
      <LogoMark />
      <span className={`text-[15px] font-semibold tracking-[-0.01em] ${tone === "side" ? "text-side-fg" : "text-fg"}`}>
        Og-Auth
      </span>
    </span>
  );
}
