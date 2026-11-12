import { useOgAuth } from "@og-auth/react";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { adminApi, errorMessage } from "../api";
import { Empty, ErrorNote, PageHeader } from "../ui";

interface Day {
  date: string;
  sign_ups: number;
  sign_ins: number;
  failed_sign_ins: number;
}

interface Cohort {
  week: string;
  users: number;
  active: number[];
}

interface AnalyticsResponse {
  tz: string;
  days: Day[];
  cohorts: Cohort[];
  totals: { users: number; mfa_users: number; mfa_adoption: number; active_sessions: number; monthly_active_users: number };
}

// One series per chart, so one hue (validated on the light surface).
const SERIES = "var(--accent)";

const fmt = (n: number) => n.toLocaleString();
const dayLabel = (iso: string) => new Date(iso + "T00:00:00Z").toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <p className="text-sm text-muted">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-fg tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-subtle">{hint}</p>}
    </div>
  );
}

/**
 * A single-series daily bar chart: thin bars with rounded tops anchored to
 * the baseline, a 2px gap between bars, a recessive axis showing only the
 * maximum, and a tooltip per bar on hover or keyboard focus.
 */
function DailyBars({ title, days, value }: { title: string; days: Day[]; value: (d: Day) => number }) {
  const [hover, setHover] = useState<number | null>(null);
  // Drawn at roughly the size it is shown, so text is not scaled up.
  const width = 1100;
  const height = 120;
  const top = 16;
  const max = Math.max(1, ...days.map(value));
  const slot = width / days.length;
  const bar = Math.max(2, slot - 2);
  const total = days.reduce((n, d) => n + value(d), 0);
  const active = hover === null ? null : days[hover];
  return (
    <section className="rounded-lg border border-line bg-surface p-4">
      <div className="mb-2 flex items-baseline justify-between">
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        <p className="text-sm text-muted tabular-nums" aria-live="polite">
          {active ? `${dayLabel(active.date)}: ${fmt(value(active))}` : `${fmt(total)} in ${days.length} days`}
        </p>
      </div>
      <svg viewBox={`0 0 ${width} ${height + 20}`} className="w-full" role="img" aria-label={`${title}, ${fmt(total)} over ${days.length} days`}>
        <line x1={0} x2={width} y1={top} y2={top} stroke="var(--line)" strokeDasharray="2 4" />
        <text x={width} y={top - 4} textAnchor="end" fontSize="11" fill="var(--subtle)">{fmt(max)}</text>
        <line x1={0} x2={width} y1={top + height - 8} y2={top + height - 8} stroke="var(--line-strong)" />
        {days.map((d, i) => {
          const v = value(d);
          const h = v === 0 ? 0 : Math.max(2, (v / max) * (height - 16));
          const x = i * slot + (slot - bar) / 2;
          const y = top + height - 8 - h;
          const r = Math.min(4, bar / 2, h);
          return (
            <g
              key={d.date}
              tabIndex={0}
              role="img"
              aria-label={`${dayLabel(d.date)}: ${fmt(v)}`}
              onMouseEnter={() => setHover(i)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(i)}
              onBlur={() => setHover(null)}
              className="outline-none"
            >
              {/* Hit target taller and wider than the bar. */}
              <rect x={i * slot} y={top} width={slot} height={height} fill="transparent" />
              {h > 0 && (
                <path
                  d={`M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + bar - r} Q${x + bar},${y} ${x + bar},${y + r} V${y + h} Z`}
                  fill={SERIES}
                  opacity={hover === null || hover === i ? 1 : 0.45}
                />
              )}
            </g>
          );
        })}
        <text x={0} y={height + 18} fontSize="11" fill="var(--subtle)">{dayLabel(days[0]?.date ?? "")}</text>
        <text x={width} y={height + 18} fontSize="11" fill="var(--subtle)" textAnchor="end">{dayLabel(days.at(-1)?.date ?? "")}</text>
      </svg>
    </section>
  );
}

/** The share of a cohort active in a week, shaded by the same hue. */
function Retention({ cohorts }: { cohorts: Cohort[] }) {
  const weeks = Math.max(0, ...cohorts.map((c) => c.active.length));
  return (
    <section className="overflow-x-auto rounded-lg border border-line bg-surface p-4 text-sm">
      <h2 className="text-sm font-semibold text-fg">Retention by sign-up week, all apps</h2>
      <p className="mb-3 text-muted">Share of each week&apos;s new users who signed in or refreshed a session in each week after.</p>
      <table className="w-full text-left tabular-nums">
        <caption className="sr-only">Weekly retention cohorts</caption>
        <thead>
          <tr className="text-muted">
            <th scope="col" className="py-1 pr-3">Week of</th>
            <th scope="col" className="pr-3">Users</th>
            {Array.from({ length: weeks }, (_, k) => (
              <th key={k} scope="col" className="px-1 text-center">{k === 0 ? "Week 0" : `+${k}`}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {cohorts.map((c) => (
            <tr key={c.week} className="border-t border-line-soft">
              <th scope="row" className="py-1 pr-3 font-normal">{dayLabel(c.week)}</th>
              <td className="pr-3">{fmt(c.users)}</td>
              {Array.from({ length: weeks }, (_, k) => {
                const n = c.active[k];
                if (n === undefined) return <td key={k} />;
                const share = c.users ? n / c.users : 0;
                return (
                  <td key={k} className="px-0.5 py-0.5">
                    <span
                      className="block rounded px-1 py-1 text-center"
                      style={{ background: c.users ? `color-mix(in oklab, var(--accent) ${Math.round(8 + share * 82)}%, transparent)` : undefined, color: share > 0.55 ? "var(--accent-fg)" : undefined }}
                      title={`${fmt(n)} of ${fmt(c.users)}`}
                    >
                      {c.users ? `${Math.round(share * 100)}%` : "–"}
                    </span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

const localZone = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
})();

export function AnalyticsPage() {
  const api = adminApi(useOgAuth());
  const [days, setDays] = useState(30);
  const [tz, setTz] = useState(localZone);
  const [app, setApp] = useState("");
  const apps = useQuery({ queryKey: ["apps"], queryFn: () => api<{ data: { id: string; name: string; type: string }[] }>("/apps") });
  const params = new URLSearchParams({ days: String(days), tz });
  if (app) params.set("app_id", app);
  const q = useQuery({ queryKey: ["analytics", days, tz, app], queryFn: () => api<AnalyticsResponse>(`/analytics?${params.toString()}`) });
  return (
    <>
      <PageHeader title="Analytics" description={`Sign-ups and sign-ins per day (${tz}), and how many new users come back.`} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <label className="text-sm">
          <span className="sr-only">App</span>
          <select aria-label="App" value={app} onChange={(e) => setApp(e.target.value)} className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm">
            <option value="">All apps</option>
            {apps.data?.data.filter((a) => a.type !== "m2m").map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        </label>
        <label className="text-sm">
          <span className="sr-only">Time zone</span>
          <select aria-label="Time zone" value={tz} onChange={(e) => setTz(e.target.value)} className="rounded-md border border-line-strong bg-surface px-3 py-1.5 text-sm">
            {[...new Set([localZone, "UTC"])].map((z) => <option key={z} value={z}>{z}</option>)}
          </select>
        </label>
      </div>
      <div className="mb-4 flex items-center gap-2" role="group" aria-label="Period">
        {[7, 30, 90].map((n) => (
          <button
            key={n}
            type="button"
            aria-pressed={days === n}
            onClick={() => setDays(n)}
            className="rounded-md border border-line-strong px-3 py-1.5 text-sm aria-pressed:border-accent aria-pressed:bg-accent-soft aria-pressed:text-accent"
          >
            {n} days
          </button>
        ))}
      </div>
      <ErrorNote>{q.isError && errorMessage(q.error)}</ErrorNote>
      {!q.data ? (
        !q.isError && <Empty>Loading…</Empty>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Users" value={fmt(q.data.totals.users)} />
            <Stat label="Active in the last 30 days" value={fmt(q.data.totals.monthly_active_users)} />
            <Stat label="Signed-in sessions now" value={fmt(q.data.totals.active_sessions)} />
            <Stat
              label="Two-step verification"
              value={`${Math.round(q.data.totals.mfa_adoption * 100)}%`}
              hint={`${fmt(q.data.totals.mfa_users)} of ${fmt(q.data.totals.users)} users`}
            />
          </div>
          <DailyBars title="Sign-ins" days={q.data.days} value={(d) => d.sign_ins} />
          <DailyBars title="Failed sign-ins" days={q.data.days} value={(d) => d.failed_sign_ins} />
          <DailyBars title="Sign-ups" days={q.data.days} value={(d) => d.sign_ups} />
          {app && <p className="text-sm text-muted">Accounts created by admins, SCIM or imports belong to no app, so they show only under all apps.</p>}
          <Retention cohorts={q.data.cohorts} />
          <details className="rounded-lg border border-line bg-surface p-4 text-sm">
            <summary className="cursor-pointer font-medium">Show as a table</summary>
            <table className="mt-3 w-full text-left tabular-nums">
              <caption className="sr-only">Daily sign-ups and sign-ins</caption>
              <thead>
                <tr className="text-muted">
                  <th scope="col" className="py-1">Day</th>
                  <th scope="col">Sign-ups</th>
                  <th scope="col">Sign-ins</th>
                  <th scope="col">Failed sign-ins</th>
                </tr>
              </thead>
              <tbody>
                {q.data.days.map((d) => (
                  <tr key={d.date} className="border-t border-line-soft">
                    <th scope="row" className="py-1 font-normal">{dayLabel(d.date)}</th>
                    <td>{fmt(d.sign_ups)}</td>
                    <td>{fmt(d.sign_ins)}</td>
                    <td>{fmt(d.failed_sign_ins)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </div>
      )}
    </>
  );
}
