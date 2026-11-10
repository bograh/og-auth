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

interface AnalyticsResponse {
  days: Day[];
  totals: { users: number; mfa_users: number; mfa_adoption: number; active_sessions: number; monthly_active_users: number };
}

// One series per chart, so one hue (validated on the light surface).
const SERIES = "#2a78d6";

const fmt = (n: number) => n.toLocaleString();
const dayLabel = (iso: string) => new Date(iso + "T00:00:00Z").toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <p className="text-sm text-slate-600">{label}</p>
      <p className="mt-1 text-2xl font-semibold text-slate-900 tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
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
    <section className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="mb-2 flex items-baseline justify-between">
        <h2 className="text-sm font-semibold text-slate-900">{title}</h2>
        <p className="text-sm text-slate-600 tabular-nums" aria-live="polite">
          {active ? `${dayLabel(active.date)}: ${fmt(value(active))}` : `${fmt(total)} in ${days.length} days`}
        </p>
      </div>
      <svg viewBox={`0 0 ${width} ${height + 20}`} className="w-full" role="img" aria-label={`${title}, ${fmt(total)} over ${days.length} days`}>
        <line x1={0} x2={width} y1={top} y2={top} stroke="#e2e8f0" strokeDasharray="2 4" />
        <text x={width} y={top - 4} textAnchor="end" fontSize="11" fill="#64748b">{fmt(max)}</text>
        <line x1={0} x2={width} y1={top + height - 8} y2={top + height - 8} stroke="#cbd5e1" />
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
        <text x={0} y={height + 18} fontSize="11" fill="#64748b">{dayLabel(days[0]?.date ?? "")}</text>
        <text x={width} y={height + 18} fontSize="10" fill="#64748b" textAnchor="end">{dayLabel(days.at(-1)?.date ?? "")}</text>
      </svg>
    </section>
  );
}

export function AnalyticsPage() {
  const api = adminApi(useOgAuth());
  const [days, setDays] = useState(30);
  const q = useQuery({ queryKey: ["analytics", days], queryFn: () => api<AnalyticsResponse>(`/analytics?days=${days}`) });
  return (
    <>
      <PageHeader title="Analytics" description="Sign-ups and sign-ins per day (UTC), from the audit log." />
      <div className="mb-4 flex items-center gap-2" role="group" aria-label="Period">
        {[7, 30, 90].map((n) => (
          <button
            key={n}
            type="button"
            aria-pressed={days === n}
            onClick={() => setDays(n)}
            className="rounded-md border border-slate-300 px-3 py-1.5 text-sm aria-pressed:border-slate-900 aria-pressed:bg-slate-900 aria-pressed:text-white"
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
          <details className="rounded-lg border border-slate-200 bg-white p-4 text-sm">
            <summary className="cursor-pointer font-medium">Show as a table</summary>
            <table className="mt-3 w-full text-left tabular-nums">
              <caption className="sr-only">Daily sign-ups and sign-ins</caption>
              <thead>
                <tr className="text-slate-600">
                  <th scope="col" className="py-1">Day</th>
                  <th scope="col">Sign-ups</th>
                  <th scope="col">Sign-ins</th>
                  <th scope="col">Failed sign-ins</th>
                </tr>
              </thead>
              <tbody>
                {q.data.days.map((d) => (
                  <tr key={d.date} className="border-t border-slate-100">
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
