import { useOgAuthContext, useSessions, useStrings } from "../context";
import type { Strings } from "../strings";
import { rootProps, type Appearance } from "../styles";
import { ErrorAlert } from "./parts";

export function timeAgo(iso: string, t: Strings, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return t.justNow;
  if (s < 3600) return t.minutesAgo(Math.floor(s / 60));
  if (s < 86400) return t.hoursAgo(Math.floor(s / 3600));
  return t.daysAgo(Math.floor(s / 86400));
}

/** The user's signed-in devices, each with "Sign out" (SES-7, REV-1, REV-2). */
export function SessionList({ appearance }: { appearance?: Appearance }) {
  const { appearance: inherited } = useOgAuthContext();
  const t = useStrings();
  const { sessions, isLoading, error, revoke, revokeOthers } = useSessions();
  const others = sessions.filter((s) => !s.current);
  return (
    <div {...rootProps(inherited, appearance)}>
      <section aria-labelledby="ogauth-sessions" className="ogauth-stack">
        <h3 id="ogauth-sessions" className="ogauth-title" style={{ fontSize: 16 }}>
          {t.sessionsTitle}
        </h3>
        <ErrorAlert error={error} />
        <ul className="ogauth-stack" style={{ listStyle: "none", margin: 0, padding: 0 }}>
          {sessions.map((s) => (
            <li key={s.id} className="ogauth-row" style={{ borderBottom: "1px solid var(--ogauth-color-border)", padding: "8px 0" }}>
              <span>
                <strong>{s.impersonated ? t.supportSession : (s.device_label ?? "—")}</strong>
                <br />
                <span className="ogauth-hint">
                  {s.current ? t.thisDevice : t.activeAgo(timeAgo(s.last_active_at, t))}
                  {s.location ? ` · ${s.location}` : ""}
                  {s.ip ? ` · ${s.ip}` : ""}
                </span>
              </span>
              {!s.current && (
                <button type="button" className="ogauth-link" disabled={isLoading} onClick={() => void revoke(s.id)}>
                  {t.signOutDevice}
                </button>
              )}
            </li>
          ))}
        </ul>
        {others.length > 0 ? (
          <button type="button" className="ogauth-button ogauth-button-secondary" disabled={isLoading} onClick={() => void revokeOthers()}>
            {t.signOutOthers}
          </button>
        ) : (
          !isLoading && <p className="ogauth-hint">{t.noOtherDevices}</p>
        )}
      </section>
    </div>
  );
}
