import { useEffect, useState } from "react";

import { API_URL, describe, relative, toDate, useApi, type ActivityEvent } from "../api";
import { Notice, PanelHeader, SdkNote, useNow } from "../ui";

const POLL_MS = 4000;

export function ActivityPanel() {
  const api = useApi();
  const [events, setEvents] = useState<ActivityEvent[] | null>(null);
  const [error, setError] = useState("");
  const now = useNow(POLL_MS);

  // Poll while the panel is open and the tab is visible.
  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      if (document.visibilityState === "hidden") return;
      try {
        const res = await api<{ events: ActivityEvent[] }>("/api/activity");
        if (!cancelled) {
          setEvents(res.events);
          setError("");
        }
      } catch (err) {
        if (!cancelled) setError(describe(err));
      }
    };
    void tick();
    const id = setInterval(() => void tick(), POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [api]);

  return (
    <section className="panel">
      <PanelHeader title="Activity">
        Webhooks Og-Auth sent to the API, newest first. Sign in on another device, sign out of one, or change your name to see one arrive.
      </PanelHeader>
      <Notice>{error}</Notice>
      {events === null ? (
        !error && <p className="muted">Loading…</p>
      ) : events.length === 0 ? (
        <div className="empty">
          <h3>No events yet</h3>
          <p>
            The API records deliveries to <code>{API_URL}/webhooks/ogauth</code> once it has <code>OGAUTH_WEBHOOK_SECRET</code>.{" "}
            <code>examples/setup.mjs</code> registers the endpoint and writes the secret to <code>.env.demo</code>.
          </p>
        </div>
      ) : (
        <ol className="events" aria-label="Webhook events">
          {events.map((e) => (
            <li key={e.id}>
              <code className="event-type">{e.type}</code>
              <time dateTime={toDate(e.created_at).toISOString()} className="muted">
                {relative(e.created_at, now)}
              </time>
              <code className="id">{e.id}</code>
            </li>
          ))}
        </ol>
      )}
      <SdkNote>
        The API checks each delivery's <code>Og-Auth-Signature</code> with <code>verifyWebhook(secret, header, rawBody)</code> before
        recording it.
      </SdkNote>
    </section>
  );
}
