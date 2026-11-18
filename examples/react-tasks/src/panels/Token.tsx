import { useOrganization, useSession } from "@og-auth/react";
import { useCallback, useEffect, useState } from "react";

import { describe, relative, toDate, useApi, type Me } from "../api";
import { Notice, PanelHeader, SdkNote, useNow } from "../ui";

export function TokenPanel() {
  const api = useApi();
  const { session } = useSession();
  const { organizations } = useOrganization();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState("");
  const now = useNow(1000);

  const load = useCallback(async () => {
    try {
      setMe(await api<Me>("/api/me"));
      setError("");
    } catch (err) {
      setError(describe(err));
    }
  }, [api]);

  // Reload whenever the SDK swaps in a new token: a refresh, an
  // organization switch or a step-up all change the expiry.
  const tokenExpiry = session?.expiresAt.getTime();
  useEffect(() => {
    void load();
  }, [load, tokenExpiry]);

  const orgName = me?.org_id ? organizations.find((o) => o.organization.id === me.org_id)?.organization.name : null;
  const secondsLeft = me ? Math.max(0, Math.round(me.expires_at - now / 1000)) : 0;
  const authAge = me ? now / 1000 - me.auth_time : 0;

  return (
    <section className="panel">
      <PanelHeader
        title="What your API sees"
        actions={
          <button type="button" className="button button-secondary button-small" onClick={() => void load()}>
            Reload
          </button>
        }
      >
        <code>GET /api/me</code> returns the claims the API verified from your access token. Nothing here comes from the browser.
      </PanelHeader>
      <Notice>{error}</Notice>
      {me ? (
        <dl className="claims">
          <div>
            <dt>Organization</dt>
            <dd>
              {me.org_id ? (
                <>
                  {orgName ?? "Unknown"} <code className="id">{me.org_id}</code>
                </>
              ) : (
                <span className="muted">None: personal account</span>
              )}
            </dd>
          </div>
          <div>
            <dt>Roles</dt>
            <dd>
              <Chips items={me.roles} empty="No roles" />
            </dd>
          </div>
          <div>
            <dt>Permissions</dt>
            <dd>
              <Chips items={me.permissions} empty="No permissions" />
            </dd>
          </div>
          <div>
            <dt>Two-step verification</dt>
            <dd>{me.mfa ? <span className="pill pill-ok">Used this session</span> : <span className="pill">Not used this session</span>}</dd>
          </div>
          <div>
            <dt>Signed in</dt>
            <dd>
              {relative(toDate(me.auth_time), now)}{" "}
              {authAge <= 300 ? <span className="pill pill-ok">Recent enough to export</span> : <span className="pill">Export will ask you to confirm</span>}
            </dd>
          </div>
          <div>
            <dt>Token expires</dt>
            <dd>
              <span className="mono" aria-live="off">
                {secondsLeft > 0 ? `${Math.floor(secondsLeft / 60)}:${String(secondsLeft % 60).padStart(2, "0")}` : "expired"}
              </span>{" "}
              <span className="muted">· the SDK refreshes it before then</span>
            </dd>
          </div>
          <div>
            <dt>User</dt>
            <dd>
              <code className="id">{me.user_id}</code>
            </dd>
          </div>
          <div>
            <dt>Session</dt>
            <dd>
              <code className="id">{me.session_id}</code>
            </dd>
          </div>
        </dl>
      ) : (
        !error && <p className="muted">Asking the API…</p>
      )}
      <SdkNote>
        On the server, <code>expressAuth(verifier)</code> verified the token's signature locally against Og-Auth's keys and put the claims
        on <code>req.ogauth</code>. Switch organization or confirm it's you, and watch the roles and sign-in time change.
      </SdkNote>
    </section>
  );
}

function Chips({ items, empty }: { items: string[]; empty: string }) {
  if (items.length === 0) return <span className="muted">{empty}</span>;
  return (
    <ul className="chips">
      {items.map((i) => (
        <li key={i}>
          <code>{i}</code>
        </li>
      ))}
    </ul>
  );
}
