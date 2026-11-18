import { UserProfile, useSession } from "@og-auth/react";
import { useState } from "react";

import { ApiError, describe, useApi } from "../api";
import { Notice, PanelHeader, SdkNote } from "../ui";

export function AccountPanel() {
  return (
    <section className="panel">
      <PanelHeader title="Account">Your profile, security settings and signed-in devices, all from the SDK's components.</PanelHeader>
      <div className="account-grid">
        <div className="stack">
          <SignOutEverywhere />
        </div>
        {/* <UserProfile> draws its own card. */}
        <div className="profile-slot">
          <UserProfile />
        </div>
      </div>
      <SdkNote>
        <code>&lt;UserProfile&gt;</code> is a whole account page: profile, password, two-step verification, passkeys and signed-in devices
        (also available alone as <code>&lt;SessionList&gt;</code>). It is a drop-in component themed through the{" "}
        <code>--ogauth-*</code> variables in <code>styles.css</code>. "Sign out everywhere" goes through the API instead, which uses{" "}
        <code>AdminClient.sessions.revokeAllForUser</code>.
      </SdkNote>
    </section>
  );
}

function SignOutEverywhere() {
  const api = useApi();
  const { signOut } = useSession();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function revokeAll() {
    if (!window.confirm("Sign out of Acme Tasks on every device, including this one?")) return;
    setBusy(true);
    setError("");
    try {
      await api("/api/sessions/revoke-all", { method: "POST" });
      // Every session is gone server-side; clear this tab too.
      await signOut().catch(() => undefined);
    } catch (err) {
      setError(
        err instanceof ApiError && err.code === "not_configured"
          ? "The API wasn't started with an Admin API key (OGAUTH_API_KEY), so it can't sign you out everywhere. You can still sign out other devices under Devices."
          : describe(err),
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h3>Sign out everywhere</h3>
      <p className="muted">
        Ends every session, on every device. The API asks Og-Auth to revoke them, and its strict verifier refuses their tokens within seconds,
        not when they expire.
      </p>
      <Notice>{error}</Notice>
      <button type="button" className="button button-danger" disabled={busy} onClick={() => void revokeAll()}>
        {busy ? "Signing out…" : "Sign out everywhere"}
      </button>
    </div>
  );
}
