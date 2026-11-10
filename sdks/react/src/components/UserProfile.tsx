import { OgAuthError, passkeysSupported, type MfaFactor, type Schemas } from "@og-auth/js";
import { useCallback, useEffect, useId, useState, type FormEvent, type ReactNode } from "react";

import { useOgAuth, useOgAuthContext, useStrings, useUser } from "../context";
import { rootProps, type Appearance } from "../styles";
import { MfaSetup, RecoveryCodes } from "./MfaSetup";
import { ErrorAlert, Field, Notice, providerLabels, SubmitButton } from "./parts";
import { SessionList, timeAgo } from "./SessionList";

type Tab = "profile" | "security" | "devices";

/** Shows a password prompt when the server asks for fresh authentication, then retries. */
function useReauth() {
  const client = useOgAuth();
  const [pending, setPending] = useState<(() => Promise<void>) | null>(null);
  const guard = useCallback(
    async (fn: () => Promise<void>) => {
      try {
        await fn();
      } catch (err) {
        if (err instanceof OgAuthError && err.code === "reauthentication_required") {
          setPending(() => fn);
          return;
        }
        throw err;
      }
    },
    [],
  );
  const confirm = useCallback(
    async (password: string) => {
      await client.reauthenticate({ password });
      const retry = pending;
      setPending(null);
      if (retry) await retry();
    },
    [client, pending],
  );
  return { guard, prompt: pending !== null, confirm, cancel: () => setPending(null) };
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="ogauth-stack" style={{ marginBottom: 20 }}>
      <h3 id={id} className="ogauth-title" style={{ fontSize: 16 }}>
        {title}
      </h3>
      {children}
    </section>
  );
}

function useBusy() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<OgAuthError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const run = useCallback(async (fn: () => Promise<void>, ok?: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await fn();
      if (ok) setNotice(ok);
    } catch (err) {
      setError(err instanceof OgAuthError ? err : new OgAuthError(0, "unknown_error", "Something went wrong. Try again."));
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, notice, run };
}

export interface UserProfileProps {
  /** Called after the user deletes their account. */
  onAccountDeleted?: () => void;
  appearance?: Appearance;
}

/**
 * A complete account page (UI-1): profile, email and password, two-step
 * verification (authenticator apps, passkeys, recovery codes), linked
 * accounts, signed-in devices, data download and account deletion.
 */
export function UserProfile({ onAccountDeleted, appearance }: UserProfileProps) {
  const { appearance: inherited } = useOgAuthContext();
  const client = useOgAuth();
  const t = useStrings();
  const { user, update } = useUser();
  const [tab, setTab] = useState<Tab>("profile");
  const reauth = useReauth();
  const profile = useBusy();
  const security = useBusy();
  const [displayName, setDisplayName] = useState(user?.display_name ?? "");
  const [newEmail, setNewEmail] = useState("");
  const [emailPassword, setEmailPassword] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [nextPassword, setNextPassword] = useState("");
  const [factors, setFactors] = useState<MfaFactor[]>([]);
  const [identities, setIdentities] = useState<Schemas["Identity"][]>([]);
  const [connected, setConnected] = useState<Schemas["ConnectedApp"][]>([]);
  const [providers, setProviders] = useState<string[]>([]);
  const [settingUp, setSettingUp] = useState(false);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [confirmPassword, setConfirmPassword] = useState("");
  const [deleteText, setDeleteText] = useState("");

  const load = useCallback(async () => {
    const [f, i, c] = await Promise.all([client.listMfaFactors(), client.listIdentities(), client.listConnectedApps().catch(() => [])]);
    setFactors(f);
    setIdentities(i);
    setConnected(c);
  }, [client]);
  useEffect(() => {
    // Fetch on mount; the state updates happen when the requests settle.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load().catch(() => undefined);
    client.getApp().then((a) => setProviders(a.providers)).catch(() => undefined);
  }, [client, load]);

  if (!user) return null;
  const root = rootProps(inherited, appearance);
  const tabs: [Tab, string][] = [
    ["profile", t.profileTab],
    ["security", t.securityTab],
    ["devices", t.devicesTab],
  ];

  if (reauth.prompt) {
    return (
      <div {...root}>
        <div className="ogauth-card">
          <h2 className="ogauth-title">{t.confirmItsYou}</h2>
          <p className="ogauth-subtitle">{t.confirmItsYouBody}</p>
          <ErrorAlert error={security.error} />
          <form
            className="ogauth-form"
            onSubmit={(e) => {
              e.preventDefault();
              void security.run(async () => {
                await reauth.confirm(confirmPassword);
                setConfirmPassword("");
                await load();
              });
            }}
          >
            <Field label={t.password} type="password" autoComplete="current-password" required value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)} />
            <SubmitButton loading={security.busy}>{t.continue}</SubmitButton>
            <button type="button" className="ogauth-link" onClick={reauth.cancel}>
              {t.cancel}
            </button>
          </form>
        </div>
      </div>
    );
  }

  const linked = new Set(identities.map((i) => i.provider));
  return (
    <div {...root}>
      <div className="ogauth-card" style={{ maxWidth: 560 }}>
        <h2 className="ogauth-title">{t.profileTitle}</h2>
        <div role="tablist" aria-label={t.profileTitle} className="ogauth-row" style={{ justifyContent: "flex-start", margin: "12px 0 20px" }}>
          {tabs.map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              id={`ogauth-tab-${key}`}
              aria-selected={tab === key}
              aria-controls={`ogauth-panel-${key}`}
              className={tab === key ? "ogauth-button" : "ogauth-button ogauth-button-secondary"}
              style={{ width: "auto" }}
              onClick={() => setTab(key)}
            >
              {label}
            </button>
          ))}
        </div>

        {tab === "profile" && (
          <div role="tabpanel" id="ogauth-panel-profile" aria-labelledby="ogauth-tab-profile">
            <ErrorAlert error={profile.error} />
            {profile.notice && <Notice>{profile.notice}</Notice>}
            <Section title={t.profileTab}>
              <form
                className="ogauth-form"
                onSubmit={(e: FormEvent) => {
                  e.preventDefault();
                  void profile.run(async () => void (await update({ display_name: displayName || null })), t.saved);
                }}
              >
                <Field label={t.email} readOnly value={user.email} />
                <Field label={t.displayName} autoComplete="name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
                <SubmitButton loading={profile.busy}>{t.save}</SubmitButton>
              </form>
            </Section>
            <Section title={t.changeEmail}>
              <form
                className="ogauth-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void profile.run(async () => {
                    await client.changeEmail(newEmail, emailPassword);
                    setEmailPassword("");
                  }, t.emailChangeSent(newEmail));
                }}
              >
                <Field label={t.newEmail} type="email" required value={newEmail} onChange={(e) => setNewEmail(e.target.value)} error={profile.error?.fields["new_email"]} />
                <Field label={t.currentPassword} type="password" autoComplete="current-password" required value={emailPassword} onChange={(e) => setEmailPassword(e.target.value)} error={profile.error?.fields["current_password"]} />
                <SubmitButton loading={profile.busy}>{t.changeEmail}</SubmitButton>
              </form>
            </Section>
            <Section title={t.dataTitle}>
              <button
                type="button"
                className="ogauth-button ogauth-button-secondary"
                onClick={() =>
                  void profile.run(async () => {
                    const data = await client.exportMyData();
                    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
                    const a = Object.assign(document.createElement("a"), { href: url, download: "my-data.json" });
                    a.click();
                    URL.revokeObjectURL(url);
                  })
                }
              >
                {t.downloadData}
              </button>
              <Field label={t.deleteAccountConfirm} value={deleteText} onChange={(e) => setDeleteText(e.target.value)} />
              <button
                type="button"
                className="ogauth-button"
                style={{ background: "var(--ogauth-color-danger)", borderColor: "var(--ogauth-color-danger)" }}
                disabled={deleteText !== "DELETE" || profile.busy}
                onClick={() => void profile.run(() => reauth.guard(async () => {
                  await client.deleteAccount();
                  onAccountDeleted?.();
                }))}
              >
                {t.deleteAccount}
              </button>
            </Section>
          </div>
        )}

        {tab === "security" && (
          <div role="tabpanel" id="ogauth-panel-security" aria-labelledby="ogauth-tab-security">
            <ErrorAlert error={security.error} />
            {security.notice && <Notice>{security.notice}</Notice>}
            <Section title={t.changePassword}>
              <form
                className="ogauth-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  void security.run(async () => {
                    await client.changePassword(currentPassword, nextPassword);
                    setCurrentPassword("");
                    setNextPassword("");
                  }, t.passwordChanged);
                }}
              >
                <Field label={t.currentPassword} type="password" autoComplete="current-password" required value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} error={security.error?.fields["current_password"]} />
                <Field label={t.newPassword} type="password" autoComplete="new-password" required minLength={10} hint={t.passwordHint} value={nextPassword} onChange={(e) => setNextPassword(e.target.value)} error={security.error?.fields["new_password"]} />
                <SubmitButton loading={security.busy}>{t.changePassword}</SubmitButton>
              </form>
            </Section>
            <Section title={`${t.twoStepTitle}: ${user.mfa_enabled ? t.twoStepOn : t.twoStepOff}`}>
              {recovery ? (
                <RecoveryCodes codes={recovery} onDone={() => setRecovery(null)} />
              ) : (
                <>
                  <ul className="ogauth-stack" style={{ listStyle: "none", margin: 0, padding: 0 }}>
                    {factors
                      .filter((f) => f.type !== "recovery_codes")
                      .map((f) => (
                        <li key={f.id} className="ogauth-row">
                          <span>
                            <strong>{f.name ?? (f.type === "webauthn" ? t.passkeyLabel : t.authenticatorLabel)}</strong>
                            <br />
                            <span className="ogauth-hint">{f.last_used_at ? t.lastUsed(timeAgo(f.last_used_at, t)) : t.neverUsed}</span>
                          </span>
                          <button type="button" className="ogauth-link" onClick={() => void security.run(() => reauth.guard(async () => {
                            await client.removeMfaFactor(f.id);
                            await load();
                          }))}>
                            {t.remove}
                          </button>
                        </li>
                      ))}
                  </ul>
                  {settingUp ? (
                    <MfaSetup onDone={() => void load().then(() => setSettingUp(false))} />
                  ) : (
                    <div className="ogauth-stack">
                      <button type="button" className="ogauth-button ogauth-button-secondary" onClick={() => setSettingUp(true)}>
                        {t.addAuthenticator}
                      </button>
                      {passkeysSupported() && (
                        <button type="button" className="ogauth-button ogauth-button-secondary" onClick={() => void security.run(async () => {
                          const codes = await client.registerPasskey();
                          if (codes) setRecovery(codes);
                          await load();
                        })}>
                          {t.addPasskey}
                        </button>
                      )}
                    </div>
                  )}
                </>
              )}
            </Section>
            <Section title={t.linkedAccounts}>
              <ul className="ogauth-stack" style={{ listStyle: "none", margin: 0, padding: 0 }}>
                {identities.map((i) => (
                  <li key={i.id} className="ogauth-row">
                    <span>
                      <strong>{providerLabels[i.provider] ?? (i.provider === "password" ? t.password : i.provider === "email" ? t.email : i.provider)}</strong>
                      {i.provider_email && <span className="ogauth-hint"> · {i.provider_email}</span>}
                    </span>
                    {identities.length > 1 && (
                      <button type="button" className="ogauth-link" onClick={() => void security.run(() => reauth.guard(async () => {
                        await client.unlinkIdentity(i.id);
                        await load();
                      }))}>
                        {t.remove}
                      </button>
                    )}
                  </li>
                ))}
              </ul>
              {providers
                .filter((p) => !linked.has(p))
                .map((p) => (
                  <button key={p} type="button" className="ogauth-button ogauth-button-secondary" onClick={() => void security.run(() => reauth.guard(() => client.linkIdentity(p as "google" | "github")))}>
                    {t.connect(providerLabels[p] ?? p)}
                  </button>
                ))}
            </Section>
          </div>
        )}

        {tab === "devices" && (
          <div role="tabpanel" id="ogauth-panel-devices" aria-labelledby="ogauth-tab-devices">
            <SessionList />
            {connected.length > 0 && (
              <Section title={t.connectedApps}>
                <ul className="ogauth-stack" style={{ listStyle: "none", margin: 0, padding: 0 }}>
                  {connected.map((a) => (
                    <li key={a.app_id} className="ogauth-row">
                      <span>
                        <strong>{a.name}</strong>
                        <br />
                        <span className="ogauth-hint">{t.connectedAppScopes(a.scopes)}</span>
                      </span>
                      <button type="button" className="ogauth-link" onClick={() => void security.run(async () => {
                        await client.disconnectApp(a.app_id);
                        await load();
                      })}>
                        {t.removeAccess}
                      </button>
                    </li>
                  ))}
                </ul>
              </Section>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
